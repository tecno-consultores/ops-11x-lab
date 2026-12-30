#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Ground-Truth verifier for ops-11x-lab (exercises real /upstream/engine :ro)."""

from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import io
import json
import os
import re
import secrets
import sys
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

UPSTREAM = Path(os.environ.get("LAB_UPSTREAM_DIR", "/upstream"))
SANDBOX = Path(os.environ.get("LAB_SANDBOX_DIR", "/sandbox"))
sys.path.insert(0, str(UPSTREAM))

from engine._deploy_cosign import validate_cosign_doc  # noqa: E402
from engine._deploy_crypto import (  # noqa: E402
    compute_attestation_hmac,
    compute_attestation_sha256,
)
from engine._deploy_sidecars import (  # noqa: E402
    is_hmac_required,
    strict_json_loads,
    verify_optional_cosign_bundle,
)
from engine._drift_ssrf import DriftAuditError, validate_safe_ro_url  # noqa: E402
from engine._fs_safe import read_regular_nofollow_bytes  # noqa: E402
from engine._github_rules import audit_github_workflow  # noqa: E402
from engine._sarif_rules import is_synthetic_sha256_hex  # noqa: E402
from engine._topology_schema import TopologyValidationError  # noqa: E402
from engine.audit_drift import DriftOptions, audit_drift  # noqa: E402
from engine.audit_hardening import audit_workspace  # noqa: E402
from engine.bootstrap_ops import BootstrapOptions, bootstrap_workspace  # noqa: E402
from engine.cli import main as ops_cli_main  # noqa: E402
from engine.deploy_gate import DeployGateRequest, evaluate_deploy_gate  # noqa: E402
from engine.inspect_topology import (  # noqa: E402
    inspect_workspace_topology,
    load_topology,
)
from engine.runbook_gen import generate_release_runbook  # noqa: E402
from engine.verify_deploy import VerifyDeployOptions, verify_deployment  # noqa: E402

REAL_DIGEST_A = (
    "sha256:85751f9af446c134c026868b32e38a75e1819ed0c7e51f35d3bef46cac344569"
)
REAL_DIGEST_B = (
    "sha256:0bec5531d169bbc5b78b3aee763870c6faef0faf4723aef985a1bfeeb9eac2fa"
)
DOCKERFILE_PINNED_BINARIES: tuple[str, ...] = (
    "OPENTOFU",
    "TFLINT",
    "SOPS",
    "AGE",
    "CONFTEST",
    "TRIVY",
    "RESTIC",
    "COSIGN",
    "SQUAWK",
    "GITLEAKS",
    "GREENMASK",
)
EXPECTED_V210_MCP_TOOLS: frozenset[str] = frozenset(
    {
        "analyze_plan_blast_radius",
        "audit_infra_hardening",
        "audit_live_drift",
        "bootstrap_or_merge_ops",
        "evaluate_deploy_gate",
        "generate_release_runbook",
        "inspect_infra_topology",
        "verify_dr_backup_restore",
        "verify_live_deployment",
    }
)


class LabCheckError(RuntimeError):
    """Raised when a Ground-Truth invariant fails (never stripped by python3 -O)."""


def _expect(condition: bool, message: str) -> None:
    if not condition:
        raise LabCheckError(message)


def _apply_env_map(values: dict[str, str | None]) -> None:
    for key, val in values.items():
        if val is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = val


@contextlib.contextmanager
def _scoped_env(overrides: dict[str, str | None]) -> Iterator[None]:
    saved: dict[str, str | None] = {k: os.environ.get(k) for k in overrides}
    try:
        _apply_env_map(overrides)
        yield
    finally:
        _apply_env_map(saved)


def _write_topology(
    dst: Path,
    *,
    stateful: bool,
    require_qa: bool,
    env: str = "production",
    trigger_mode: str = "ssh_forced_command",
    filename: str = "client-topology.json",
) -> Path:
    roles = (
        ["target_host", "traefik", "postgres17"]
        if stateful
        else ["target_host", "traefik"]
    )
    doc = {
        "schema_version": "2.0",
        "client": "lab-client",
        "environment": env,
        "provider": "ssh_existing",
        "deploy_trigger": {"mode": trigger_mode, "require_manual_gate": True},
        "artifact_delivery": {
            "profile": "gitlab_registry",
            "require_qa11x_verdict": require_qa,
        },
        "proxy": {
            "engine": "traefik",
            "tls_mode": "corporate_ca",
            "oshp_headers": True,
        },
        "backup": {
            "engine": "restic",
            "target": "sftp://backup.internal/lab",
            "verify_restore_cron": "0 4 * * 0",
            "logical_dump": "pg_dump",
        },
        "nodes": [{"name": "node-01", "address": "10.0.0.10", "roles": roles}],
    }
    path = dst / filename
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _write_attestation(dst: Path, hmac_key: str | None) -> Path:
    payload: dict[str, Any] = {
        "schema_version": 1,
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "git_head_sha": "abc1234",
        "git_tree_sha": "a" * 40,
        "worktree_clean": True,
        "manifest_sha256": None,
        "verdict": "APTO PARA MERGE",
        "risk_level": "BAJO",
        "changed_files": ["engine/deploy_gate.py"],
        "ast_dependents": [],
        "qa_evidence_stages": ["lint", "unit"],
        "blocking_reasons": [],
        "breaker_health": {
            "blocked": False,
            "max_streak": 0,
            "total_oscillations": 0,
        },
        "diff_coverage": {
            "status": "PASSED",
            "line_coverage_pct": 98.0,
            "branch_coverage_pct": 96.0,
        },
        "release_gate": {"decision": "GO", "scope": "full"},
    }
    payload["attestation_sha256"] = compute_attestation_sha256(payload)
    if hmac_key is not None:
        payload["hmac_sha256"] = compute_attestation_hmac(payload, hmac_key)
    path = dst / "pr_verdict_attestation.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _load_and_validate_manifest(name: str) -> dict[str, Any]:
    manifest = SANDBOX / name / "expected-findings.json"
    _expect(manifest.is_file(), f"Missing manifest: {manifest}")
    raw_data = json.loads(manifest.read_text(encoding="utf-8"))
    if not isinstance(raw_data, dict):
        raise LabCheckError(f"Manifest must be JSON object: {manifest}")
    data: dict[str, Any] = raw_data
    _expect(
        data.get("schema_version") == "1.0.0",
        f"Unexpected schema_version in {manifest}: {data.get('schema_version')}",
    )
    _expect(
        data.get("scenario") == name,
        f"Manifest scenario mismatch in {manifest}: {data.get('scenario')} != {name}",
    )
    _expect(
        data.get("target") == "ops-11x",
        f"Unexpected manifest target in {manifest}: {data.get('target')}",
    )
    _expect(
        data.get("expected_status") == "PASS",
        f"Unexpected expected_status in {manifest}: {data.get('expected_status')}",
    )
    return data


def scenario_01_virgin() -> None:
    d = SANDBOX / "01-virgin-stateless-topology"
    topo = _write_topology(d, stateful=False, require_qa=False, env="staging")
    verdict = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo, target_app="web", image_digest=REAL_DIGEST_A
        )
    )
    _expect(verdict["verdict"] == "GO", f"Expected GO, got {verdict}")
    rb = generate_release_runbook(topo, verdict)
    _expect(
        rb["metadata"]["live_mutations_executed"] == 0,
        f"Expected 0 live mutations in runbook: {rb['metadata']}",
    )

    # Negative check: schema_version 2.0 MUST reject retired semaphore_api
    bad_topo = _write_topology(
        d,
        stateful=False,
        require_qa=False,
        env="staging",
        trigger_mode="semaphore_api",
        filename="retired-semaphore-topology.json",
    )
    rejected = False
    try:
        load_topology(bad_topo)
    except TopologyValidationError:
        rejected = True
    _expect(rejected, "v2.0 topology MUST reject retired deploy_trigger semaphore_api")


def scenario_02_nominal_signed() -> None:
    d = SANDBOX / "02-nominal-signed-stateful-deploy"
    topo = _write_topology(d, stateful=True, require_qa=True, env="production")
    key = secrets.token_hex(24)
    att = _write_attestation(d, key)
    receipt = d / "dr_restore_report.json"
    receipt.write_text(
        json.dumps(
            {
                "status": "PASSED",
                "backup_sha256": REAL_DIGEST_A.removeprefix("sha256:"),
                "verified_at_utc": datetime.now(UTC).isoformat(),
            }
        ),
        encoding="utf-8",
    )
    verdict = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="api",
            image_digest=REAL_DIGEST_A,
            rollback_digest=REAL_DIGEST_B,
            attestation_path=att,
            backup_verified=True,
            dr_receipt_path=receipt,
            hmac_key=key,
        )
    )
    _expect(verdict["verdict"] == "GO", f"Expected GO for signed stateful: {verdict}")
    rb = generate_release_runbook(topo, verdict)
    _expect(
        rb["metadata"]["live_mutations_executed"] == 0,
        f"Expected 0 live mutations in runbook: {rb['metadata']}",
    )


def scenario_03_cosign_and_hmac_forgery() -> None:
    d = SANDBOX / "03-degraded-cosign-and-hmac-forgery"
    art = d / "att.json"
    raw = b'{"verdict":"APTO PARA MERGE"}'
    art.write_bytes(raw)
    digest_b64 = base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii")
    sig_b64 = base64.b64encode(b"forged-cosign-signature-payload").decode("ascii")
    valid_envelope = {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {"publicKey": {"hint": "lab-forged"}},
        "messageSignature": {
            "messageDigest": {"algorithm": "SHA2_256", "digest": digest_b64},
            "signature": sig_b64,
        },
    }
    _expect(
        validate_cosign_doc(valid_envelope, raw, "att.json.cosign.bundle") is None,
        "Structurally valid Sigstore bundle must pass envelope check to reach verifier",
    )
    (d / "att.json.cosign.bundle").write_text(
        json.dumps(valid_envelope), encoding="utf-8"
    )

    cleared_env: dict[str, str | None] = {
        "OPS11X_COSIGN_PUBLIC_KEY": None,
        "OPS11X_COSIGN_CERT_IDENTITY": None,
        "OPS11X_COSIGN_CERT_OIDC_ISSUER": None,
        "OPS11X_COSIGN_BIN": None,
        "OPS11X_REQUIRE_HMAC": None,
        "OPS11X_ALLOW_UNSIGNED_ATTESTATION": None,
    }
    with _scoped_env(cleared_env):
        err = verify_optional_cosign_bundle(art, raw)
        _expect(
            err is not None and "neither OPS11X_COSIGN_PUBLIC_KEY nor" in err,
            f"Expected run_cosign_verify_blob fail-closed key/OIDC error, got: {err!r}",
        )

    # Production MUST reject unsigned attestation even with env disable flags
    topo = _write_topology(d, stateful=False, require_qa=True, env="production")
    unsigned_att = _write_attestation(d, hmac_key=None)
    bypass_env: dict[str, str | None] = {
        "OPS11X_REQUIRE_HMAC": "0",
        "OPS11X_ALLOW_UNSIGNED_ATTESTATION": "1",
        "QA11X_ATTESTATION_HMAC_KEY": None,
        "QA11X_ATTESTATION_KEY": None,
    }
    with _scoped_env(bypass_env):
        _expect(
            is_hmac_required(environment="production") is True,
            "Production environment must always require HMAC",
        )
        verdict = evaluate_deploy_gate(
            DeployGateRequest(
                topology_path=topo,
                target_app="api",
                image_digest=REAL_DIGEST_A,
                attestation_path=unsigned_att,
            )
        )
        _expect(
            verdict["verdict"] == "NO_GO",
            f"Unsigned production attestation must fail closed: {verdict}",
        )


def scenario_04_dr_self_attestation() -> None:
    d = SANDBOX / "04-degraded-dr-self-attestation-trap"
    topo = _write_topology(d, stateful=True, require_qa=True, env="production")
    key = secrets.token_hex(24)
    att = _write_attestation(d, key)

    v1 = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="api",
            image_digest=REAL_DIGEST_A,
            rollback_digest=REAL_DIGEST_B,
            attestation_path=att,
            backup_verified=True,
            hmac_key=key,
        )
    )
    _expect(v1["verdict"] == "NO_GO", f"Bare backup_verified must fail closed: {v1}")

    stale = d / "dr-stale.json"
    stale.write_text(
        json.dumps(
            {
                "status": "PASSED",
                "backup_sha256": REAL_DIGEST_A.removeprefix("sha256:"),
                "verified_at_utc": (
                    datetime.now(UTC) - timedelta(hours=36)
                ).isoformat(),
            }
        ),
        encoding="utf-8",
    )
    v2 = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="api",
            image_digest=REAL_DIGEST_A,
            rollback_digest=REAL_DIGEST_B,
            attestation_path=att,
            backup_verified=True,
            dr_receipt_path=stale,
            hmac_key=key,
        )
    )
    _expect(v2["verdict"] == "NO_GO", f"Stale >24h DR receipt must fail closed: {v2}")


def scenario_05_synthetic_digest_and_iac() -> None:
    d = SANDBOX / "05-synthetic-digest-and-iac-hardening-trap" / "bad_ws"
    d.mkdir(parents=True, exist_ok=True)
    (d / "docker-compose.yml").write_text(
        "services:\n"
        "  bad:\n"
        "    image: alpine@sha256:" + ("0" * 63 + "1") + "\n"
        "    privileged: true\n"
        "    ports:\n"
        "      - '0.0.0.0:5432:5432'\n"
        "    volumes:\n"
        "      - /var/run/docker.sock:/var/run/docker.sock\n",
        encoding="utf-8",
    )
    sarif = audit_workspace(d)
    rules = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    for required_rule in (
        "OPS-IMG-SYNTHETIC-DIGEST",
        "OPS-CNT-001",
        "OPS-EXP-001",
        "OPS-SOC-001",
    ):
        _expect(
            required_rule in rules,
            f"Missing expected SARIF rule {required_rule}; got {sorted(rules)}",
        )


def _verify_dockerfile_pins(df: str) -> None:
    _expect("VERIFY_UPSTREAM_CHECKSUMS" not in df, "TOFU toggle found in Dockerfile")
    _expect("verify_sha()" not in df, "Legacy verify_sha() found in Dockerfile")
    for binary in DOCKERFILE_PINNED_BINARIES:
        for arch in ("AMD64", "ARM64"):
            pat = rf"^ARG\s+{binary}_SHA256_{arch}=([a-f0-9]{{64}})\s*$"
            match = re.search(pat, df, flags=re.MULTILINE)
            _expect(
                match is not None,
                f"Missing pinned SHA-256 ARG for {binary}_{arch} in Dockerfile",
            )
            if match is not None:
                _expect(
                    not is_synthetic_sha256_hex(match.group(1)),
                    f"Synthetic SHA-256 detected for {binary}_{arch}",
                )


def _verify_ssrf_and_offline_drift(d: Path) -> None:
    for bad_url in (
        "https://169.254.169.254/latest/meta-data/",
        "https://[64:ff9b::169.254.169.254]/",
        "https://127.0.0.1:443/health",
    ):
        blocked = False
        try:
            validate_safe_ro_url(bad_url)
        except DriftAuditError as exc:
            blocked = "SSRF_BLOCKED" in str(exc)
        _expect(blocked, f"Drift SSRF was NOT blocked with SSRF_BLOCKED: {bad_url}")

    topo = _write_topology(d, stateful=False, require_qa=False, env="production")
    obs_path = d / "degraded-drift-snapshot.json"
    obs_path.write_text(
        json.dumps(
            {
                "url": "https://app.example.invalid/health",
                "status_code": 503,
                "tls_version": "TLSv1.1",
                "cert_days_remaining": 3,
                "headers": {"server": "nginx/1.25.0"},
            }
        ),
        encoding="utf-8",
    )
    sarif = audit_drift(topo, DriftOptions(observed_state_path=obs_path))
    drift_rules = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    for rule_id in ("OPS-DRIFT-TLS", "OPS-DRIFT-HTTP", "OPS-DRIFT-HSTS"):
        _expect(
            rule_id in drift_rules,
            f"Expected drift rule {rule_id}, got {sorted(drift_rules)}",
        )


def scenario_06_dockerfile_and_drift_ssrf() -> None:
    d = SANDBOX / "06-dockerfile-tofu-and-drift-ssrf-trap"
    df = (UPSTREAM / "docker/base-ops-11x/Dockerfile").read_text(encoding="utf-8")
    _verify_dockerfile_pins(df)

    tftest_path = (
        UPSTREAM
        / "blueprints/opentofu/modules/inventory_output"
        / "tests/inventory_output.tftest.hcl"
    )
    _expect(tftest_path.is_file(), f"Missing OpenTofu contract test: {tftest_path}")
    tftest_text = tftest_path.read_text(encoding="utf-8")
    _expect('run "' in tftest_text and "assert {" in tftest_text, "Shallow tftest file")
    _expect(
        "hosts_inventory_ini" in tftest_text and "hosts_json" in tftest_text,
        "tftest missing inventory output assertions",
    )
    _verify_ssrf_and_offline_drift(d)


def _check_cloud_init_templates() -> None:
    for cloud in ("aws", "azure"):
        tpl = (
            UPSTREAM
            / f"blueprints/opentofu/modules/{cloud}/cloud-init-deb822-myapt.yaml.tftpl"
        ).read_text(encoding="utf-8")
        vars_tf = (
            UPSTREAM / f"blueprints/opentofu/modules/{cloud}/variables.tf"
        ).read_text(encoding="utf-8")
        _expect(
            "Signed-By: /etc/apt/keyrings/sinfallas-stuff.asc" in tpl,
            f"{cloud} cloud-init missing DEB822 Signed-By keyring",
        )
        _expect("${ppa_key_fingerprint}" in tpl, f"{cloud} missing fingerprint var")
        _expect(
            "6CBDF4AC1D98F36A67068B77AF4A89A7FBBEBFF2" in vars_tf,
            f"{cloud} variables.tf missing pinned Launchpad fingerprint",
        )
        _expect(
            "software-properties-common" not in tpl and "add-apt-repository" not in tpl,
            f"{cloud} cloud-init must not use legacy add-apt-repository",
        )
        key_idx = tpl.find("-o /etc/apt/keyrings/sinfallas-stuff.asc")
        src_idx = tpl.find("/etc/apt/sources.list.d/sinfallas-stuff.sources")
        apt_idx = tpl.find("apt-get update")
        _expect(
            0 <= key_idx < src_idx < apt_idx,
            f"{cloud} cloud-init must fetch keyring before sources & apt-get update",
        )


def _check_github_cd_blueprints() -> None:
    gh_dir = UPSTREAM / "blueprints/github-cd-workflows"
    gh_build = (gh_dir / "profile-a-ghcr.yml").read_text(encoding="utf-8")
    _expect(
        "persist-credentials: false" in gh_build, "Missing persist-credentials: false"
    )
    _expect(
        "actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09" in gh_build,
        "Missing SHA-40 pinned actions/checkout",
    )
    gh_deploy = (gh_dir / "deploy-ssh-forced-command.yml").read_text(encoding="utf-8")
    _expect("environment: production" in gh_deploy, "Missing production env gate")
    _expect(
        "runs-on: ubuntu-24.04" in gh_deploy, "Missing pinned runs-on: ubuntu-24.04"
    )
    _expect(
        "runs-on: ubuntu-latest" not in gh_deploy,
        "Retired floating runs-on: ubuntu-latest must remain absent",
    )
    _expect("self-hosted" in gh_deploy, "Missing self-hosted LAN runner support")
    _expect(
        "StrictHostKeyChecking=yes" in gh_deploy, "Missing StrictHostKeyChecking=yes"
    )

    for wf_path in sorted(gh_dir.glob("*.yml")):
        hits = audit_github_workflow(
            f"blueprints/github-cd-workflows/{wf_path.name}",
            wf_path.read_text(encoding="utf-8"),
        )
        _expect(
            not hits,
            f"GitHub CD blueprint {wf_path.name} failed audit_github_workflow: {hits}",
        )


def _check_bootstrap_and_cli(d: Path) -> Path:
    gh_ws = d / "ws-github-proxmox"
    gh_res = bootstrap_workspace(
        gh_ws,
        BootstrapOptions(
            client="acme-lan",
            provider="proxmox",
            profile="ghcr",
            forge="github_actions",
            dry_run=False,
        ),
    )
    _expect(
        gh_res["provisioner"] == "mcp-proxmox-rest", f"Unexpected provisioner: {gh_res}"
    )
    _expect(
        (gh_ws / ".github/workflows/ops-11x-deploy.yml").is_file(),
        "Missing GH deploy wf",
    )
    _expect(
        not (gh_ws / "opentofu/backend-gitlab.tf").exists(), "Unexpected GitLab backend"
    )
    _expect(
        inspect_workspace_topology(gh_ws)["provisioner"] == "mcp-proxmox-rest",
        "Topology inspect provisioner mismatch",
    )
    gh_audit = audit_workspace(gh_ws)["runs"][0]["results"]
    _expect(not gh_audit, f"Bootstrapped gh_ws failed self-audit: {gh_audit}")

    gh_inc_ws = d / "ws-github-include"
    bootstrap_workspace(
        gh_inc_ws,
        BootstrapOptions(
            client="acme-inc",
            provider="ssh_existing",
            profile="ghcr",
            forge="github_actions",
            ci_mode="include",
            dry_run=False,
        ),
    )
    gh_inc_wf = (gh_inc_ws / ".github/workflows/ops-11x-deploy.yml").read_text(
        encoding="utf-8"
    )
    _expect(
        "uses: tecno-consultores/ops-11x/.github/workflows/" in gh_inc_wf
        or "uses: " in gh_inc_wf,
        "github_actions include mode must reference reusable workflows",
    )

    gl_ws = d / "ws-gitlab-standalone"
    bootstrap_workspace(
        gl_ws,
        BootstrapOptions(
            client="acme-gl",
            provider="ssh_existing",
            profile="gitlab_registry",
            forge="gitlab_ci",
            ci_mode="standalone",
            dry_run=False,
        ),
    )
    gl_ci = (gl_ws / ".gitlab-ci.yml").read_text(encoding="utf-8")
    _expect(
        "include:" not in gl_ci and "component:" not in gl_ci,
        "GitLab standalone mode must not contain remote includes",
    )
    gl_audit = audit_workspace(gl_ws)["runs"][0]["results"]
    _expect(not gl_audit, f"Bootstrapped gl_ws failed self-audit: {gl_audit}")

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        cli_rc = ops_cli_main(["version", "--json"])
    _expect(cli_rc == 0, f"ops-11x version --json returned {cli_rc}")
    cli_env = json.loads(buf.getvalue())
    _expect(
        cli_env.get("status") == "PASS", f"Unexpected CLI version envelope: {cli_env}"
    )
    return gh_ws / "client-topology.yaml"


def _check_verify_deploy_pass_and_fail(d: Path, topo_path: Path) -> None:
    obs_pass = d / "observed-pass.json"
    obs_pass.write_text(
        json.dumps(
            {
                "containers": [
                    {
                        "name": "acme-web",
                        "status": "running",
                        "health": "healthy",
                        "restart_count": 0,
                        "image_digest": REAL_DIGEST_A,
                    }
                ],
                "rollback_digest": REAL_DIGEST_B,
                "http": {
                    "status_code": 200,
                    "tls_version": "TLSv1.3",
                    "cert_days_remaining": 60,
                    "headers": {
                        "Strict-Transport-Security": (
                            "max-age=63072000; includeSubDomains"
                        ),
                        "X-Content-Type-Options": "nosniff",
                        "X-Frame-Options": "DENY",
                    },
                },
                "listening_ports": ["127.0.0.1:5432", "0.0.0.0:443"],
                "backup_evidence": {"pbs_backup_coverage": {"covered": True}},
            }
        ),
        encoding="utf-8",
    )
    v_pass = verify_deployment(
        VerifyDeployOptions(
            topology_path=topo_path,
            app="acme-web",
            expected_digest=REAL_DIGEST_A,
            observed_file=obs_pass,
        )
    )
    _expect(
        v_pass["verdict"] == "PASS", f"Expected PASS from verify_deployment: {v_pass}"
    )
    _expect(v_pass["live_mutations_executed"] == 0, "verify_deployment must not mutate")
    _expect(
        len(json.dumps(v_pass, separators=(",", ":")).encode("utf-8")) <= 2048,
        "verify_deployment PASS JSON exceeded 2048 bytes",
    )

    obs_fail = d / "observed-fail.json"
    obs_fail.write_text(
        json.dumps(
            {
                "containers": [
                    {
                        "name": "acme-web",
                        "status": "restarting",
                        "health": "unhealthy",
                        "restart_count": 3,
                        "image_digest": REAL_DIGEST_B,
                    }
                ],
                "http": {
                    "status_code": 503,
                    "tls_version": "TLSv1.1",
                    "cert_days_remaining": 3,
                    "headers": {},
                },
                "listening_ports": ["0.0.0.0:5432"],
            }
        ),
        encoding="utf-8",
    )
    v_fail = verify_deployment(
        VerifyDeployOptions(
            topology_path=topo_path,
            app="acme-web",
            expected_digest=REAL_DIGEST_A,
            observed_file=obs_fail,
        )
    )
    _expect(
        v_fail["verdict"] == "FAIL", f"Expected FAIL from verify_deployment: {v_fail}"
    )
    _expect(
        len(v_fail["blockers"]) >= 6, f"Expected >=6 blockers, got {v_fail['blockers']}"
    )
    checks = v_fail.get("checks", {})
    _expect(len(checks) == 4, f"Expected 4 check dimensions, got {checks}")
    for dim, status in checks.items():
        _expect(status == "FAIL", f"Expected check {dim}==FAIL, got {status}")


def scenario_07_v200_simplified_hybrid_stack() -> None:
    d = SANDBOX / "07-v200-simplified-hybrid-stack-and-verify-deploy"
    _expect(
        not (UPSTREAM / "blueprints/ansible-semaphore").exists(),
        "Retired ansible-semaphore blueprint must remain absent",
    )
    _expect(
        not (UPSTREAM / "blueprints/opentofu/modules/proxmox").exists(),
        "Retired proxmox OpenTofu module must remain absent",
    )
    df = (UPSTREAM / "docker/base-ops-11x/Dockerfile").read_text(encoding="utf-8")
    _expect(
        "ansible-core" not in df and "ansible-lint" not in df,
        "Ansible packages must remain absent from base-ops-11x Dockerfile",
    )
    _check_cloud_init_templates()
    _check_github_cd_blueprints()
    topo_path = _check_bootstrap_and_cli(d)
    _check_verify_deploy_pass_and_fail(d, topo_path)

    for ver in ("v1.0.0", "v1.1.0", "v2.0.0", "v2.1.0"):
        _expect(
            (UPSTREAM / f"contracts/{ver}-freeze.json").is_file(),
            f"Missing frozen contract contracts/{ver}-freeze.json",
        )
    freeze_v2 = json.loads(
        (UPSTREAM / "contracts/v2.0.0-freeze.json").read_text(encoding="utf-8")
    )
    _expect(freeze_v2["mcp_tools_ceiling"] == 9, "v2.0.0 MCP tool ceiling must be 9")
    _expect(
        "verify_live_deployment" in freeze_v2["mcp_tools"],
        "v2.0.0 contract missing verify_live_deployment",
    )


def _check_v210_freeze_hashes() -> None:
    freeze = json.loads(
        (UPSTREAM / "contracts/v2.1.0-freeze.json").read_text(encoding="utf-8")
    )
    _expect(
        freeze.get("release") == "v2.1.0",
        f"Unexpected release: {freeze.get('release')}",
    )
    _expect(freeze.get("mcp_tools_ceiling") == 9, "v2.1.0 MCP tool ceiling must be 9")
    _expect(
        set(freeze.get("mcp_tools", [])) == EXPECTED_V210_MCP_TOOLS,
        "v2.1.0 mcp_tools set mismatch",
    )
    artifacts: dict[str, str] = freeze.get("artifacts_sha256", {})
    _expect(len(artifacts) == 9, f"Expected 9 frozen artifacts, got {len(artifacts)}")
    for rel_path, expected_sha in artifacts.items():
        target = UPSTREAM / rel_path
        _expect(target.is_file(), f"Frozen artifact missing: {rel_path}")
        actual_sha = hashlib.sha256(target.read_bytes()).hexdigest()
        _expect(
            actual_sha == expected_sha,
            f"Frozen SHA-256 mismatch for {rel_path}: {actual_sha} != {expected_sha}",
        )


def _reset_symlink(link: Path, target: Path) -> None:
    if link.is_symlink() or link.exists():
        link.unlink()
    link.symlink_to(target)


def _assert_raises_value_error(
    fn: Callable[[], object], expected_substr: str, failure_msg: str
) -> None:
    rejected = False
    try:
        fn()
    except ValueError as exc:
        rejected = expected_substr in str(exc)
    _expect(rejected, failure_msg)


def _assert_rejects_bad_json(bad_json: str) -> None:
    _assert_raises_value_error(
        lambda: strict_json_loads(bad_json),
        "",
        f"strict_json_loads must reject {bad_json}",
    )


def _check_sec_path_and_strict_json(d: Path) -> None:
    victim = d / "victim.txt"
    victim.write_text("DO_NOT_OVERWRITE", encoding="utf-8")
    victim.chmod(0o644)
    sym = d / "link.txt"
    _reset_symlink(sym, victim)

    _assert_raises_value_error(
        lambda: read_regular_nofollow_bytes(sym, max_bytes=1024),
        "SEC-PATH-01",
        "read_regular_nofollow_bytes must reject symlinks (SEC-PATH-01)",
    )
    _assert_raises_value_error(
        lambda: read_regular_nofollow_bytes(
            victim, max_bytes=1024, require_mode_0600=True
        ),
        "0600",
        "read_regular_nofollow_bytes must reject 0644 keys",
    )

    ws = d / "audit_ws"
    ws.mkdir(parents=True, exist_ok=True)
    out_sym = ws / "out.sarif"
    _reset_symlink(out_sym, victim)
    err_buf = io.StringIO()
    with contextlib.redirect_stderr(err_buf):
        rc = ops_cli_main(
            ["audit", "--workspace", str(ws), "--output", str(out_sym), "--json"]
        )
    _expect(rc == 2, f"CLI audit --output symlink must fail closed (rc=2), got {rc}")
    _expect(
        victim.read_text(encoding="utf-8") == "DO_NOT_OVERWRITE",
        "CLI audit --output followed symlink and mutated victim file!",
    )

    for bad_json in ('{"a":1,"a":2}', '{"a":NaN}'):
        _assert_rejects_bad_json(bad_json)


def _check_packaging_and_ci_gate_contracts() -> None:
    dg = (
        UPSTREAM / "packaging/deb-payloads/ops-11x-target-host/scripts/deploy-gate"
    ).read_text(encoding="utf-8")
    _expect(
        'USE_SUDO_EXEC="${OPS11X_USE_SUDO_EXEC:-auto}"' in dg,
        "deploy-gate must default USE_SUDO_EXEC to auto",
    )
    sudoers = (
        UPSTREAM
        / "packaging/deb-payloads/ops-11x-target-host"
        / "files/90-ops-11x-deploy-gate.sudoers"
    ).read_text(encoding="utf-8")
    _expect(
        "!requiretty" not in sudoers,
        "sudoers must not include Ubuntu 26.04 sudo-rs incompatible !requiretty",
    )
    tmpfiles = (
        UPSTREAM
        / "packaging/deb-payloads/ops-11x-target-host/files/ops-11x.tmpfiles.conf"
    ).read_text(encoding="utf-8")
    _expect(
        "/run/ops-11x/deploy 0770" in tmpfiles
        and "/run/ops-11x/backup 0700" in tmpfiles,
        "ops-11x.tmpfiles.conf must isolate 0770 deploy & 0700 backup lock dirs",
    )

    for rel in (
        "blueprints/github-cd-workflows/ops-11x-qa-gate.yml",
        "blueprints/gitlab-cd-components/ops-11x-qa-gate.yml",
    ):
        text = (UPSTREAM / rel).read_text(encoding="utf-8")
        _expect(
            "sinfallas/base-ops-11x:2.1.0@sha256:" in text,
            f"{rel} must pin sinfallas/base-ops-11x:2.1.0@sha256",
        )
        _expect(
            '--dr-receipt "${OPS11X_DR_RECEIPT_PATH}" --backup-verified' in text,
            f"{rel} must pass --dr-receipt alongside --backup-verified",
        )
        _expect(
            "OPS11X_REQUIRE_HMAC=1 requires attestation HMAC key" in text,
            f"{rel} must enforce OPS11X_REQUIRE_HMAC=1 fail-closed",
        )


def scenario_08_v210_security_hardening() -> None:
    d = SANDBOX / "08-v210-security-hardening-and-round1-contracts"
    _check_v210_freeze_hashes()
    _check_sec_path_and_strict_json(d)
    _check_packaging_and_ci_gate_contracts()


SCENARIOS: list[tuple[str, Callable[[], None]]] = [
    ("01-virgin-stateless-topology", scenario_01_virgin),
    ("02-nominal-signed-stateful-deploy", scenario_02_nominal_signed),
    ("03-degraded-cosign-and-hmac-forgery", scenario_03_cosign_and_hmac_forgery),
    ("04-degraded-dr-self-attestation-trap", scenario_04_dr_self_attestation),
    (
        "05-synthetic-digest-and-iac-hardening-trap",
        scenario_05_synthetic_digest_and_iac,
    ),
    ("06-dockerfile-tofu-and-drift-ssrf-trap", scenario_06_dockerfile_and_drift_ssrf),
    (
        "07-v200-simplified-hybrid-stack-and-verify-deploy",
        scenario_07_v200_simplified_hybrid_stack,
    ),
    (
        "08-v210-security-hardening-and-round1-contracts",
        scenario_08_v210_security_hardening,
    ),
]


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="verify-lab.py",
        description="Ground-Truth runtime verifier for ops-11x-lab.",
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--all", action="store_true", help="Run all lab scenarios.")
    group.add_argument("--scenario", help="Run a single scenario by directory name.")
    return parser


def _select_scenarios(
    scenario_name: str | None,
) -> list[tuple[str, Callable[[], None]]]:
    if not scenario_name:
        return SCENARIOS
    return [(n, fn) for n, fn in SCENARIOS if n == scenario_name]


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    selected = _select_scenarios(args.scenario)
    if not selected:
        print(f"Unknown scenario: {args.scenario}", file=sys.stderr)
        return 2
    passed = 0
    for name, fn in selected:
        _load_and_validate_manifest(name)
        fn()
        passed += 1
        print(f"PASS {name}")
    print(f"LAB_SUMMARY: ops-11x-lab {passed}/{len(selected)} scenarios passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
