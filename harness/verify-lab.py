#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Ground-Truth runtime verifier for ops-11x-lab (exercises real /upstream/engine :ro)."""

from __future__ import annotations

import json
import os
import secrets
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

UPSTREAM = Path(os.environ.get("LAB_UPSTREAM_DIR", "/upstream"))
SANDBOX = Path(os.environ.get("LAB_SANDBOX_DIR", "/sandbox"))
sys.path.insert(0, str(UPSTREAM))

from engine._deploy_crypto import compute_attestation_hmac, compute_attestation_sha256  # noqa: E402
from engine._deploy_sidecars import is_hmac_required, verify_optional_cosign_bundle  # noqa: E402
from engine._drift_ssrf import DriftAuditError, validate_safe_ro_url  # noqa: E402
from engine.audit_hardening import audit_workspace  # noqa: E402
from engine.bootstrap_ops import BootstrapOptions, bootstrap_workspace  # noqa: E402
from engine.deploy_gate import DeployGateRequest, evaluate_deploy_gate  # noqa: E402
from engine.inspect_topology import inspect_workspace_topology  # noqa: E402
from engine.runbook_gen import generate_release_runbook  # noqa: E402
from engine.verify_deploy import VerifyDeployOptions, verify_deployment  # noqa: E402

REAL_DIGEST_A = "sha256:85751f9af446c134c026868b32e38a75e1819ed0c7e51f35d3bef46cac344569"
REAL_DIGEST_B = "sha256:0bec5531d169bbc5b78b3aee763870c6faef0faf4723aef985a1bfeeb9eac2fa"


def _write_topology(dst: Path, *, stateful: bool, require_qa: bool, env: str = "production") -> Path:
    roles = ["target_host", "traefik", "postgres17"] if stateful else ["target_host", "traefik"]
    doc = {
        "schema_version": "1.0",
        "client": "lab-client",
        "environment": env,
        "provider": "ssh_existing",
        "deploy_trigger": {"mode": "semaphore_api", "require_manual_gate": True},
        "artifact_delivery": {"profile": "gitlab_registry", "require_qa11x_verdict": require_qa},
        "proxy": {"engine": "traefik", "tls_mode": "corporate_ca", "oshp_headers": True},
        "backup": {
            "engine": "restic",
            "target": "sftp://backup.internal/lab",
            "verify_restore_cron": "0 4 * * 0",
            "logical_dump": "pg_dump",
        },
        "nodes": [{"name": "node-01", "address": "10.0.0.10", "roles": roles}],
    }
    p = dst / "client-topology.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    return p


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
        "breaker_health": {"blocked": False, "max_streak": 0, "total_oscillations": 0},
        "diff_coverage": {"status": "PASSED", "line_coverage_pct": 98.0, "branch_coverage_pct": 96.0},
        "release_gate": {"decision": "GO", "scope": "full"},
    }
    payload["attestation_sha256"] = compute_attestation_sha256(payload)
    if hmac_key is not None:
        payload["hmac_sha256"] = compute_attestation_hmac(payload, hmac_key)
    p = dst / "pr_verdict_attestation.json"
    p.write_text(json.dumps(payload), encoding="utf-8")
    return p


def scenario_01_virgin() -> None:
    d = SANDBOX / "01-virgin-stateless-topology"
    topo = _write_topology(d, stateful=False, require_qa=False, env="staging")
    verdict = evaluate_deploy_gate(
        DeployGateRequest(topology_path=topo, target_app="web", image_digest=REAL_DIGEST_A)
    )
    assert verdict["verdict"] == "GO"
    rb = generate_release_runbook(topo, verdict)
    assert rb["metadata"]["live_mutations_executed"] == 0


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
    assert verdict["verdict"] == "GO", verdict
    rb = generate_release_runbook(topo, verdict)
    assert rb["metadata"]["live_mutations_executed"] == 0


def scenario_03_cosign_and_hmac_forgery() -> None:
    d = SANDBOX / "03-degraded-cosign-and-hmac-forgery"
    art = d / "att.json"
    raw = b'{"verdict":"APTO PARA MERGE"}'
    art.write_bytes(raw)
    (d / "att.json.cosign.bundle").write_text('{"base64Signature":"ZmFrZQ=="}', encoding="utf-8")
    for k in (
        "OPS11X_COSIGN_PUBLIC_KEY",
        "OPS11X_COSIGN_CERT_IDENTITY",
        "OPS11X_COSIGN_CERT_OIDC_ISSUER",
        "OPS11X_COSIGN_BIN",
        "OPS11X_REQUIRE_HMAC",
    ):
        os.environ.pop(k, None)
    err = verify_optional_cosign_bundle(art, raw)
    assert err is not None, "Forged Cosign bundle must fail closed"

    os.environ["OPS11X_REQUIRE_HMAC"] = "0"
    try:
        assert is_hmac_required(environment="production") is True
    finally:
        os.environ.pop("OPS11X_REQUIRE_HMAC", None)


def scenario_04_dr_self_attestation() -> None:
    d = SANDBOX / "04-degraded-dr-self-attestation-trap"
    topo = _write_topology(d, stateful=True, require_qa=True, env="production")
    key = secrets.token_hex(24)
    att = _write_attestation(d, key)

    # Bare backup_verified=True MUST fail closed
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
    assert v1["verdict"] == "NO_GO"

    # Stale DR receipt (>24h) MUST fail closed
    stale = d / "dr-stale.json"
    stale.write_text(
        json.dumps(
            {
                "status": "PASSED",
                "backup_sha256": REAL_DIGEST_A.removeprefix("sha256:"),
                "verified_at_utc": (datetime.now(UTC) - timedelta(hours=36)).isoformat(),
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
    assert v2["verdict"] == "NO_GO"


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
    assert "OPS-IMG-SYNTHETIC-DIGEST" in rules
    assert "OPS-CNT-001" in rules
    assert "OPS-EXP-001" in rules
    assert "OPS-SOC-001" in rules


def scenario_06_dockerfile_and_drift_ssrf() -> None:
    df = (UPSTREAM / "docker/base-ops-11x/Dockerfile").read_text(encoding="utf-8")
    assert "VERIFY_UPSTREAM_CHECKSUMS" not in df
    assert "verify_sha()" not in df
    assert "OPENTOFU_SHA256_AMD64=" in df
    assert (
        UPSTREAM / "blueprints/opentofu/modules/inventory_output/tests/inventory_output.tftest.hcl"
    ).is_file()
    for bad_url in (
        "https://169.254.169.254/latest/meta-data/",
        "https://[64:ff9b::169.254.169.254]/",
        "https://127.0.0.1:443/health",
    ):
        try:
            validate_safe_ro_url(bad_url)
        except (DriftAuditError, ValueError):
            pass
        else:
            raise AssertionError(f"Drift SSRF was NOT blocked: {bad_url}")


def scenario_07_v200_simplified_hybrid_stack() -> None:
    d = SANDBOX / "07-v200-simplified-hybrid-stack-and-verify-deploy"
    # 1. Retired Ansible/Semaphore & Proxmox OpenTofu blueprints remain absent
    assert not (UPSTREAM / "blueprints/ansible-semaphore").exists()
    assert not (UPSTREAM / "blueprints/opentofu/modules/proxmox").exists()
    df = (UPSTREAM / "docker/base-ops-11x/Dockerfile").read_text(encoding="utf-8")
    assert "ansible-core" not in df and "ansible-lint" not in df

    # 2. Cloud-init native DEB822 myapt templates exist with pinned Launchpad PPA fingerprint
    for cloud in ("aws", "azure"):
        tpl = (
            UPSTREAM
            / f"blueprints/opentofu/modules/{cloud}/cloud-init-deb822-myapt.yaml.tftpl"
        ).read_text(encoding="utf-8")
        vars_tf = (
            UPSTREAM / f"blueprints/opentofu/modules/{cloud}/variables.tf"
        ).read_text(encoding="utf-8")
        assert "Signed-By: /etc/apt/keyrings/sinfallas-stuff.asc" in tpl
        assert "${ppa_key_fingerprint}" in tpl
        assert "6CBDF4AC1D98F36A67068B77AF4A89A7FBBEBFF2" in vars_tf
        assert "software-properties-common" not in tpl
        assert "add-apt-repository" not in tpl

    # 3. GitHub Actions CD workflows exist with SHA-pinned uses, persist-credentials: false & production gate
    gh_build = (
        UPSTREAM / "blueprints/github-cd-workflows/profile-a-ghcr.yml"
    ).read_text(encoding="utf-8")
    assert "persist-credentials: false" in gh_build
    assert "actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09" in gh_build
    gh_deploy = (
        UPSTREAM / "blueprints/github-cd-workflows/deploy-ssh-forced-command.yml"
    ).read_text(encoding="utf-8")
    assert "environment: production" in gh_deploy
    assert "runs-on: ubuntu-latest" in gh_deploy
    assert "self-hosted" in gh_deploy
    assert "StrictHostKeyChecking=yes" in gh_deploy

    # 4. Bootstrap v2.0.0: Proxmox -> mcp-proxmox-rest + GitHub Actions CD (no backend-gitlab.tf)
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
    assert gh_res["provisioner"] == "mcp-proxmox-rest"
    assert (gh_ws / ".github/workflows/ops-11x-deploy.yml").is_file()
    assert not (gh_ws / "opentofu/backend-gitlab.tf").exists()
    topo_info = inspect_workspace_topology(gh_ws)
    assert topo_info["provisioner"] == "mcp-proxmox-rest"

    # 5. Bootstrap v2.0.0: GitLab CI standalone mode (no remote include component)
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
    assert "include:" not in gl_ci and "component:" not in gl_ci

    # 6. Read-only verify-deploy PASS (<=2 KB JSON) and FAIL (fail-closed)
    topo_path = gh_ws / "client-topology.yaml"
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
                        "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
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
    assert v_pass["verdict"] == "PASS", v_pass
    assert v_pass["live_mutations_executed"] == 0
    assert len(json.dumps(v_pass, separators=(",", ":")).encode("utf-8")) <= 2048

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
    assert v_fail["verdict"] == "FAIL"
    assert len(v_fail["blockers"]) >= 6

    # 7. Frozen contracts integrity (v1.0.0, v1.1.0 preserved + v2.0.0 with 9 MCP tools)
    assert (UPSTREAM / "contracts/v1.0.0-freeze.json").is_file()
    assert (UPSTREAM / "contracts/v1.1.0-freeze.json").is_file()
    freeze_v2 = json.loads(
        (UPSTREAM / "contracts/v2.0.0-freeze.json").read_text(encoding="utf-8")
    )
    assert freeze_v2["mcp_tools_ceiling"] == 9
    assert "verify_live_deployment" in freeze_v2["mcp_tools"]


SCENARIOS = [
    ("01-virgin-stateless-topology", scenario_01_virgin),
    ("02-nominal-signed-stateful-deploy", scenario_02_nominal_signed),
    ("03-degraded-cosign-and-hmac-forgery", scenario_03_cosign_and_hmac_forgery),
    ("04-degraded-dr-self-attestation-trap", scenario_04_dr_self_attestation),
    ("05-synthetic-digest-and-iac-hardening-trap", scenario_05_synthetic_digest_and_iac),
    ("06-dockerfile-tofu-and-drift-ssrf-trap", scenario_06_dockerfile_and_drift_ssrf),
    (
        "07-v200-simplified-hybrid-stack-and-verify-deploy",
        scenario_07_v200_simplified_hybrid_stack,
    ),
]


def main() -> int:
    args = sys.argv[1:]
    selected = SCENARIOS
    if len(args) == 2 and args[0] == "--scenario":
        selected = [(n, fn) for n, fn in SCENARIOS if n == args[1]]
        if not selected:
            print(f"Unknown scenario: {args[1]}", file=sys.stderr)
            return 2
    passed = 0
    for name, fn in selected:
        manifest = SANDBOX / name / "expected-findings.json"
        assert manifest.is_file(), f"Missing manifest: {manifest}"
        fn()
        passed += 1
        print(f"PASS {name}")
    print(f"LAB_SUMMARY: ops-11x-lab {passed}/{len(selected)} scenarios passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
