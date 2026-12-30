#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Ground-Truth verifier for ops-11x-lab (exercises real /upstream/engine :ro)."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import re
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from _lab_common import (
    LAB_ROOT,
    REAL_DIGEST_A,
    REAL_DIGEST_B,
    SANDBOX,
    UPSTREAM,
    expect,
    fresh_work_dir,
    load_and_validate_manifest,
    scenario_01_virgin,
    scenario_02_nominal_signed,
    scenario_03_cosign_and_hmac_forgery,
    scenario_04_dr_self_attestation,
    scenario_05_synthetic_digest_and_iac,
    write_topology,
)
from engine._deploy_sidecars import strict_json_loads
from engine._drift_ssrf import DriftAuditError, validate_safe_ro_url
from engine._fs_safe import read_regular_nofollow_bytes
from engine._github_rules import audit_github_workflow
from engine._sarif_rules import is_synthetic_sha256_hex
from engine.audit_drift import DriftOptions, audit_drift
from engine.audit_hardening import audit_workspace
from engine.bootstrap_ops import BootstrapOptions, bootstrap_workspace
from engine.cli import main as ops_cli_main
from engine.inspect_topology import inspect_workspace_topology
from engine.verify_deploy import VerifyDeployOptions, verify_deployment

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


def _verify_dockerfile_pins(df: str, expected_count: int) -> None:
    expect("VERIFY_UPSTREAM_CHECKSUMS" not in df, "TOFU toggle found in Dockerfile")
    expect("verify_sha()" not in df, "Legacy verify_sha() found in Dockerfile")
    verified = 0
    for binary in DOCKERFILE_PINNED_BINARIES:
        for arch in ("AMD64", "ARM64"):
            pat = rf"^ARG\s+{binary}_SHA256_{arch}=([a-f0-9]{{64}})\s*$"
            match = re.search(pat, df, flags=re.MULTILINE)
            expect(
                match is not None,
                f"Missing pinned SHA-256 ARG for {binary}_{arch} in Dockerfile",
            )
            if match is not None:
                expect(
                    not is_synthetic_sha256_hex(match.group(1)),
                    f"Synthetic SHA-256 detected for {binary}_{arch}",
                )
                verified += 1
    expect(
        verified == expected_count,
        f"Expected {expected_count} pinned digests, verified {verified}",
    )


def _verify_ssrf_and_offline_drift(work: Path, expected_rules: list[str]) -> None:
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
        expect(blocked, f"Drift SSRF was NOT blocked with SSRF_BLOCKED: {bad_url}")

    topo = write_topology(work, stateful=False, require_qa=False, env="production")
    obs_path = work / "degraded-drift-snapshot.json"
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
    for rule_id in expected_rules:
        expect(
            rule_id in drift_rules,
            f"Expected drift rule {rule_id}, got {sorted(drift_rules)}",
        )


def scenario_06_dockerfile_and_drift_ssrf(work: Path, manifest: dict[str, Any]) -> None:
    df = (UPSTREAM / "docker/base-ops-11x/Dockerfile").read_text(encoding="utf-8")
    _verify_dockerfile_pins(df, int(manifest["expected_pinned_binaries_count"]))

    tftest_path = (
        UPSTREAM
        / "blueprints/opentofu/modules/inventory_output"
        / "tests/inventory_output.tftest.hcl"
    )
    expect(tftest_path.is_file(), f"Missing OpenTofu contract test: {tftest_path}")
    tftest_text = tftest_path.read_text(encoding="utf-8")
    expect('run "' in tftest_text and "assert {" in tftest_text, "Shallow tftest file")
    expect(
        "hosts_inventory_ini" in tftest_text and "hosts_json" in tftest_text,
        "tftest missing inventory output assertions",
    )
    _verify_ssrf_and_offline_drift(work, list(manifest["expected_drift_rules"]))


def _check_cloud_init_templates() -> None:
    for cloud in ("aws", "azure"):
        tpl = (
            UPSTREAM
            / f"blueprints/opentofu/modules/{cloud}/cloud-init-deb822-myapt.yaml.tftpl"
        ).read_text(encoding="utf-8")
        vars_tf = (
            UPSTREAM / f"blueprints/opentofu/modules/{cloud}/variables.tf"
        ).read_text(encoding="utf-8")
        expect(
            "Signed-By: /etc/apt/keyrings/sinfallas-stuff.asc" in tpl,
            f"{cloud} cloud-init missing DEB822 Signed-By keyring",
        )
        expect("${ppa_key_fingerprint}" in tpl, f"{cloud} missing fingerprint var")
        expect(
            "6CBDF4AC1D98F36A67068B77AF4A89A7FBBEBFF2" in vars_tf,
            f"{cloud} variables.tf missing pinned Launchpad fingerprint",
        )
        expect(
            "software-properties-common" not in tpl and "add-apt-repository" not in tpl,
            f"{cloud} cloud-init must not use legacy add-apt-repository",
        )
        key_idx = tpl.find("-o /etc/apt/keyrings/sinfallas-stuff.asc")
        src_idx = tpl.find("/etc/apt/sources.list.d/sinfallas-stuff.sources")
        apt_idx = tpl.find("apt-get update")
        expect(
            0 <= key_idx < src_idx < apt_idx,
            f"{cloud} cloud-init must fetch keyring before sources & apt-get update",
        )


def _check_github_cd_blueprints() -> None:
    gh_dir = UPSTREAM / "blueprints/github-cd-workflows"
    gh_build = (gh_dir / "profile-a-ghcr.yml").read_text(encoding="utf-8")
    expect(
        "persist-credentials: false" in gh_build, "Missing persist-credentials: false"
    )
    expect(
        "actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09" in gh_build,
        "Missing SHA-40 pinned actions/checkout",
    )
    gh_deploy = (gh_dir / "deploy-ssh-forced-command.yml").read_text(encoding="utf-8")
    expect("environment: production" in gh_deploy, "Missing production env gate")
    expect("runs-on: ubuntu-24.04" in gh_deploy, "Missing pinned runs-on: ubuntu-24.04")
    expect(
        "runs-on: ubuntu-latest" not in gh_deploy,
        "Retired floating runs-on: ubuntu-latest must remain absent",
    )
    expect("self-hosted" in gh_deploy, "Missing self-hosted LAN runner support")
    expect(
        "StrictHostKeyChecking=yes" in gh_deploy, "Missing StrictHostKeyChecking=yes"
    )

    for wf_path in sorted(gh_dir.glob("*.yml")):
        hits = audit_github_workflow(
            f"blueprints/github-cd-workflows/{wf_path.name}",
            wf_path.read_text(encoding="utf-8"),
        )
        expect(
            not hits,
            f"GitHub CD blueprint {wf_path.name} failed audit_github_workflow: {hits}",
        )


def _check_bootstrap_and_cli(work: Path) -> Path:
    gh_ws = work / "ws-github-proxmox"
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
    expect(
        gh_res["provisioner"] == "mcp-proxmox-rest", f"Unexpected provisioner: {gh_res}"
    )
    expect(
        (gh_ws / ".github/workflows/ops-11x-deploy.yml").is_file(),
        "Missing GH deploy wf",
    )
    expect(
        not (gh_ws / "opentofu/backend-gitlab.tf").exists(), "Unexpected GitLab backend"
    )
    expect(
        inspect_workspace_topology(gh_ws)["provisioner"] == "mcp-proxmox-rest",
        "Topology inspect provisioner mismatch",
    )
    expect(
        not audit_workspace(gh_ws)["runs"][0]["results"],
        "Bootstrapped gh_ws failed self-audit",
    )

    gh_inc_ws = work / "ws-github-include"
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
    expect(
        "uses: tecno-consultores/ops-11x-templates/.github/workflows/" in gh_inc_wf,
        "github_actions include mode must reference ops-11x-templates workflows",
    )
    expect(
        not audit_workspace(gh_inc_ws)["runs"][0]["results"],
        "Bootstrapped gh_inc_ws failed self-audit",
    )

    gl_ws = work / "ws-gitlab-standalone"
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
    expect(
        "include:" not in gl_ci and "component:" not in gl_ci,
        "GitLab standalone mode must not contain remote includes",
    )
    expect(
        not audit_workspace(gl_ws)["runs"][0]["results"],
        "Bootstrapped gl_ws failed self-audit",
    )

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        cli_rc = ops_cli_main(["version", "--json"])
    expect(cli_rc == 0, f"ops-11x version --json returned {cli_rc}")
    cli_env = json.loads(buf.getvalue())
    expect(
        cli_env.get("status") == "PASS", f"Unexpected CLI version envelope: {cli_env}"
    )
    return gh_ws / "client-topology.yaml"


def _check_verify_deploy_pass_and_fail(
    work: Path, topo_path: Path, min_blockers: int
) -> None:
    obs_pass = work / "observed-pass.json"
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
    expect(
        v_pass["verdict"] == "PASS", f"Expected PASS from verify_deployment: {v_pass}"
    )
    expect(v_pass["live_mutations_executed"] == 0, "verify_deployment must not mutate")
    expect(
        len(json.dumps(v_pass, separators=(",", ":")).encode("utf-8")) <= 2048,
        "verify_deployment PASS JSON exceeded 2048 bytes",
    )

    obs_fail = work / "observed-fail.json"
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
    expect(
        v_fail["verdict"] == "FAIL", f"Expected FAIL from verify_deployment: {v_fail}"
    )
    expect(
        len(v_fail["blockers"]) >= min_blockers,
        f"Expected >={min_blockers} blockers, got {v_fail['blockers']}",
    )
    checks = v_fail.get("checks", {})
    expect(len(checks) == 4, f"Expected 4 check dimensions, got {checks}")
    for dim, status in checks.items():
        expect(status == "FAIL", f"Expected check {dim}==FAIL, got {status}")


def scenario_07_v200_simplified_hybrid_stack(
    work: Path, manifest: dict[str, Any]
) -> None:
    expect(
        not (UPSTREAM / "blueprints/ansible-semaphore").exists(),
        "Retired ansible-semaphore blueprint must remain absent",
    )
    expect(
        not (UPSTREAM / "blueprints/opentofu/modules/proxmox").exists(),
        "Retired proxmox OpenTofu module must remain absent",
    )
    df = (UPSTREAM / "docker/base-ops-11x/Dockerfile").read_text(encoding="utf-8")
    expect(
        "ansible-core" not in df and "ansible-lint" not in df,
        "Ansible packages must remain absent from base-ops-11x Dockerfile",
    )
    _check_cloud_init_templates()
    _check_github_cd_blueprints()
    topo_path = _check_bootstrap_and_cli(work)
    _check_verify_deploy_pass_and_fail(
        work, topo_path, int(manifest["expected_verify_fail_min_blockers"])
    )

    for ver in ("v1.0.0", "v1.1.0", "v2.0.0", "v2.1.0"):
        expect(
            (UPSTREAM / f"contracts/{ver}-freeze.json").is_file(),
            f"Missing frozen contract contracts/{ver}-freeze.json",
        )
    freeze_v2 = json.loads(
        (UPSTREAM / "contracts/v2.0.0-freeze.json").read_text(encoding="utf-8")
    )
    expect(
        freeze_v2["mcp_tools_ceiling"] == int(manifest["expected_mcp_tools_ceiling"]),
        "v2.0.0 MCP tool ceiling mismatch",
    )
    expect(
        "verify_live_deployment" in freeze_v2["mcp_tools"],
        "v2.0.0 contract missing verify_live_deployment",
    )


def _check_v210_freeze_hashes(manifest: dict[str, Any]) -> None:
    freeze = json.loads(
        (UPSTREAM / "contracts/v2.1.0-freeze.json").read_text(encoding="utf-8")
    )
    expect(
        freeze.get("release") == manifest["expected_release"],
        f"Unexpected release: {freeze.get('release')}",
    )
    expect(
        freeze.get("mcp_tools_ceiling") == int(manifest["expected_mcp_tools_ceiling"]),
        "v2.1.0 MCP tool ceiling mismatch",
    )
    tools: list[str] = list(freeze.get("mcp_tools", []))
    expect(set(tools) == EXPECTED_V210_MCP_TOOLS, "v2.1.0 mcp_tools set mismatch")
    expected_cat = hashlib.sha256(
        json.dumps(sorted(tools), separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    expect(
        freeze.get("mcp_tools_catalog_sha256") == expected_cat,
        "v2.1.0 mcp_tools_catalog_sha256 mismatch",
    )
    artifacts: dict[str, str] = freeze.get("artifacts_sha256", {})
    expected_count = int(manifest["expected_frozen_artifacts_count"])
    expect(
        len(artifacts) == expected_count,
        f"Expected {expected_count} frozen artifacts, got {len(artifacts)}",
    )
    for rel_path, expected_sha in artifacts.items():
        target = UPSTREAM / rel_path
        expect(target.is_file(), f"Frozen artifact missing: {rel_path}")
        actual_sha = hashlib.sha256(target.read_bytes()).hexdigest()
        expect(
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
    expect(rejected, failure_msg)


def _assert_rejects_bad_json(bad_json: str) -> None:
    _assert_raises_value_error(
        lambda: strict_json_loads(bad_json),
        "",
        f"strict_json_loads must reject {bad_json}",
    )


def _check_sec_path_and_strict_json(work: Path) -> None:
    victim = work / "victim.txt"
    victim.write_text("DO_NOT_OVERWRITE", encoding="utf-8")
    victim.chmod(0o644)
    sym = work / "link.txt"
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

    ws = work / "audit_ws"
    ws.mkdir(parents=True, exist_ok=True)
    out_sym = ws / "out.sarif"
    _reset_symlink(out_sym, victim)
    err_buf = io.StringIO()
    with contextlib.redirect_stderr(err_buf):
        rc = ops_cli_main(
            ["audit", "--workspace", str(ws), "--output", str(out_sym), "--json"]
        )
    expect(rc == 2, f"CLI audit --output symlink must fail closed (rc=2), got {rc}")
    expect(
        "SEC-PATH-01" in err_buf.getvalue(),
        f"Expected SEC-PATH-01 diagnostic on stderr, got: {err_buf.getvalue()!r}",
    )
    expect(
        victim.read_text(encoding="utf-8") == "DO_NOT_OVERWRITE",
        "CLI audit --output followed symlink and mutated victim file!",
    )

    for bad_json in ('{"a":1,"a":2}', '{"a":NaN}', '{"a":Infinity}', '{"a":-Infinity}'):
        _assert_rejects_bad_json(bad_json)


def _check_packaging_and_ci_gate_contracts() -> None:
    dg = (
        UPSTREAM / "packaging/deb-payloads/ops-11x-target-host/scripts/deploy-gate"
    ).read_text(encoding="utf-8")
    expect(
        'USE_SUDO_EXEC="${OPS11X_USE_SUDO_EXEC:-auto}"' in dg,
        "deploy-gate must default USE_SUDO_EXEC to auto",
    )
    sudoers = (
        UPSTREAM
        / "packaging/deb-payloads/ops-11x-target-host"
        / "files/90-ops-11x-deploy-gate.sudoers"
    ).read_text(encoding="utf-8")
    expect(
        "!requiretty" not in sudoers,
        "sudoers must not include Ubuntu 26.04 sudo-rs incompatible !requiretty",
    )
    tmpfiles = (
        UPSTREAM
        / "packaging/deb-payloads/ops-11x-target-host/files/ops-11x.tmpfiles.conf"
    ).read_text(encoding="utf-8")
    expect(
        "/run/ops-11x/deploy 0770" in tmpfiles
        and "/run/ops-11x/backup 0700" in tmpfiles,
        "ops-11x.tmpfiles.conf must isolate 0770 deploy & 0700 backup lock dirs",
    )

    for rel in (
        "blueprints/github-cd-workflows/ops-11x-qa-gate.yml",
        "blueprints/gitlab-cd-components/ops-11x-qa-gate.yml",
    ):
        text = (UPSTREAM / rel).read_text(encoding="utf-8")
        expect(
            bool(
                re.search(
                    r"sinfallas/base-ops-11x:2\.1\.\d+@sha256:[0-9a-f]{64}",
                    text,
                )
            ),
            f"{rel} must pin sinfallas/base-ops-11x:2.1.x@sha256:<64-hex>",
        )
        expect(
            '--dr-receipt "${OPS11X_DR_RECEIPT_PATH}" --backup-verified' in text,
            f"{rel} must pass --dr-receipt alongside --backup-verified",
        )
        expect(
            "OPS11X_REQUIRE_HMAC=1 requires attestation HMAC key" in text,
            f"{rel} must enforce OPS11X_REQUIRE_HMAC=1 fail-closed",
        )


def scenario_08_v210_security_hardening(work: Path, manifest: dict[str, Any]) -> None:
    _check_v210_freeze_hashes(manifest)
    _check_sec_path_and_strict_json(work)
    _check_packaging_and_ci_gate_contracts()


SCENARIOS: list[tuple[str, Callable[[Path, dict[str, Any]], None]]] = [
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


def _discover_disk_scenarios(scenarios_dir: Path) -> set[str]:
    found: set[str] = set()
    for entry in scenarios_dir.iterdir():
        if entry.is_dir() and (entry / "expected-findings.json").is_file():
            found.add(entry.name)
    return found


def _validate_runtime_dirs(*, verify_all_registered: bool) -> None:
    expect(UPSTREAM.is_dir(), f"Invalid LAB_UPSTREAM_DIR: {UPSTREAM}")
    expect(SANDBOX.is_dir(), f"Invalid LAB_SANDBOX_DIR: {SANDBOX}")
    if not verify_all_registered:
        return
    scenarios_dir = LAB_ROOT / "scenarios"
    expect(scenarios_dir.is_dir(), f"Missing scenarios dir: {scenarios_dir}")
    discovered = _discover_disk_scenarios(scenarios_dir)
    registered = {name for name, _ in SCENARIOS}
    expect(
        discovered == registered,
        f"Unregistered/missing scenarios: disk={sorted(discovered)} "
        f"registered={sorted(registered)}",
    )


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
) -> list[tuple[str, Callable[[Path, dict[str, Any]], None]]]:
    if not scenario_name:
        return SCENARIOS
    return [(n, fn) for n, fn in SCENARIOS if n == scenario_name]


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    selected = _select_scenarios(args.scenario)
    if not selected:
        print(f"Unknown scenario: {args.scenario}", file=sys.stderr)
        return 2
    _validate_runtime_dirs(verify_all_registered=not args.scenario)
    passed = 0
    for name, fn in selected:
        manifest = load_and_validate_manifest(name)
        work = fresh_work_dir(name)
        fn(work, manifest)
        passed += 1
        print(f"PASS {name}")
    print(f"LAB_SUMMARY: ops-11x-lab {passed}/{len(selected)} scenarios passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
