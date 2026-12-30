# SPDX-License-Identifier: MIT
"""Shared fixtures, manifest validators, and Scenarios 01..05 for ops-11x-lab."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import secrets
import shutil
import sys
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

UPSTREAM = Path(os.environ.get("LAB_UPSTREAM_DIR", "/upstream"))
SANDBOX = Path(os.environ.get("LAB_SANDBOX_DIR", "/sandbox"))
LAB_ROOT = Path(
    os.environ.get("LAB_ROOT_DIR", str(Path(__file__).resolve().parent.parent))
)
if str(UPSTREAM) not in sys.path:
    sys.path.insert(0, str(UPSTREAM))

from engine._deploy_cosign import validate_cosign_doc  # noqa: E402
from engine._deploy_crypto import (  # noqa: E402
    compute_attestation_hmac,
    compute_attestation_sha256,
)
from engine._deploy_sidecars import (  # noqa: E402
    is_hmac_required,
    verify_optional_cosign_bundle,
)
from engine._topology_schema import TopologyValidationError  # noqa: E402
from engine.audit_hardening import audit_workspace  # noqa: E402
from engine.deploy_gate import DeployGateRequest, evaluate_deploy_gate  # noqa: E402
from engine.inspect_topology import load_topology  # noqa: E402
from engine.runbook_gen import generate_release_runbook  # noqa: E402

REAL_DIGEST_A = (
    "sha256:85751f9af446c134c026868b32e38a75e1819ed0c7e51f35d3bef46cac344569"
)
REAL_DIGEST_B = (
    "sha256:0bec5531d169bbc5b78b3aee763870c6faef0faf4723aef985a1bfeeb9eac2fa"
)


class LabCheckError(RuntimeError):
    """Raised when a Ground-Truth invariant fails (never stripped by python3 -O)."""


def expect(condition: bool, message: str) -> None:
    if not condition:
        raise LabCheckError(message)


def _apply_env_map(values: dict[str, str | None]) -> None:
    for key, val in values.items():
        if val is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = val


@contextlib.contextmanager
def scoped_env(overrides: dict[str, str | None]) -> Iterator[None]:
    saved: dict[str, str | None] = {k: os.environ.get(k) for k in overrides}
    try:
        _apply_env_map(overrides)
        yield
    finally:
        _apply_env_map(saved)


def fresh_work_dir(scenario_name: str) -> Path:
    work = SANDBOX / scenario_name / "work"
    if work.is_symlink() or work.is_file():
        work.unlink()
    elif work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True, exist_ok=True)
    return work


def _collect_dict_keys(obj: Any, found: set[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            found.add(str(k))
            _collect_dict_keys(v, found)
    elif isinstance(obj, list):
        for item in obj:
            _collect_dict_keys(item, found)


def write_topology(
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


def write_attestation(
    dst: Path,
    hmac_key: str | None,
    *,
    filename: str = "pr_verdict_attestation.json",
    forged_hmac: str | None = None,
) -> Path:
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
    if forged_hmac is not None:
        payload["hmac_sha256"] = forged_hmac
    elif hmac_key is not None:
        payload["hmac_sha256"] = compute_attestation_hmac(payload, hmac_key)
    path = dst / filename
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def make_forged_sigstore_bundle(raw_bytes: bytes) -> dict[str, Any]:
    digest_b64 = base64.b64encode(hashlib.sha256(raw_bytes).digest()).decode("ascii")
    sig_b64 = base64.b64encode(b"forged-cosign-signature-payload").decode("ascii")
    return {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {"publicKey": {"hint": "lab-forged"}},
        "messageSignature": {
            "messageDigest": {"algorithm": "SHA2_256", "digest": digest_b64},
            "signature": sig_b64,
        },
    }


def load_and_validate_manifest(name: str) -> dict[str, Any]:
    manifest = SANDBOX / name / "expected-findings.json"
    expect(manifest.is_file(), f"Missing manifest: {manifest}")
    raw_data = json.loads(manifest.read_text(encoding="utf-8"))
    if not isinstance(raw_data, dict):
        raise LabCheckError(f"Manifest must be JSON object: {manifest}")
    data: dict[str, Any] = raw_data
    expect(
        data.get("schema_version") == "1.0.0",
        f"Unexpected schema_version in {manifest}: {data.get('schema_version')}",
    )
    expect(
        data.get("scenario") == name,
        f"Manifest scenario mismatch in {manifest}: {data.get('scenario')} != {name}",
    )
    expect(
        data.get("target") == "ops-11x",
        f"Unexpected manifest target in {manifest}: {data.get('target')}",
    )
    expect(
        data.get("expected_status") == "PASS",
        f"Unexpected expected_status in {manifest}: {data.get('expected_status')}",
    )
    return data


def scenario_01_virgin(work: Path, manifest: dict[str, Any]) -> None:
    topo = write_topology(work, stateful=False, require_qa=False, env="staging")
    verdict = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo, target_app="web", image_digest=REAL_DIGEST_A
        )
    )
    expect(
        verdict["verdict"] == manifest["expected_verdict"],
        f"Expected {manifest['expected_verdict']}, got {verdict}",
    )
    rb = generate_release_runbook(topo, verdict)
    expect(
        rb["metadata"]["live_mutations_executed"]
        == manifest["expected_live_mutations"],
        f"Expected 0 live mutations in runbook: {rb['metadata']}",
    )

    bad_topo = write_topology(
        work,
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
    expect(rejected, "v2.0 topology MUST reject retired deploy_trigger semaphore_api")


def scenario_02_nominal_signed(work: Path, manifest: dict[str, Any]) -> None:
    topo = write_topology(work, stateful=True, require_qa=True, env="production")
    key = secrets.token_hex(24)
    att = write_attestation(work, key)
    receipt = work / "dr_restore_report.json"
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
    expect(
        verdict["verdict"] == manifest["expected_verdict"],
        f"Expected {manifest['expected_verdict']}, got {verdict}",
    )
    rb = generate_release_runbook(topo, verdict)
    expect(
        rb["metadata"]["live_mutations_executed"]
        == manifest["expected_live_mutations"],
        f"Expected 0 live mutations in runbook: {rb['metadata']}",
    )


def _check_forged_hmac_and_cosign_gate(
    work: Path, topo: Path, expected_verdict: str, expected_cosign_err: str
) -> None:
    real_key = secrets.token_hex(24)
    forged_att = write_attestation(
        work,
        hmac_key=None,
        filename="forged_hmac_att.json",
        forged_hmac="f" * 64,
    )
    v_forged = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="api",
            image_digest=REAL_DIGEST_A,
            attestation_path=forged_att,
            hmac_key=real_key,
        )
    )
    expect(
        v_forged["verdict"] == expected_verdict,
        f"Forged HMAC must fail closed: {v_forged}",
    )
    forged_blockers = " ".join(v_forged.get("blockers", []))
    expect(
        "hmac_sha256 verification mismatch" in forged_blockers,
        f"Expected hmac_sha256 mismatch blocker, got: {forged_blockers!r}",
    )

    signed_att = write_attestation(
        work, hmac_key=real_key, filename="signed_with_forged_cosign.json"
    )
    bundle_path = work / "signed_with_forged_cosign.json.cosign.bundle"
    bundle_path.write_text(
        json.dumps(make_forged_sigstore_bundle(signed_att.read_bytes())),
        encoding="utf-8",
    )
    v_cosign = evaluate_deploy_gate(
        DeployGateRequest(
            topology_path=topo,
            target_app="api",
            image_digest=REAL_DIGEST_A,
            attestation_path=signed_att,
            hmac_key=real_key,
        )
    )
    expect(
        v_cosign["verdict"] == expected_verdict,
        f"Attestation with forged Cosign bundle must fail closed: {v_cosign}",
    )
    cosign_blockers = " ".join(v_cosign.get("blockers", []))
    expect(
        expected_cosign_err in cosign_blockers,
        f"Expected Cosign error {expected_cosign_err!r}, got: {cosign_blockers!r}",
    )


def scenario_03_cosign_and_hmac_forgery(work: Path, manifest: dict[str, Any]) -> None:
    art = work / "att.json"
    raw = b'{"verdict":"APTO PARA MERGE"}'
    art.write_bytes(raw)
    valid_envelope = make_forged_sigstore_bundle(raw)
    expect(
        validate_cosign_doc(valid_envelope, raw, "att.json.cosign.bundle") is None,
        "Structurally valid Sigstore bundle must pass envelope check to reach verifier",
    )
    (work / "att.json.cosign.bundle").write_text(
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
    expected_err = str(manifest["expected_cosign_error_substring"])
    topo = write_topology(work, stateful=False, require_qa=True, env="production")
    with scoped_env(cleared_env):
        err = verify_optional_cosign_bundle(art, raw)
        expect(
            err is not None and expected_err in err,
            f"Expected run_cosign_verify_blob error {expected_err!r}, got: {err!r}",
        )
        _check_forged_hmac_and_cosign_gate(
            work, topo, str(manifest["expected_verdict"]), expected_err
        )

    unsigned_att = write_attestation(work, hmac_key=None)
    bypass_env: dict[str, str | None] = {
        "OPS11X_REQUIRE_HMAC": "0",
        "OPS11X_ALLOW_UNSIGNED_ATTESTATION": "1",
        "QA11X_ATTESTATION_HMAC_KEY": None,
        "QA11X_ATTESTATION_KEY": None,
    }
    with scoped_env(bypass_env):
        expect(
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
        expect(
            verdict["verdict"] == manifest["expected_verdict"],
            f"Unsigned production attestation must fail closed: {verdict}",
        )
        unsigned_blockers = " ".join(verdict.get("blockers", []))
        expect(
            "HMAC" in unsigned_blockers,
            f"Expected HMAC blocker on unsigned production att: {unsigned_blockers!r}",
        )


def _assert_dr_blocked(
    req: DeployGateRequest, expected_verdict: str, expected_substr: str
) -> None:
    verdict = evaluate_deploy_gate(req)
    expect(
        verdict["verdict"] == expected_verdict,
        f"Expected {expected_verdict} for {expected_substr!r}, got {verdict}",
    )
    joined = " ".join(verdict.get("blockers", []))
    expect(
        expected_substr in joined,
        f"Expected blocker substring {expected_substr!r}, got {joined!r}",
    )


def scenario_04_dr_self_attestation(work: Path, manifest: dict[str, Any]) -> None:
    topo = write_topology(work, stateful=True, require_qa=True, env="production")
    key = secrets.token_hex(24)
    att = write_attestation(work, key)
    expected_verdict = str(manifest["expected_verdict"])
    substrings: list[str] = list(manifest["expected_blocker_substrings"])
    expect(
        len(substrings) == 3,
        f"Scenario 04 requires 3 expected_blocker_substrings, got {len(substrings)}",
    )

    _assert_dr_blocked(
        DeployGateRequest(
            topology_path=topo,
            target_app="api",
            image_digest=REAL_DIGEST_A,
            rollback_digest=REAL_DIGEST_B,
            attestation_path=att,
            backup_verified=True,
            hmac_key=key,
        ),
        expected_verdict,
        substrings[0],
    )

    stale = work / "dr-stale.json"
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
    _assert_dr_blocked(
        DeployGateRequest(
            topology_path=topo,
            target_app="api",
            image_digest=REAL_DIGEST_A,
            rollback_digest=REAL_DIGEST_B,
            attestation_path=att,
            backup_verified=True,
            dr_receipt_path=stale,
            hmac_key=key,
        ),
        expected_verdict,
        substrings[1],
    )

    dry_run = work / "dr-dry-run.json"
    dry_run.write_text(
        json.dumps(
            {
                "status": "PASSED",
                "dry_run": True,
                "backup_sha256": REAL_DIGEST_A.removeprefix("sha256:"),
                "verified_at_utc": datetime.now(UTC).isoformat(),
            }
        ),
        encoding="utf-8",
    )
    _assert_dr_blocked(
        DeployGateRequest(
            topology_path=topo,
            target_app="api",
            image_digest=REAL_DIGEST_A,
            rollback_digest=REAL_DIGEST_B,
            attestation_path=att,
            backup_verified=True,
            dr_receipt_path=dry_run,
            hmac_key=key,
        ),
        expected_verdict,
        substrings[2],
    )


def scenario_05_synthetic_digest_and_iac(work: Path, manifest: dict[str, Any]) -> None:
    bad_ws = work / "bad_ws"
    bad_ws.mkdir(parents=True, exist_ok=True)
    (bad_ws / "docker-compose.yml").write_text(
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
    sarif = audit_workspace(bad_ws)
    rules = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    for required_rule in manifest["expected_rules"]:
        expect(
            required_rule in rules,
            f"Missing expected SARIF rule {required_rule}; got {sorted(rules)}",
        )
    all_keys: set[str] = set()
    _collect_dict_keys(sarif, all_keys)
    leaked = all_keys.intersection(manifest["forbidden_sec06_keys"])
    expect(not leaked, f"SEC-06 forbidden keys leaked in SARIF: {sorted(leaked)}")
