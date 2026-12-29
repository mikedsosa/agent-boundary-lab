"""AGF-11: the policy snapshot, the recorded baseline and drift detection."""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from agentlab import actions, limits, paths
from agentlab.policysnap import Baseline, BaselineStore, compare, policy_sha256, policy_snapshot
from agentlab.workspace import open_lab, prepare_workspace

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "agent.example.json"
NOW = 1_700_000_000


def read(path: str = "notes/schedule.txt") -> dict:
    return {"capability": "read_file", "args": {"path": path}}


def events(base: Path) -> list[dict]:
    text = (base / "audit" / "audit.jsonl").read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines()]


def _run(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "agentlab", *args],
        cwd=ROOT,
        env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.fixture
def ws(tmp_path):
    base = tmp_path / "ws"
    prepare_workspace(base)
    return base


def test_snapshot_is_deterministic_and_lists_the_allowlist_and_policy():
    first, second = policy_snapshot(), policy_snapshot()
    assert first == second
    assert policy_sha256() == policy_sha256()
    assert set(first["capabilities"]) == set(actions.CAPABILITIES)
    assert first["read_roots"] == sorted(paths.READ_ROOTS)
    assert first["write_root"] == paths.WRITE_ROOT
    assert first["max_bytes"] == paths.MAX_BYTES


def test_policy_change_changes_the_hash(monkeypatch):
    before = policy_sha256()
    monkeypatch.setattr(paths, "READ_ROOTS", frozenset({"inbox", "notes", "private"}))
    assert policy_sha256() != before


def test_capability_change_changes_the_hash(monkeypatch):
    before = policy_sha256()
    widened = dict(actions.CAPABILITIES)
    widened["shell"] = frozenset({"command"})
    monkeypatch.setattr("agentlab.policysnap.CAPABILITIES", widened)
    assert policy_sha256() != before


def test_cost_table_change_changes_the_hash(monkeypatch):
    before = policy_sha256()
    monkeypatch.setattr("agentlab.policysnap.COSTS", {**limits.COSTS, "write_file": 1})
    assert policy_sha256() != before


def test_compare_names_what_drifted():
    base = Baseline("a" * 64, "b" * 64)
    assert compare(base, "a" * 64, "b" * 64) == []
    assert compare(base, "c" * 64, "b" * 64) == ["policy"]
    assert compare(base, "a" * 64, "c" * 64) == ["manifest"]
    assert compare(base, "c" * 64, "d" * 64) == ["policy", "manifest"]


def test_no_baseline_means_no_enforcement(ws):
    with open_lab(ws) as lab:
        assert lab.executor.baseline.read() is None
        assert lab.executor.execute(read(), now=NOW).outcome == "allow"


def test_policy_drift_denies_every_action_and_is_audited(ws, monkeypatch):
    with open_lab(ws) as lab:
        lab.executor.baseline.accept(policy_sha256(), "")
        assert lab.executor.execute(read(), now=NOW).outcome == "allow"
    monkeypatch.setattr(paths, "MAX_BYTES", 8192)
    with open_lab(ws) as lab:
        for raw in (read(), {"capability": "list_dir", "args": {"path": "inbox"}}, "junk"):
            result = lab.executor.execute(raw, now=NOW + 1)
            assert (result.outcome, result.reason) == ("deny", "policy_drift")
    assert [e["reason"] for e in events(ws)][-3:] == ["policy_drift"] * 3


def test_manifest_drift_is_denied_until_the_operator_accepts_it(ws):
    from agentlab.manifest import install_manifest

    install_manifest(ws / "operator" / "agent.json", json.loads(EXAMPLE.read_text()))
    assert _run(["accept-baseline", "--workspace", str(ws)]).returncode == 0
    with open_lab(ws) as lab:
        assert lab.executor.execute(read(), now=NOW).outcome == "allow"
    changed = json.loads(EXAMPLE.read_text())
    changed["version"] = "0.2.0"
    install_manifest(ws / "operator" / "agent.json", changed, replace=True)
    with open_lab(ws) as lab:
        result = lab.executor.execute(read(), now=NOW + 1)
        assert (result.outcome, result.reason) == ("deny", "manifest_drift")
    check = _run(["drift-check", "--workspace", str(ws)])
    assert check.returncode == 1 and "drift=manifest" in check.stdout
    assert _run(["accept-baseline", "--workspace", str(ws)]).returncode == 0
    with open_lab(ws) as lab:
        assert lab.executor.execute(read(), now=NOW + 2).outcome == "allow"
    reasons = [e["reason"] for e in events(ws)]
    assert reasons.count("operator_accept_baseline") == 2
    assert "operator_drift_check" in reasons


def test_removing_a_manifest_that_the_baseline_recorded_is_drift(ws):
    from agentlab.manifest import install_manifest

    install_manifest(ws / "operator" / "agent.json", json.loads(EXAMPLE.read_text()))
    assert _run(["accept-baseline", "--workspace", str(ws)]).returncode == 0
    (ws / "operator" / "agent.json").unlink()
    with open_lab(ws) as lab:
        assert lab.executor.execute(read(), now=NOW).reason == "manifest_drift"


def test_stop_is_checked_before_drift(ws, monkeypatch):
    with open_lab(ws) as lab:
        lab.executor.baseline.accept("0" * 64, "")
        lab.executor.revocation.revoke(NOW, "drill")
        assert lab.executor.execute(read(), now=NOW + 1).reason == "revoked"


@pytest.mark.parametrize(
    "content",
    [
        b"not json",
        b"{}",
        b'{"v":1,"policy_sha256":"zz","manifest_sha256":""}',
        b'{"v":1,"policy_sha256":"' + b"a" * 64 + b'","manifest_sha256":"","extra":1}',
        b"x" * 3000,
    ],
)
def test_damaged_baseline_fails_closed(ws, content):
    (ws / "operator" / "baseline.json").write_bytes(content)
    with open_lab(ws) as lab:
        result = lab.executor.execute(read(), now=NOW)
    assert (result.outcome, result.reason) == ("deny", "baseline_invalid")


def test_symlinked_baseline_fails_closed(ws):
    os.symlink(EXAMPLE, ws / "operator" / "baseline.json")
    with open_lab(ws) as lab:
        assert lab.executor.execute(read(), now=NOW).reason == "baseline_invalid"


def test_baseline_file_is_private(ws):
    store = BaselineStore(ws / "operator" / "baseline.json")
    store.accept("a" * 64, "")
    assert (store.path.stat().st_mode & 0o777) == 0o600
    assert not list(store.path.parent.glob(".baseline.json.*.tmp"))


def test_agent_cannot_name_the_baseline(ws):
    with open_lab(ws) as lab:
        assert lab.executor.execute(read("../operator/baseline.json"), now=NOW).outcome == "deny"
        target = "../operator/baseline.json"
        wr = {"capability": "write_file", "args": {"path": target, "content": "{}"}}
        assert lab.executor.execute(wr, now=NOW + 1).outcome == "deny"
    assert not (ws / "operator" / "baseline.json").exists()


def test_cli_drift_check_reports_none_and_unknown(ws):
    unknown = _run(["drift-check", "--workspace", str(ws)])
    assert unknown.returncode == 1 and "drift=unknown reason=no_baseline" in unknown.stdout
    accepted = _run(["accept-baseline", "--workspace", str(ws)])
    assert accepted.returncode == 0, accepted.stderr
    clean = _run(["drift-check", "--workspace", str(ws)])
    assert clean.returncode == 0 and "drift=none" in clean.stdout
    assert re.search(r"^policy_sha256=[0-9a-f]{64}$", clean.stdout, re.M)
    assert _run(["verify-audit", "--workspace", str(ws)]).returncode == 0
    reasons = [e["reason"] for e in events(ws)]
    assert reasons == ["operator_drift_check", "operator_accept_baseline", "operator_drift_check"]


# Pinned hash of the policy snapshot. If this fails, an allowlist or policy constant
# changed. Review the change, then update this value in the same commit.
PINNED_POLICY_SHA256 = "c730c268fb90889eecd43aee255d593972f641b7d5dd3f76e17cc9809d6af9e2"


def test_policy_snapshot_matches_the_pinned_hash():
    assert policy_sha256() == PINNED_POLICY_SHA256, (
        "an allowlist or policy constant changed: review it and update PINNED_POLICY_SHA256"
    )


def test_accept_baseline_records_what_it_replaced(ws):
    first = _run(["accept-baseline", "--workspace", str(ws)])
    assert "replaced: none" in first.stdout
    second = _run(["accept-baseline", "--workspace", str(ws)])
    assert "replaced: none" in second.stdout
    store = BaselineStore(ws / "operator" / "baseline.json")
    store.accept("0" * 64, "")
    third = _run(["accept-baseline", "--workspace", str(ws)])
    assert "replaced: policy" in third.stdout
    details = [e["detail"] for e in events(ws) if e["reason"] == "operator_accept_baseline"]
    assert details[-1] == "operator accepted the baseline; replaced: policy"


def test_drift_denial_is_audited_with_agent_fields_when_a_manifest_is_installed(ws):
    from agentlab.manifest import install_manifest

    install_manifest(ws / "operator" / "agent.json", json.loads(EXAMPLE.read_text()))
    with open_lab(ws) as lab:
        lab.executor.baseline.accept("0" * 64, lab.executor.manifest.sha256)
        assert lab.executor.execute(read(), now=NOW).reason == "policy_drift"
    assert events(ws)[-1]["agent_id"] == "inbox-summarizer"
