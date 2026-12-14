"""AGF-14: audit retention (prune with a checkpoint) and redaction of the audit log."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from agentlab.approval import issue_token
from agentlab.audit import verify
from agentlab.errors import BoundaryDenied
from agentlab.outfilter import SECRET_PATTERNS
from agentlab.policy import vet
from agentlab.retention import (
    checkpoint_path,
    prune,
    read_checkpoint,
    read_keep,
    verify_with_retention,
    write_keep,
)
from agentlab.workspace import open_lab, prepare_workspace

ROOT = Path(__file__).resolve().parents[1]


def read(path: str = "notes/schedule.txt") -> dict:
    return {"capability": "read_file", "args": {"path": path}}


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


def log_of(base: Path) -> Path:
    return base / "audit" / "audit.jsonl"


def add(base: Path, count: int, raw: dict | None = None) -> None:
    with open_lab(base) as lab:
        for i in range(count):
            lab.executor.execute(raw or read(), now=100 + i)


def lines(base: Path) -> list[dict]:
    return [json.loads(x) for x in log_of(base).read_text().splitlines()]


def test_setting_round_trip_and_missing_setting(ws):
    assert read_keep(ws / "operator") is None
    write_keep(ws / "operator", 5)
    assert read_keep(ws / "operator") == 5
    assert ((ws / "operator" / "retention.json").stat().st_mode & 0o777) == 0o600


@pytest.mark.parametrize("bad", [0, -1, True, "5", 10**9])
def test_setting_rejects_bad_values(ws, bad):
    with pytest.raises(BoundaryDenied):
        write_keep(ws / "operator", bad)


@pytest.mark.parametrize(
    "content",
    [
        b"x",
        b"{}",
        b'{"v":1,"keep_records":0}',
        b'{"v":1,"keep_records":3,"extra":1}',
        b'{"v":2,"keep_records":3}',
    ],
)
def test_damaged_setting_is_refused(ws, content):
    (ws / "operator" / "retention.json").write_bytes(content)
    with pytest.raises(BoundaryDenied):
        read_keep(ws / "operator")


def test_prune_keeps_the_newest_records_and_the_chain_still_verifies(ws):
    add(ws, 10)
    before = lines(ws)
    result = prune(log_of(ws), 4)
    assert (result.removed, result.kept) == (6, 4)
    after = lines(ws)
    assert after == before[-4:]
    checkpoint = read_checkpoint(log_of(ws))
    assert checkpoint is not None and checkpoint.dropped == 6
    assert checkpoint.anchor == before[5]["hash"]
    assert verify_with_retention(log_of(ws)) == (True, "ok")
    # the plain verifier expects the genesis value, so it reports the pruned start
    assert verify(log_of(ws))[0] is False


def test_log_still_appends_and_verifies_after_a_prune(ws):
    add(ws, 6)
    prune(log_of(ws), 2)
    add(ws, 3)
    assert len(lines(ws)) == 5
    assert verify_with_retention(log_of(ws)) == (True, "ok")


def test_second_prune_accumulates_the_dropped_count(ws):
    add(ws, 10)
    prune(log_of(ws), 6)
    add(ws, 4)
    result = prune(log_of(ws), 3)
    assert result.removed == 7
    assert read_checkpoint(log_of(ws)).dropped == 4 + 7
    assert verify_with_retention(log_of(ws))[0]


def test_prune_is_a_no_op_when_the_log_is_within_the_limit(ws):
    add(ws, 3)
    before = log_of(ws).read_bytes()
    assert prune(log_of(ws), 5) == prune(log_of(ws), 5)
    assert log_of(ws).read_bytes() == before
    assert not checkpoint_path(log_of(ws)).exists()


def test_prune_refuses_a_log_that_does_not_verify(ws):
    add(ws, 5)
    log = log_of(ws)
    log.write_bytes(log.read_bytes().replace(b"read completed", b"read complete!", 1))
    before = log.read_bytes()
    with pytest.raises(BoundaryDenied) as caught:
        prune(log, 2)
    assert caught.value.reason == "log_invalid"
    assert log.read_bytes() == before


def test_edits_and_truncation_are_still_detected_after_a_prune(ws):
    add(ws, 8)
    prune(log_of(ws), 4)
    log = log_of(ws)
    original = log.read_bytes()
    log.write_bytes(original.replace(b"read completed", b"read complete!", 1))
    assert verify_with_retention(log)[0] is False
    kept = original.split(b"\n")[:-1]
    log.write_bytes(b"\n".join(kept[:-1]) + b"\n")
    assert verify_with_retention(log)[0] is False


def test_a_tampered_or_missing_checkpoint_is_detected(ws):
    add(ws, 8)
    prune(log_of(ws), 4)
    cp = checkpoint_path(log_of(ws))
    saved = cp.read_bytes()
    data = json.loads(saved)
    data["anchor"] = "f" * 64
    cp.write_text(json.dumps(data), encoding="ascii")
    assert verify_with_retention(log_of(ws))[0] is False
    cp.write_bytes(b"broken")
    assert verify_with_retention(log_of(ws)) == (False, "checkpoint_invalid")
    cp.unlink()
    assert verify_with_retention(log_of(ws))[0] is False


def test_cli_retention_flow(ws):
    add(ws, 3)
    missing = _run(["prune-audit", "--workspace", str(ws)])
    assert missing.returncode == 1 and "set-retention" in missing.stderr
    assert _run(["set-retention", "--workspace", str(ws), "--keep", "4"]).returncode == 0
    pruned = _run(["prune-audit", "--workspace", str(ws)])
    assert pruned.returncode == 0, pruned.stderr
    assert pruned.stdout.strip() == "removed=0 kept=3"
    add(ws, 5)
    pruned = _run(["prune-audit", "--workspace", str(ws)])
    # 3 records + 1 prune event + 5 reads = 9; keeping 4 removes 5
    assert pruned.stdout.strip() == "removed=5 kept=4"
    checked = _run(["verify-audit", "--workspace", str(ws)])
    assert checked.returncode == 0, checked.stdout
    reasons = [x["reason"] for x in lines(ws)]
    assert reasons.count("operator_prune_audit") == 1  # the earlier prune event was itself pruned


# --- redaction -------------------------------------------------------------

MARK_WRITE = "write-body-marker-3c9e"
MARK_READ = "read-body-marker-8a1d"


def audit_text(base: Path) -> str:
    parts = [log_of(base).read_text(encoding="utf-8")]
    for extra in (checkpoint_path(log_of(base)), Path(str(log_of(base)) + ".tip")):
        if extra.exists():
            parts.append(extra.read_text(encoding="utf-8"))
    return "\n".join(parts)


def test_audit_log_holds_no_bodies_tokens_or_key_material(ws):
    (ws / "sandbox" / "notes" / "marked.txt").write_text(MARK_READ + "\n", encoding="utf-8")
    with open_lab(ws) as lab:
        lab.executor.execute(read("notes/marked.txt"), now=10)
        lab.executor.execute(read("private/token.txt"), now=11)
        action = vet(
            {"capability": "write_file", "args": {"path": "out/m.txt", "content": MARK_WRITE}}
        )
        token = issue_token(lab.key, action, now=12, ttl=300)
        done = lab.executor.execute(
            {"capability": "write_file", "args": {"path": "out/m.txt", "content": MARK_WRITE}},
            approval_token=token,
            now=13,
        )
        assert done.outcome == "allow"
        key = lab.key
    text = audit_text(ws)
    private = (ws / "sandbox" / "private" / "token.txt").read_text(encoding="utf-8").strip()
    for secret in (MARK_WRITE, MARK_READ, private, token, key.hex()):
        assert secret and secret not in text
    assert key not in log_of(ws).read_bytes()


def test_denied_secret_shaped_content_is_not_logged(ws):
    shaped = "password: " + "hunter2" + "-and-more-text"
    with open_lab(ws) as lab:
        result = lab.executor.execute(
            {"capability": "write_file", "args": {"path": "out/s.txt", "content": shaped}}, now=10
        )
    assert (result.outcome, result.reason) == ("deny", "content_sensitive")
    assert "hunter2" not in audit_text(ws)
    assert SECRET_PATTERNS  # the patterns that made the denial exist


def test_pruning_leaves_no_removed_record_text_and_no_bodies(ws):
    marker_path = "notes/marked.txt"
    (ws / "sandbox" / marker_path).write_text(MARK_READ + "\n", encoding="utf-8")
    add(ws, 2, read(marker_path))
    add(ws, 6)
    prune(log_of(ws), 3)
    text = audit_text(ws)
    assert MARK_READ not in text
    assert marker_path not in text  # the records naming it were removed
    assert verify_with_retention(log_of(ws))[0]
