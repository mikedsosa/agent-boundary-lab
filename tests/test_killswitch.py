"""AGF-09: the operator stop is read before every action and voids pending approvals."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from agentlab.approval import issue_token
from agentlab.audit import verify
from agentlab.errors import BoundaryDenied
from agentlab.planner import summary_write
from agentlab.policy import vet
from agentlab.revocation import RevocationStore

ROOT = Path(__file__).resolve().parents[1]
NOW = 1_700_000_000


def read(path: str = "notes/schedule.txt") -> dict:
    return {"capability": "read_file", "args": {"path": path}}


def listing() -> dict:
    return {"capability": "list_dir", "args": {"path": "inbox"}}


def state_path(lab) -> Path:
    return lab.base / "operator" / "revocation.json"


def events(lab) -> list[dict]:
    lines = (lab.base / "audit" / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines]


def test_no_stop_means_actions_run_as_before(lab):
    assert lab.executor.revocation.read().active is False
    assert lab.executor.execute(read(), now=NOW).outcome == "allow"
    assert not state_path(lab).exists()


def test_stop_applies_to_the_very_next_action_on_the_same_executor(lab):
    assert lab.executor.execute(read(), now=NOW).reason == "ok"
    lab.executor.revocation.revoke(NOW + 1, "drill")
    for raw in (read(), listing(), summary_write(), {"nonsense": True}):
        result = lab.executor.execute(raw, now=NOW + 2)
        assert (result.outcome, result.reason) == ("deny", "revoked")
    assert verify(lab.base / "audit" / "audit.jsonl")[0]
    assert [e["reason"] for e in events(lab)][-4:] == ["revoked"] * 4


def test_valid_token_does_not_work_while_stopped_and_creates_nothing(lab):
    action = vet(summary_write())
    token = issue_token(lab.key, action, now=NOW, ttl=300)
    lab.executor.revocation.revoke(NOW + 1, "drill")
    result = lab.executor.execute(summary_write(), approval_token=token, now=NOW + 2)
    assert (result.outcome, result.reason) == ("deny", "revoked")
    assert list((lab.base / "sandbox" / "out").iterdir()) == []


def test_pending_approval_stays_invalid_after_reinstate(lab):
    action = vet(summary_write())
    pending = issue_token(lab.key, action, now=NOW, ttl=600)
    lab.executor.revocation.revoke(NOW + 10, "drill")
    lab.executor.revocation.reinstate(NOW + 20)
    assert lab.executor.execute(read(), now=NOW + 21).outcome == "allow"
    stale = lab.executor.execute(summary_write(), approval_token=pending, now=NOW + 21)
    assert (stale.outcome, stale.reason) == ("deny", "approval_revoked")
    assert list((lab.base / "sandbox" / "out").iterdir()) == []
    fresh = issue_token(lab.key, action, now=NOW + 22, ttl=600)
    done = lab.executor.execute(summary_write(), approval_token=fresh, now=NOW + 23)
    assert (done.outcome, done.reason) == ("allow", "ok")


def test_revoke_is_idempotent_and_reinstate_without_stop_is_a_no_op(lab):
    store = lab.executor.revocation
    assert store.reinstate(NOW).active is False
    assert not state_path(lab).exists()
    first = store.revoke(NOW, "first reason")
    second = store.revoke(NOW + 50, "other reason")
    assert second == first
    assert (second.since, second.reason) == (NOW, "first reason")


@pytest.mark.parametrize(
    "content",
    [
        b"not json",
        b"{}",
        b'{"v":1,"active":"yes","not_before":0,"since":0,"reason":""}',
        b'{"v":1,"active":false,"not_before":-1,"since":0,"reason":""}',
        b'{"v":1,"active":false,"not_before":0,"since":0,"reason":"x","extra":1}',
        b"\xff\xfe",
        b"x" * 2000,
    ],
)
def test_unreadable_state_fails_closed(lab, content):
    state_path(lab).write_bytes(content)
    result = lab.executor.execute(read(), now=NOW)
    assert (result.outcome, result.reason) == ("deny", "revocation_unreadable")


def test_symlinked_state_fails_closed(lab):
    target = lab.base / "outside" / "note.txt"
    os.symlink(target, state_path(lab))
    result = lab.executor.execute(read(), now=NOW)
    assert (result.outcome, result.reason) == ("deny", "revocation_unreadable")


def test_directory_in_place_of_state_fails_closed(lab):
    state_path(lab).mkdir()
    result = lab.executor.execute(read(), now=NOW)
    assert (result.outcome, result.reason) == ("deny", "revocation_unreadable")


def test_agent_cannot_name_the_state_file(lab):
    for target in ("../operator/revocation.json", "operator/revocation.json"):
        result = lab.executor.execute(read(target), now=NOW)
        assert result.outcome == "deny"
    result = lab.executor.execute(
        {
            "capability": "write_file",
            "args": {"path": "../operator/revocation.json", "content": "{}"},
        },
        now=NOW,
    )
    assert result.outcome == "deny"
    assert not state_path(lab).exists()


def test_state_file_is_private_and_reason_is_bounded(lab):
    store = lab.executor.revocation
    store.revoke(NOW, "drill")
    assert (state_path(lab).stat().st_mode & 0o777) == 0o600
    with pytest.raises(BoundaryDenied):
        RevocationStore(lab.base / "operator" / "other.json").revoke(NOW, "x" * 101)
    with pytest.raises(BoundaryDenied):
        RevocationStore(lab.base / "operator" / "other.json").revoke(NOW, "bad\nreason")


def test_denial_while_stopped_is_audited_without_content(lab):
    lab.executor.revocation.revoke(NOW, "drill")
    lab.executor.execute(read("private/token.txt"), now=NOW + 1)
    last = events(lab)[-1]
    assert (last["outcome"], last["reason"]) == ("deny", "revoked")
    assert last["content_len"] == 0 and last["content_sha256"] == ""


def _run(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "agentlab", *args],
        cwd=ROOT,
        env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
        capture_output=True,
        text=True,
        check=False,
    )


def test_cli_revoke_execute_approve_reinstate(tmp_path, lab):
    ws = str(lab.base)
    action_file = tmp_path / "action.json"
    action_file.write_text(json.dumps(read()), encoding="utf-8")
    write_file = tmp_path / "write.json"
    write_file.write_text(json.dumps(summary_write()), encoding="utf-8")

    assert _run(["status", "--workspace", ws]).stdout.startswith("active=false")
    revoked = _run(["revoke", "--workspace", ws, "--reason", "drill"])
    assert revoked.returncode == 0, revoked.stderr
    assert "active=true" in revoked.stdout
    shown = _run(["status", "--workspace", ws])
    assert "active=true" in shown.stdout and "reason=drill" in shown.stdout

    blocked = _run(["execute", "--workspace", ws, "--action-file", str(action_file)])
    assert blocked.returncode == 3
    assert "reason=revoked" in blocked.stdout
    approve = _run(["approve", "--workspace", ws, "--action-file", str(write_file), "--confirm"])
    assert approve.returncode == 1 and "revoked" in approve.stderr

    lifted = _run(["reinstate", "--workspace", ws])
    assert lifted.returncode == 0, lifted.stderr
    assert "active=false" in lifted.stdout
    ok = _run(["execute", "--workspace", ws, "--action-file", str(action_file)])
    assert ok.returncode == 0 and "outcome=allow" in ok.stdout

    chain = _run(["verify-audit", "--workspace", ws])
    assert chain.returncode == 0, chain.stdout
    reasons = [e["reason"] for e in events(lab)]
    assert "operator_revoke" in reasons and "operator_reinstate" in reasons


def test_revoke_and_reinstate_in_the_same_second_still_refuse_the_old_token(lab):
    # Times are whole seconds, so a token issued, revoked and reinstated within
    # one second must still be refused once the stop is lifted.
    action = vet(summary_write())
    old = issue_token(lab.key, action, now=NOW, ttl=600)
    store = lab.executor.revocation
    store.revoke(NOW, "drill")
    store.reinstate(NOW)
    stale = lab.executor.execute(summary_write(), approval_token=old, now=NOW + 1)
    assert (stale.outcome, stale.reason) == ("deny", "approval_revoked")
    assert list((lab.base / "sandbox" / "out").iterdir()) == []


def test_token_issued_in_the_same_second_as_the_reinstate_is_refused_but_the_next_second_works(lab):
    action = vet(summary_write())
    store = lab.executor.revocation
    store.revoke(NOW, "drill")
    store.reinstate(NOW + 10)
    same_second = issue_token(lab.key, action, now=NOW + 10, ttl=600)
    refused = lab.executor.execute(summary_write(), approval_token=same_second, now=NOW + 11)
    assert (refused.outcome, refused.reason) == ("deny", "approval_revoked")
    next_second = issue_token(lab.key, action, now=NOW + 11, ttl=600)
    done = lab.executor.execute(summary_write(), approval_token=next_second, now=NOW + 12)
    assert (done.outcome, done.reason) == ("allow", "ok")
