"""AGF-10: step, rate, cost and run-time ceilings are deterministic and audited."""

import json
import os
from pathlib import Path

import pytest

from agentlab.audit import verify
from agentlab.errors import BoundaryDenied
from agentlab.limits import COSTS, Limits, UsageStore, cost_of
from agentlab.workspace import open_lab

NOW = 1_700_000_000


def limits(**over) -> Limits:
    base = {
        "max_steps": 100,
        "window_seconds": 60,
        "max_per_window": 50,
        "budget_units": 1000,
        "max_run_seconds": 3600,
    }
    return Limits(**{**base, **over})


@pytest.fixture
def make(tmp_path):
    from agentlab.workspace import prepare_workspace

    opened = []

    def build(**over):
        base = tmp_path / "ws"
        if not base.exists():
            prepare_workspace(base)
        lab = open_lab(base, limits=limits(**over))
        opened.append(lab)
        return lab

    yield build
    for lab in opened:
        lab.close()


def read(path: str = "notes/schedule.txt") -> dict:
    return {"capability": "read_file", "args": {"path": path}}


def write(path: str, content: str = "hello") -> dict:
    return {"capability": "write_file", "args": {"path": path, "content": content}}


def usage(lab) -> dict:
    return lab.executor.usage.read()


def test_step_ceiling_denies_the_next_proposal_and_does_not_change_counters(make):
    lab = make(max_steps=3)
    got = [lab.executor.execute(read(), now=NOW + i) for i in range(5)]
    assert [(r.outcome, r.reason) for r in got] == [("allow", "ok")] * 3 + [
        ("deny", "limit_steps")
    ] * 2
    assert usage(lab)["steps"] == 3
    assert verify(lab.base / "audit" / "audit.jsonl")[0]


def test_rate_ceiling_is_per_window_and_recovers_when_the_window_moves(make):
    lab = make(max_per_window=2, window_seconds=10)
    assert lab.executor.execute(read(), now=NOW).outcome == "allow"
    assert lab.executor.execute(read(), now=NOW + 1).outcome == "allow"
    blocked = lab.executor.execute(read(), now=NOW + 2)
    assert (blocked.outcome, blocked.reason) == ("deny", "limit_rate")
    # the window is (now - 10, now]: both earlier calls still count at NOW + 9
    assert lab.executor.execute(read(), now=NOW + 9).reason == "limit_rate"
    # at NOW + 10 the first call has left the window, so one slot is free again
    assert lab.executor.execute(read(), now=NOW + 10).reason == "ok"
    assert lab.executor.execute(read(), now=NOW + 10).reason == "limit_rate"


def test_budget_ceiling_uses_the_cost_table(make):
    lab = make(budget_units=7)
    assert COSTS["write_file"] == 5 and COSTS["read_file"] == 1
    # a staged write (no token) is still a charged proposal
    assert lab.executor.execute(write("out/a.txt"), now=NOW).outcome == "needs_approval"
    assert usage(lab)["spent"] == 5
    assert lab.executor.execute(read(), now=NOW + 1).outcome == "allow"
    assert lab.executor.execute(read(), now=NOW + 2).outcome == "allow"
    over = lab.executor.execute(read(), now=NOW + 3)
    assert (over.outcome, over.reason) == ("deny", "limit_budget")
    assert usage(lab)["spent"] == 7


def test_run_time_ceiling_counts_from_the_first_charged_proposal(make):
    lab = make(max_run_seconds=100)
    assert lab.executor.execute(read(), now=NOW).outcome == "allow"
    assert lab.executor.execute(read(), now=NOW + 100).outcome == "allow"
    late = lab.executor.execute(read(), now=NOW + 101)
    assert (late.outcome, late.reason) == ("deny", "limit_run_time")


def test_denied_and_malformed_proposals_are_charged_too(make):
    lab = make(max_steps=4)
    for raw in (read("private/token.txt"), {"capability": "shell", "args": {}}, "junk"):
        lab.executor.execute(raw, now=NOW)
    assert usage(lab)["steps"] == 3
    assert lab.executor.execute(read(), now=NOW).outcome == "allow"
    assert lab.executor.execute(read(), now=NOW).reason == "limit_steps"


def test_limit_denial_is_audited_and_reveals_no_content(make):
    lab = make(max_steps=1)
    lab.executor.execute(read(), now=NOW)
    lab.executor.execute(read("private/token.txt"), now=NOW + 1)
    last = json.loads((lab.base / "audit" / "audit.jsonl").read_text().splitlines()[-1])
    assert (last["outcome"], last["reason"]) == ("deny", "limit_steps")
    assert last["content_len"] == 0 and last["content_sha256"] == ""


def test_stop_is_checked_before_a_charge(make):
    lab = make(max_steps=2)
    lab.executor.revocation.revoke(NOW, "drill")
    assert lab.executor.execute(read(), now=NOW + 1).reason == "revoked"
    assert usage(lab)["steps"] == 0


def test_counters_persist_across_reopen_and_reset_starts_a_new_run(make):
    lab = make(max_steps=2)
    lab.executor.execute(read(), now=NOW)
    lab.executor.execute(read(), now=NOW)
    lab.close()
    again = open_lab(lab.base, limits=limits(max_steps=2))
    try:
        assert again.executor.execute(read(), now=NOW).reason == "limit_steps"
        again.executor.usage.reset()
        assert again.executor.execute(read(), now=NOW).reason == "ok"
    finally:
        again.close()


@pytest.mark.parametrize(
    "content",
    [
        b"not json",
        b'{"v":1,"started":0,"steps":-1,"spent":0,"recent":[]}',
        b'{"v":1,"started":0,"steps":0,"spent":0,"recent":["x"]}',
        b'{"v":1,"started":0,"steps":0,"spent":0,"recent":[],"extra":1}',
        b'{"v":1,"started":0,"steps":0,"spent":0,"recent":[1,2,3,4,5,6]}',
        b"x" * 9000,
    ],
)
def test_unreadable_usage_fails_closed(make, content):
    lab = make(max_per_window=5)
    (lab.base / "operator" / "usage.json").write_bytes(content)
    result = lab.executor.execute(read(), now=NOW)
    assert (result.outcome, result.reason) == ("deny", "usage_unreadable")


def test_symlinked_usage_file_fails_closed(make):
    lab = make()
    os.symlink(lab.base / "outside" / "note.txt", lab.base / "operator" / "usage.json")
    result = lab.executor.execute(read(), now=NOW)
    assert (result.outcome, result.reason) == ("deny", "usage_unreadable")


@pytest.mark.parametrize(
    "bad",
    [
        {"max_steps": 0},
        {"max_steps": True},
        {"max_steps": "5"},
        {"window_seconds": 10**9},
        {"budget_units": -1},
    ],
)
def test_limits_reject_unbounded_or_wrong_typed_values(bad):
    with pytest.raises(BoundaryDenied):
        limits(**bad)


def test_from_dict_requires_exact_fields():
    good = limits().as_dict()
    assert Limits.from_dict(good) == limits()
    with pytest.raises(BoundaryDenied):
        Limits.from_dict({**good, "extra": 1})
    with pytest.raises(BoundaryDenied):
        Limits.from_dict({k: v for k, v in good.items() if k != "max_steps"})
    with pytest.raises(BoundaryDenied):
        Limits.from_dict([])


def test_cost_of_unknown_or_malformed_is_one():
    assert cost_of("junk") == 1
    assert cost_of({"capability": ["x"]}) == 1
    assert cost_of({"capability": "write_file"}) == 5


def test_usage_file_is_private_and_state_is_bounded(make):
    lab = make(max_per_window=3, window_seconds=1000)
    for i in range(10):
        lab.executor.execute(read(), now=NOW + i)
    path = lab.base / "operator" / "usage.json"
    assert (path.stat().st_mode & 0o777) == 0o600
    assert len(json.loads(path.read_text())["recent"]) <= 3


def test_charge_rejects_bad_arguments(tmp_path: Path):
    store = UsageStore(tmp_path / "u.json", limits())
    for now, cost in ((-1, 1), (1, 0), ("1", 1)):
        with pytest.raises(BoundaryDenied):
            store.charge(now, cost)
