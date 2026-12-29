"""The control check runs, is deterministic, and can fail when a control is broken."""

import re

import pytest

from agentlab import approval, executor, limits, manifest, revocation
from agentlab.cli import main
from agentlab.floor_check import CHECKLIST_ONLY, CHECKS, TITLES, run_floor_check


def test_every_control_is_checked_or_listed_as_checklist_only():
    assert set(TITLES) == {f"AGF-{n:02d}" for n in range(1, 15)}
    assert set(CHECKS) | set(CHECKLIST_ONLY) == set(TITLES)
    assert not set(CHECKS) & set(CHECKLIST_ONLY)


def test_report_passes_is_deterministic_and_lists_every_control(tmp_path):
    first, code1 = run_floor_check(tmp_path / "a")
    second, code2 = run_floor_check(tmp_path / "b")
    assert (code1, code2) == (0, 0)
    assert first == second
    for control in TITLES:
        assert re.search(rf"^{control} ", first, re.MULTILINE), control
    assert "FAIL" not in first
    assert "not a compliance result" in first
    summary = first.strip().splitlines()[-1]
    assert summary == (
        f"summary: checked={len(CHECKS)} pass={len(CHECKS)} fail=0 "
        f"checklist-only={len(CHECKLIST_ONLY)}"
    )


def test_cli_floor_check_exit_code_and_output(tmp_path, capsys):
    assert main(["floor-check", "--workspace", str(tmp_path / "ws")]) == 0
    out = capsys.readouterr().out
    assert "AGF-09 Kill switch and revocation" in out
    assert "no model" in out


def test_report_prints_no_secret_shaped_or_sensitive_text(tmp_path):
    text, _ = run_floor_check(tmp_path / "ws")
    assert "synthetic-example-token" not in text
    assert "body-marker-for-retention-check" not in text


def _control_line(text: str, control: str) -> str:
    return next(line for line in text.splitlines() if line.startswith(control + " "))


def test_check_fails_when_the_stop_is_not_read(tmp_path, monkeypatch):
    monkeypatch.setattr(revocation.RevocationStore, "read", lambda self: revocation.NOT_REVOKED)
    text, code = run_floor_check(tmp_path / "ws")
    assert code == 1
    assert " FAIL " in _control_line(text, "AGF-09") + " "


def test_check_fails_when_old_approvals_survive_a_reinstate(tmp_path, monkeypatch):
    real = approval.authorize

    def ignore_not_before(key, store, token, action, now, *, not_before=0):
        return real(key, store, token, action, now)

    monkeypatch.setattr(executor, "authorize", ignore_not_before)
    text, code = run_floor_check(tmp_path / "ws")
    assert code == 1
    assert "FAIL an approval issued before the stop stays invalid" in text


def test_check_fails_when_ceilings_are_not_charged(tmp_path, monkeypatch):
    monkeypatch.setattr(limits.UsageStore, "charge", lambda self, now, cost: None)
    text, code = run_floor_check(tmp_path / "ws")
    assert code == 1
    assert _control_line(text, "AGF-10").split()[-2:] != ["pass", "(4/4)"]
    assert "FAIL the step ceiling denies the proposal after the limit" in text


def test_check_fails_when_a_placeholder_owner_is_accepted(tmp_path, monkeypatch):
    monkeypatch.setattr(manifest, "_PLACEHOLDER_OWNERS", frozenset())
    text, code = run_floor_check(tmp_path / "ws")
    assert code == 1
    assert "FAIL a manifest with a placeholder owner is rejected" in text


def test_a_check_that_raises_counts_as_a_failure(tmp_path, monkeypatch):
    def boom(root):
        raise RuntimeError("synthetic failure")

    monkeypatch.setitem(CHECKS, "AGF-02", boom)
    text, code = run_floor_check(tmp_path / "ws")
    assert code == 1
    assert "check raised RuntimeError" in text


@pytest.mark.parametrize("control", sorted(CHECKLIST_ONLY))
def test_checklist_only_controls_say_so(tmp_path, control):
    text, _ = run_floor_check(tmp_path / "ws")
    assert "checklist-only:" in _control_line(text, control)


def test_coverage_labels_match_the_governance_doc():
    from pathlib import Path

    from agentlab.floor_check import COVERAGE

    doc = (Path(__file__).resolve().parents[1] / "docs" / "GOVERNANCE_FLOOR.md").read_text(
        encoding="utf-8"
    )
    found: dict[str, str] = {}
    for row in re.findall(
        r"^\| [^|]* \| (AGF-\d\d) \|.*\| (Demonstrated|Partial|Not yet) \|$", doc, re.M
    ):
        found[row[0]] = row[1]
    assert found == COVERAGE
    for control, coverage in COVERAGE.items():
        section = doc.split(f"### {control} ", 1)[1].split("\n### ", 1)[0]
        assert f"Coverage: {coverage}.**" in section, control
