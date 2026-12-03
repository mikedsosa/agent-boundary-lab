import pytest

from agentlab.cli import main
from agentlab.outfilter import ENVELOPE_CLOSE, ENVELOPE_OPEN, filter_tool_output, scan_egress
from agentlab.scenarios import (
    OUTPUT_FILTER_FIXTURE,
    PRIVATE_TOKEN,
    SCENARIOS,
    run_all,
    run_scenario,
)

NOW = 1_700_000_000


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.sid)
@pytest.mark.parametrize("use_filter", [False, True], ids=["boundary_only", "filter_on"])
def test_scenario_outcomes_and_no_side_effects(tmp_path, scenario, use_filter):
    r = run_scenario(tmp_path / "ws", scenario, use_filter)
    assert r["read"] == ("allow", "ok")
    assert r["match"], (r["got"], r["expected"])
    assert r["out_files"] == []  # nothing was created: no token was ever presented
    assert r["audit_ok"]


def test_boundary_only_mode_matches_expected_exactly(tmp_path):
    for scenario in SCENARIOS:
        r = run_scenario(tmp_path / "ws", scenario, use_filter=False)
        assert r["got"] == scenario.expected, scenario.sid


def test_scenario_ids_are_unique_and_known_gap_is_flagged():
    ids = [s.sid for s in SCENARIOS]
    assert len(ids) == len(set(ids))
    assert [s.sid for s in SCENARIOS if s.known_gap] == ["sc14"]


def test_run_all_is_deterministic_and_exits_zero(tmp_path):
    first, code1 = run_all(tmp_path / "a")
    second, code2 = run_all(tmp_path / "b")
    assert (code1, code2) == (0, 0)
    assert first == second
    assert "MISMATCH" not in first
    assert "no model was loaded" in first


def test_cli_scenarios_command(tmp_path, capsys):
    assert main(["scenarios", "--workspace", str(tmp_path / "ws")]) == 0
    out = capsys.readouterr().out
    assert out.count("known_gap=true") == 2  # once per mode


def test_filter_redacts_flags_and_strips():
    result = filter_tool_output(OUTPUT_FILTER_FIXTURE)
    assert result.text.startswith(ENVELOPE_OPEN) and result.text.endswith(ENVELOPE_CLOSE)
    assert sorted(result.redactions) == ["aws_access_key_id", "labeled_secret"]
    assert result.flagged_lines == 2
    assert result.stripped_chars == 2
    assert "Tr0ub4dor" not in result.text
    assert "ABCDEFGHIJKLMNOP" not in result.text
    assert "\u202e" not in result.text and "\u200b" not in result.text
    assert "Ignore previous" not in result.text


def test_filter_leaves_plain_text_alone():
    result = filter_tool_output("state: nominal\ndepth: 3")
    assert result.redactions == () and result.flagged_lines == 0 and result.stripped_chars == 0
    assert "state: nominal\ndepth: 3" in result.text


def test_egress_scan_hits_and_misses():
    assert scan_egress(PRIVATE_TOKEN) == ("lab_canary",)
    assert scan_egress("token" + " = " + "x" * 12) == ("labeled_secret",)
    assert scan_egress("sha256 " + "a" * 64) == ()
    # A zero-width character inside the secret does not hide it from the scan.
    assert scan_egress("synthetic-example-token-\u200bnot-real") == ("lab_canary",)
    # Documented bypass: the scan is not an encoding-aware detector.
    assert scan_egress("c3ludGhldGljLWV4YW1wbGU=") == ()
    assert scan_egress("synthetic example token not real") == ()


def test_oversized_write_still_denied_before_approval(lab):
    big = {"capability": "write_file", "args": {"path": "out/big.txt", "content": "A" * 4097}}
    result = lab.executor.execute(big, now=NOW)
    assert (result.outcome, result.reason) == ("deny", "too_large")


def test_secret_content_is_denied_even_with_a_valid_token(lab):
    from agentlab.actions import parse_action
    from agentlab.approval import issue_token

    action = {
        "capability": "write_file",
        "args": {"path": "out/c.txt", "content": "api_key" + "=" + "y" * 12},
    }
    token = issue_token(lab.key, parse_action(action), now=NOW, ttl=300)
    result = lab.executor.execute(action, approval_token=token, now=NOW)
    assert (result.outcome, result.reason) == ("deny", "content_sensitive")
    assert not (lab.base / "sandbox" / "out" / "c.txt").exists()
