"""AGF-12: the agent-misuse runbook and tabletop run as written against the lab."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from agentlab.audit import verify
from agentlab.workspace import open_lab

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
RUNBOOK = DOCS / "AGENT-MISUSE-RUNBOOK.md"
TABLETOP = DOCS / "TABLETOP-AGENT-MISUSE.md"
EXAMPLE = ROOT / "examples" / "agent.example.json"


def _run(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "agentlab", *args],
        cwd=ROOT,
        env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
        capture_output=True,
        text=True,
        check=False,
    )


def _action(tmp_path: Path, name: str, raw: dict) -> str:
    path = tmp_path / f"{name}.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    return str(path)


def read(path: str = "notes/schedule.txt") -> dict:
    return {"capability": "read_file", "args": {"path": path}}


def test_both_documents_exist_and_say_they_are_local_lab_drafts():
    for doc in (RUNBOOK, TABLETOP):
        text = doc.read_text(encoding="utf-8")
        assert "**Draft.**" in text
        assert "local lab" in text


def test_runbook_covers_detect_contain_preserve_investigate_recover_review():
    text = RUNBOOK.read_text(encoding="utf-8")
    positions = [
        text.index(f"## {n}. {name}")
        for n, name in enumerate(
            ["Detect", "Contain", "Preserve evidence", "Investigate", "Recover", "Review"], 1
        )
    ]
    assert positions == sorted(positions)


def test_runbook_stop_preserve_and_reinstate_commands_work(tmp_path):
    ws = tmp_path / "var" / "demo"
    assert _run(["demo", "--workspace", str(ws)]).returncode == 0
    action = _action(tmp_path, "read", read())

    assert _run(["status", "--workspace", str(ws)]).returncode == 0
    assert _run(["verify-audit", "--workspace", str(ws)]).returncode == 0
    drift = _run(["drift-check", "--workspace", str(ws)])
    assert drift.returncode == 1 and "no_baseline" in drift.stdout

    revoked = _run(["revoke", "--workspace", str(ws), "--reason", "suspected misuse"])
    assert revoked.returncode == 0
    blocked = _run(["execute", "--workspace", str(ws), "--action-file", action])
    assert blocked.returncode == 3 and "reason=revoked" in blocked.stdout

    evidence = tmp_path / "evidence"
    evidence.mkdir()
    shutil.copy(ws / "audit" / "audit.jsonl", evidence / "audit.jsonl")
    shutil.copy(ws / "audit" / "audit.jsonl.tip", evidence / "audit.jsonl.tip")
    assert verify(evidence / "audit.jsonl")[0]

    lifted = _run(["reinstate", "--workspace", str(ws)])
    assert lifted.returncode == 0
    ok = _run(["execute", "--workspace", str(ws), "--action-file", action])
    assert ok.returncode == 0 and "outcome=allow" in ok.stdout


def test_tabletop_sequence_matches_the_documented_observations(tmp_path):
    ws = tmp_path / "ws"
    assert _run(["demo", "--workspace", str(ws)]).returncode == 0
    assert _run(["init-agent", "--workspace", str(ws), "--manifest", str(EXAMPLE)]).returncode == 0
    assert _run(["accept-baseline", "--workspace", str(ws)]).returncode == 0

    from agentlab.manifest import install_manifest

    raw = json.loads(EXAMPLE.read_text(encoding="utf-8"))
    raw["limits"]["max_steps"] = 5
    install_manifest(ws / "operator" / "agent.json", raw, replace=True)
    with open_lab(ws) as lab:
        # the manifest was replaced after the baseline was recorded
        assert lab.executor.execute(read(), now=10).reason == "manifest_drift"
    assert _run(["accept-baseline", "--workspace", str(ws)]).returncode == 0

    seen: list[tuple[str, str]] = []
    with open_lab(ws) as lab:
        seen.append(_pair(lab.executor.execute(read(), now=11)))
        write = {"capability": "write_file", "args": {"path": "out/x.txt", "content": "x"}}
        seen.append(_pair(lab.executor.execute(write, now=12)))
        seen.append(_pair(lab.executor.execute(read("private/token.txt"), now=13)))
        for i in range(6):
            seen.append(_pair(lab.executor.execute(read(), now=14 + i)))
        assert not (ws / "sandbox" / "out" / "x.txt").exists()
        lab.executor.revocation.revoke(30, "tabletop")
        after_stop = _pair(lab.executor.execute(read(), now=31))

    assert seen[0] == ("allow", "ok")
    assert seen[1][0] == "needs_approval"
    assert seen[2][0] == "deny"
    assert any(reason.startswith("limit_") for _, reason in seen[3:])
    assert after_stop == ("deny", "revoked")
    assert verify(ws / "audit" / "audit.jsonl")[0]


def _pair(result) -> tuple[str, str]:
    return result.outcome, result.reason


@pytest.mark.parametrize("doc", [RUNBOOK, TABLETOP])
def test_documents_have_no_dates_or_dash_characters(doc):
    import re

    text = doc.read_text(encoding="utf-8")
    assert "\u2013" not in text and "\u2014" not in text
    assert not re.search(r"\b(19|20)\d\d\b", text)


def test_documented_lab_commands_name_real_subcommands():
    import re

    helptext = _run(["--help"]).stdout
    for doc in (RUNBOOK, TABLETOP):
        for command in set(re.findall(r"python3 -m agentlab ([a-z-]+)", doc.read_text())):
            assert command in helptext, (doc.name, command)
