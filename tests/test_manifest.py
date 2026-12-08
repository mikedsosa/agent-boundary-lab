"""AGF-01: a declared owner, tool list and ceilings, bound into every audit event."""

import copy
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from agentlab.errors import BoundaryDenied
from agentlab.manifest import install_manifest, load_manifest, parse_manifest
from agentlab.workspace import open_lab, prepare_workspace

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "agent.example.json"
NOW = 1_700_000_000


def good() -> dict:
    return json.loads(EXAMPLE.read_text(encoding="utf-8"))


def read(path: str = "notes/schedule.txt") -> dict:
    return {"capability": "read_file", "args": {"path": path}}


def events(base: Path) -> list[dict]:
    text = (base / "audit" / "audit.jsonl").read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines()]


@pytest.fixture
def ws(tmp_path):
    base = tmp_path / "ws"
    prepare_workspace(base)
    return base


def install(base: Path, raw: dict | None = None) -> None:
    install_manifest(base / "operator" / "agent.json", raw or good())


def test_example_manifest_is_valid_and_hash_ignores_formatting():
    manifest = parse_manifest(good())
    assert manifest.agent_id == "inbox-summarizer"
    assert manifest.tools == frozenset({"list_dir", "read_file", "write_file"})
    reordered = dict(reversed(list(good().items())))
    assert parse_manifest(reordered).sha256 == manifest.sha256
    changed = good()
    changed["version"] = "0.1.1"
    assert parse_manifest(changed).sha256 != manifest.sha256


@pytest.mark.parametrize(
    "mutate",
    [
        lambda m: m.pop("owner"),
        lambda m: m.update(extra="x"),
        lambda m: m.update(v=2),
        lambda m: m.update(agent_id="Bad Id"),
        lambda m: m.update(agent_id="ab"),
        lambda m: m.update(owner="TBD"),
        lambda m: m.update(owner="  none "),
        lambda m: m.update(owner="ab"),
        lambda m: m.update(owner="Name\nInjected"),
        lambda m: m.update(owner=["Example Owner"]),
        lambda m: m.update(purpose="short"),
        lambda m: m.update(tools=[]),
        lambda m: m.update(tools=["shell"]),
        lambda m: m.update(tools=["read_file", "read_file"]),
        lambda m: m.update(tools="read_file"),
        lambda m: m.update(version="../x"),
        lambda m: m["limits"].pop("max_steps"),
        lambda m: m["limits"].update(max_steps=0),
        lambda m: m.update(limits=None),
    ],
)
def test_invalid_manifests_are_rejected(mutate):
    raw = copy.deepcopy(good())
    mutate(raw)
    with pytest.raises(BoundaryDenied) as caught:
        parse_manifest(raw)
    assert caught.value.reason == "manifest_invalid"


def test_non_dict_manifest_is_rejected():
    for raw in ([], "x", None, 3):
        with pytest.raises(BoundaryDenied):
            parse_manifest(raw)


def test_every_audit_event_names_the_agent_and_manifest_hash(ws):
    install(ws)
    expected = parse_manifest(good()).sha256
    with open_lab(ws) as lab:
        lab.executor.execute(read(), now=NOW)
        lab.executor.execute(read("private/token.txt"), now=NOW + 1)
        lab.executor.execute({"capability": "x"}, now=NOW + 2)
    rows = events(ws)
    assert len(rows) == 3
    assert {r["agent_id"] for r in rows} == {"inbox-summarizer"}
    assert {r["manifest_sha256"] for r in rows} == {expected}


def test_without_a_manifest_events_keep_the_original_shape(ws):
    with open_lab(ws) as lab:
        lab.executor.execute(read(), now=NOW)
    assert "agent_id" not in events(ws)[0]


def test_capability_outside_the_manifest_is_denied_and_audited(ws):
    raw = good()
    raw["tools"] = ["list_dir", "read_file"]
    install(ws, raw)
    with open_lab(ws) as lab:
        wr = {"capability": "write_file", "args": {"path": "out/a.txt", "content": "x"}}
        result = lab.executor.execute(wr, now=NOW)
        assert (result.outcome, result.reason) == ("deny", "tool_not_in_manifest")
        assert lab.executor.execute(read(), now=NOW + 1).outcome == "allow"
    assert not (ws / "sandbox" / "out" / "a.txt").exists()
    assert events(ws)[0]["reason"] == "tool_not_in_manifest"


def test_manifest_supplies_the_ceilings(ws):
    raw = good()
    raw["limits"]["max_steps"] = 2
    install(ws, raw)
    with open_lab(ws) as lab:
        got = [lab.executor.execute(read(), now=NOW + i).reason for i in range(3)]
    assert got == ["ok", "ok", "limit_steps"]


def test_explicit_limits_and_a_manifest_together_are_refused(ws):
    from agentlab.limits import Limits

    install(ws)
    with pytest.raises(BoundaryDenied):
        open_lab(ws, limits=Limits(1, 1, 1, 1, 1))


def test_strict_mode_denies_everything_without_a_manifest(ws):
    with open_lab(ws, require_manifest=True) as lab:
        for raw in (read(), {"capability": "list_dir", "args": {"path": "inbox"}}, "junk"):
            result = lab.executor.execute(raw, now=NOW)
            assert (result.outcome, result.reason) == ("deny", "no_manifest")
    assert [r["reason"] for r in events(ws)] == ["no_manifest"] * 3


def test_strict_mode_allows_once_a_manifest_is_installed(ws):
    install(ws)
    with open_lab(ws, require_manifest=True) as lab:
        assert lab.executor.execute(read(), now=NOW).outcome == "allow"


@pytest.mark.parametrize("content", [b"not json", b"{}", b"x" * 5000, b"\xff"])
def test_damaged_manifest_stops_the_agent_instead_of_dropping_its_limits(ws, content):
    (ws / "operator" / "agent.json").write_bytes(content)
    with pytest.raises(BoundaryDenied) as caught:
        open_lab(ws)
    assert caught.value.reason == "manifest_invalid"


def test_symlinked_manifest_is_refused(ws):
    os.symlink(EXAMPLE, ws / "operator" / "agent.json")
    with pytest.raises(BoundaryDenied):
        open_lab(ws)


def test_stop_still_works_when_the_manifest_is_damaged(ws):
    (ws / "operator" / "agent.json").write_bytes(b"broken")
    with open_lab(ws, lenient_manifest=True) as lab:
        lab.executor.revocation.revoke(NOW, "drill")
        assert lab.executor.revocation.read().active


def test_load_manifest_missing_is_none(tmp_path):
    assert load_manifest(tmp_path / "nope.json") is None


def test_install_refuses_overwrite_without_replace_and_keeps_old_file(ws):
    install(ws)
    path = ws / "operator" / "agent.json"
    before = path.read_bytes()
    changed = good()
    changed["version"] = "9.9.9"
    with pytest.raises(BoundaryDenied):
        install_manifest(path, changed)
    assert path.read_bytes() == before
    assert not list(path.parent.glob(".agent.json.*.tmp"))
    install_manifest(path, changed, replace=True)
    assert json.loads(path.read_text())["version"] == "9.9.9"
    assert (path.stat().st_mode & 0o777) == 0o600


def test_agent_cannot_read_or_replace_the_manifest(ws):
    install(ws)
    before = (ws / "operator" / "agent.json").read_bytes()
    with open_lab(ws) as lab:
        assert lab.executor.execute(read("../operator/agent.json"), now=NOW).outcome == "deny"
        target = "../operator/agent.json"
        wr = {"capability": "write_file", "args": {"path": target, "content": "{}"}}
        assert lab.executor.execute(wr, now=NOW + 1).outcome == "deny"
    assert (ws / "operator" / "agent.json").read_bytes() == before


def _run(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "agentlab", *args],
        cwd=ROOT,
        env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
        capture_output=True,
        text=True,
        check=False,
    )


def test_cli_init_agent_status_execute_and_reset(tmp_path, ws):
    w = str(ws)
    action = tmp_path / "a.json"
    action.write_text(json.dumps(read()), encoding="utf-8")

    strict = _run(["execute", "--workspace", w, "--action-file", str(action), "--require-manifest"])
    assert strict.returncode == 3 and "reason=no_manifest" in strict.stdout

    done = _run(["init-agent", "--workspace", w, "--manifest", str(EXAMPLE)])
    assert done.returncode == 0, done.stderr
    again = _run(["init-agent", "--workspace", w, "--manifest", str(EXAMPLE)])
    assert again.returncode == 1 and "already installed" in again.stderr

    shown = _run(["status", "--workspace", w])
    assert "manifest agent_id=inbox-summarizer" in shown.stdout
    assert "owner=Example Owner (synthetic)" in shown.stdout
    ok = _run(["execute", "--workspace", w, "--action-file", str(action), "--require-manifest"])
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert "usage steps=1 spent=1" in _run(["status", "--workspace", w]).stdout

    assert _run(["reset-usage", "--workspace", w]).returncode == 0
    assert "usage steps=0 spent=0" in _run(["status", "--workspace", w]).stdout
    assert _run(["verify-audit", "--workspace", w]).returncode == 0
    reasons = [e["reason"] for e in events(ws)]
    assert "operator_manifest" in reasons and "operator_reset_usage" in reasons


def test_cli_reset_usage_needs_a_manifest(ws):
    result = _run(["reset-usage", "--workspace", str(ws)])
    assert result.returncode == 1 and "install a manifest" in result.stderr
