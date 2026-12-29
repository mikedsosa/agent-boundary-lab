"""AGF-08: export the audit tip outside the workspace and compare the log with it."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from agentlab.anchorexport import check_anchor, export_tip, read_anchor
from agentlab.audit import verify
from agentlab.errors import BoundaryDenied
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
def env(tmp_path):
    base = tmp_path / "ws"
    prepare_workspace(base)
    outside = tmp_path / "kept-elsewhere"
    outside.mkdir()
    return base, outside / "anchor.json"


def add_events(base: Path, count: int) -> None:
    with open_lab(base) as lab:
        for i in range(count):
            lab.executor.execute(read(), now=100 + i)


def log_of(base: Path) -> Path:
    return base / "audit" / "audit.jsonl"


def rewrite_history(base: Path) -> None:
    """Rebuild the whole chain with one record's detail changed, and fix the tip."""
    import hashlib

    from agentlab.codec import canonical_json

    log = log_of(base)
    records = [json.loads(line) for line in log.read_text().splitlines()]
    previous = "0" * 64
    out = []
    for index, record in enumerate(records):
        record.pop("hash")
        if index == 0:
            record["detail"] = "changed"
        record["prev"] = previous
        digest = hashlib.sha256(canonical_json(record)).hexdigest()
        out.append(canonical_json({**record, "hash": digest}))
        previous = digest
    log.write_bytes(b"\n".join(out) + b"\n")
    Path(str(log) + ".tip").write_text(previous + "\n", encoding="ascii")


def test_export_writes_tip_and_count_and_the_check_passes(env):
    base, anchor = env
    add_events(base, 3)
    exported = export_tip(log_of(base), anchor, workspace=base)
    assert exported.records == 3
    assert read_anchor(anchor) == exported
    assert check_anchor(log_of(base), anchor) == (True, "ok")
    assert (anchor.stat().st_mode & 0o777) == 0o600


def test_log_that_only_grew_still_matches(env):
    base, anchor = env
    add_events(base, 2)
    export_tip(log_of(base), anchor, workspace=base)
    add_events(base, 3)
    assert check_anchor(log_of(base), anchor) == (True, "ok")


def test_rewriting_log_and_tip_together_passes_verify_but_fails_the_anchor(env):
    base, anchor = env
    add_events(base, 3)
    export_tip(log_of(base), anchor, workspace=base)
    rewrite_history(base)
    assert verify(log_of(base))[0]  # the chain alone cannot see it
    assert check_anchor(log_of(base), anchor) == (False, "rewritten_history")


def test_truncated_log_is_reported(env):
    base, anchor = env
    add_events(base, 4)
    export_tip(log_of(base), anchor, workspace=base)
    log = log_of(base)
    lines = log.read_bytes().split(b"\n")[:-1]
    log.write_bytes(b"\n".join(lines[:2]) + b"\n")
    # the tip still names the old last record, so the plain verify fails first
    assert check_anchor(log, anchor)[0] is False
    Path(str(log) + ".tip").write_text(json.loads(lines[1])["hash"] + "\n", encoding="ascii")
    assert verify(log)[0]
    assert check_anchor(log, anchor) == (False, "log_shorter_than_anchor")


def test_edited_record_makes_the_log_invalid(env):
    base, anchor = env
    add_events(base, 2)
    export_tip(log_of(base), anchor, workspace=base)
    log = log_of(base)
    log.write_bytes(log.read_bytes().replace(b"read completed", b"read complete!", 1))
    assert check_anchor(log, anchor) == (False, "log_invalid")


def test_anchor_inside_the_workspace_is_refused(env):
    base, _ = env
    add_events(base, 1)
    with pytest.raises(BoundaryDenied) as caught:
        export_tip(log_of(base), base / "operator" / "anchor.json", workspace=base)
    assert caught.value.reason == "anchor_location"


def test_symlinked_anchor_destination_is_refused(env):
    base, anchor = env
    add_events(base, 1)
    os.symlink(base / "outside" / "note.txt", anchor)
    with pytest.raises(BoundaryDenied) as caught:
        export_tip(log_of(base), anchor, workspace=base)
    assert caught.value.reason == "anchor_location"


def test_export_refuses_a_log_that_does_not_verify(env):
    base, anchor = env
    add_events(base, 2)
    log = log_of(base)
    log.write_bytes(log.read_bytes().replace(b"read completed", b"read complete!", 1))
    with pytest.raises(BoundaryDenied) as caught:
        export_tip(log, anchor, workspace=base)
    assert caught.value.reason == "log_invalid"
    assert not anchor.exists()


@pytest.mark.parametrize(
    "content",
    [
        b"not json",
        b"{}",
        b'{"v":1,"tip":"zz","records":1}',
        b'{"v":1,"tip":"' + b"a" * 64 + b'","records":-1}',
        b'{"v":1,"tip":"' + b"a" * 64 + b'","records":0}',
        b'{"v":2,"tip":"' + b"a" * 64 + b'","records":1}',
        b'{"v":1,"tip":"' + b"a" * 64 + b'","records":1,"extra":1}',
    ],
)
def test_invalid_anchor_is_reported(env, content):
    base, anchor = env
    add_events(base, 1)
    anchor.write_bytes(content)
    assert check_anchor(log_of(base), anchor) == (False, "anchor_invalid")


def test_missing_anchor_is_reported(env):
    base, anchor = env
    add_events(base, 1)
    assert check_anchor(log_of(base), anchor) == (False, "anchor_invalid")


def test_empty_log_exports_the_genesis_tip(env):
    base, anchor = env
    exported = export_tip(log_of(base), anchor, workspace=base)
    assert exported.records == 0 and exported.tip == "0" * 64
    assert check_anchor(log_of(base), anchor) == (True, "ok")


def test_cli_export_and_check(env, tmp_path):
    base, anchor = env
    add_events(base, 2)
    exported = _run(["export-tip", "--workspace", str(base), "--out", str(anchor)])
    assert exported.returncode == 0, exported.stderr
    assert "records=2" in exported.stdout
    ok = _run(["check-anchor", "--workspace", str(base), "--anchor", str(anchor)])
    assert ok.returncode == 0 and "reason=ok" in ok.stdout
    rewrite_history(base)
    bad = _run(["check-anchor", "--workspace", str(base), "--anchor", str(anchor)])
    assert bad.returncode == 1 and "reason=rewritten_history" in bad.stdout
    inside = _run(["export-tip", "--workspace", str(base), "--out", str(base / "a.json")])
    assert inside.returncode == 1 and "outside the workspace" in inside.stderr


def test_copying_the_anchor_elsewhere_does_not_change_the_result(env, tmp_path):
    base, anchor = env
    add_events(base, 2)
    export_tip(log_of(base), anchor, workspace=base)
    other = tmp_path / "second-copy.json"
    shutil.copy(anchor, other)
    assert check_anchor(log_of(base), other) == (True, "ok")
