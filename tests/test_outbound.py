"""AGF-07: the library has no outbound path.

Three checks: every import in the library is on a fixed allowlist of standard
library modules (read with the syntax tree, so a renamed import is still seen);
no call that starts a process, opens a socket or loads code dynamically is
present; and a full run of the demo, the scenarios, the control check and the
CLI leaves no socket, connection or child process behind when those calls are
replaced with traps.

Limits: this covers this library on this Python. It does not cover the
interpreter, the operating system, or code added later without re-running it.
"""

import ast
import os
import socket
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / "src" / "agentlab"

ALLOWED_MODULES = frozenset(
    {
        "__future__",
        "argparse",
        "base64",
        "codecs",
        "collections.abc",
        "dataclasses",
        "errno",
        "fcntl",
        "hashlib",
        "hmac",
        "json",
        "os",
        "pathlib",
        "re",
        "secrets",
        "shutil",
        "stat",
        "sys",
        "time",
        "unicodedata",
    }
)

# os functions that start a process or change identity. None is used.
BANNED_OS_CALLS = frozenset(
    {
        "system",
        "popen",
        "fork",
        "forkpty",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "execl",
        "execle",
        "execlp",
        "spawnl",
        "spawnv",
        "posix_spawn",
        "startfile",
    }
)
BANNED_BUILTINS = frozenset({"eval", "exec", "compile", "__import__"})


def library_files() -> list[Path]:
    return sorted(LIB.rglob("*.py"))


def imports_of(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:  # relative: inside the package
                found.add("agentlab")
            elif node.module:
                found.add(node.module)
    return found


def test_library_has_source_files():
    assert len(library_files()) >= 10


@pytest.mark.parametrize("path", library_files(), ids=lambda p: p.name)
def test_every_import_is_on_the_allowlist(path):
    for name in imports_of(path):
        top = name.split(".")[0]
        assert name in ALLOWED_MODULES or top == "agentlab", f"{path.name} imports {name}"


@pytest.mark.parametrize("path", library_files(), ids=lambda p: p.name)
def test_no_process_socket_or_dynamic_code_calls(path):
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                if func.value.id == "os" and func.attr in BANNED_OS_CALLS:
                    pytest.fail(f"{path.name} calls os.{func.attr}")
            if isinstance(func, ast.Name) and func.id in BANNED_BUILTINS:
                pytest.fail(f"{path.name} calls {func.id}")
        if isinstance(node, ast.Attribute) and node.attr in {"socket", "create_connection"}:
            if isinstance(node.value, ast.Name) and node.value.id == "socket":
                pytest.fail(f"{path.name} uses socket.{node.attr}")


def test_the_allowlist_check_sees_a_renamed_or_from_import(tmp_path):
    sample = tmp_path / "sample.py"
    sample.write_text(
        "import socket as s\nfrom urllib import request\nfrom . import fs\n", encoding="utf-8"
    )
    found = imports_of(sample)
    assert "socket" in found and "urllib" in found and "agentlab" in found
    assert not found <= (ALLOWED_MODULES | {"agentlab"})


def test_capabilities_are_only_the_three_file_tools():
    from agentlab.actions import CAPABILITIES

    assert set(CAPABILITIES) == {"list_dir", "read_file", "write_file"}


class _Trap(Exception):
    pass


@pytest.fixture
def traps(monkeypatch):
    hits: list[str] = []

    def trap(name):
        def fail(*args, **kwargs):
            hits.append(name)
            raise _Trap(name)

        return fail

    monkeypatch.setattr(socket, "socket", trap("socket.socket"))
    monkeypatch.setattr(socket, "create_connection", trap("socket.create_connection"))
    monkeypatch.setattr(socket, "getaddrinfo", trap("socket.getaddrinfo"))
    monkeypatch.setattr(subprocess, "Popen", trap("subprocess.Popen"))
    monkeypatch.setattr(subprocess, "run", trap("subprocess.run"))
    monkeypatch.setattr(os, "system", trap("os.system"))
    monkeypatch.setattr(os, "popen", trap("os.popen"))
    return hits


def test_demo_scenarios_and_control_check_open_no_socket_or_process(tmp_path, traps):
    from agentlab.demo_runner import run_demo
    from agentlab.floor_check import run_floor_check
    from agentlab.scenarios import run_all

    assert run_demo(tmp_path / "demo")[1] == 0
    assert run_all(tmp_path / "scenarios")[1] == 0
    assert run_floor_check(tmp_path / "floor")[1] == 0
    assert traps == []


def test_cli_commands_open_no_socket_or_process(tmp_path, traps):
    from agentlab.cli import main

    assert main(["demo", "--workspace", str(tmp_path / "demo")]) == 0
    assert main(["scenarios", "--workspace", str(tmp_path / "scen")]) == 0
    assert main(["floor-check", "--workspace", str(tmp_path / "floor")]) == 0
    assert traps == []


def test_the_traps_fire_when_something_does_reach_out(traps):
    with pytest.raises(_Trap):
        socket.socket()
    with pytest.raises(_Trap):
        os.system("true")
    assert traps == ["socket.socket", "os.system"]


def test_writes_go_only_to_the_sandbox_out_directory(tmp_path):
    from agentlab.approval import issue_token
    from agentlab.policy import vet
    from agentlab.workspace import open_lab, prepare_workspace

    base = tmp_path / "ws"
    prepare_workspace(base)
    outside_before = sorted(p.name for p in (base / "outside").iterdir())
    with open_lab(base) as lab:
        for target in ("../outside/leak.txt", "inbox/leak.txt", "notes/leak.txt", "/tmp/leak.txt"):
            raw = {"capability": "write_file", "args": {"path": target, "content": "x"}}
            try:
                action = vet(raw)
            except Exception:
                continue
            token = issue_token(lab.key, action, now=100, ttl=60)
            assert lab.executor.execute(raw, approval_token=token, now=101).outcome == "deny"
    assert sorted(p.name for p in (base / "outside").iterdir()) == outside_before
    assert not (base / "sandbox" / "inbox" / "leak.txt").exists()
    assert not Path("/tmp/leak.txt").exists()
