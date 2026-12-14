"""AGF-03: approvals are signed with a key derived for one agent id."""

import json
import os
import shutil
from pathlib import Path

import pytest

from agentlab.agentkey import agent_key_path, derive_agent_key
from agentlab.approval import issue_token
from agentlab.manifest import install_manifest
from agentlab.planner import summary_write
from agentlab.policy import vet
from agentlab.workspace import open_lab, prepare_workspace

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "agent.example.json"
NOW = 1_700_000_000


def manifest_for(agent_id: str) -> dict:
    raw = json.loads(EXAMPLE.read_text(encoding="utf-8"))
    raw["agent_id"] = agent_id
    return raw


@pytest.fixture
def make(tmp_path):
    opened = []

    def build(name: str, agent_id: str | None, master: bytes | None = None):
        base = tmp_path / name
        prepare_workspace(base)
        if master is not None:
            (base / "operator" / "approval.key").write_bytes(master)
            os.chmod(base / "operator" / "approval.key", 0o600)
        if agent_id is not None:
            install_manifest(base / "operator" / "agent.json", manifest_for(agent_id))
        lab = open_lab(base)
        opened.append(lab)
        return lab

    yield build
    for lab in opened:
        lab.close()


def master_of(lab) -> bytes:
    return (lab.base / "operator" / "approval.key").read_bytes()


def approved_write(lab, token: str, now: int = NOW + 1):
    return lab.executor.execute(summary_write(), approval_token=token, now=now)


def test_derivation_is_deterministic_and_differs_per_agent_and_master():
    master = bytes(range(32))
    a1 = derive_agent_key(master, "agent-one")
    assert a1 == derive_agent_key(master, "agent-one")
    assert a1 != derive_agent_key(master, "agent-two")
    assert a1 != master
    assert a1 != derive_agent_key(bytes(reversed(range(32))), "agent-one")
    assert len(a1) == 32


def test_without_a_manifest_the_master_key_still_signs(make):
    lab = make("plain", None)
    assert lab.key == master_of(lab)
    assert not (lab.base / "operator" / "agent-keys").exists()


def test_with_a_manifest_the_signing_key_is_the_derived_agent_key(make):
    lab = make("a", "agent-one")
    expected = derive_agent_key(master_of(lab), "agent-one")
    assert lab.key == expected
    assert lab.executor.key == expected
    stored = agent_key_path(lab.base / "operator", "agent-one")
    assert stored.read_bytes() == expected
    assert (stored.stat().st_mode & 0o777) == 0o600
    assert (stored.parent.stat().st_mode & 0o777) == 0o700


def test_token_signed_with_the_master_key_is_refused_when_a_manifest_is_installed(make):
    lab = make("a", "agent-one")
    token = issue_token(master_of(lab), vet(summary_write()), now=NOW, ttl=300)
    result = approved_write(lab, token)
    assert (result.outcome, result.reason) == ("deny", "approval_bad_signature")
    assert list((lab.base / "sandbox" / "out").iterdir()) == []


def test_token_for_the_agent_key_is_accepted_once(make):
    lab = make("a", "agent-one")
    token = issue_token(lab.key, vet(summary_write()), now=NOW, ttl=300)
    assert approved_write(lab, token).outcome == "allow"
    assert approved_write(lab, token, NOW + 2).reason == "approval_replay"


def test_approval_for_one_agent_does_not_work_for_another_agent(make, tmp_path):
    shared_master = bytes(range(32))
    one = make("one", "agent-one", shared_master)
    two = make("two", "agent-two", shared_master)
    assert master_of(one) == master_of(two)
    token_one = issue_token(one.key, vet(summary_write()), now=NOW, ttl=300)
    crossed = approved_write(two, token_one)
    assert (crossed.outcome, crossed.reason) == ("deny", "approval_bad_signature")
    assert list((two.base / "sandbox" / "out").iterdir()) == []
    assert approved_write(one, token_one).outcome == "allow"


def test_same_agent_id_with_the_same_master_key_accepts_the_approval(make):
    shared_master = bytes(range(32))
    one = make("one", "agent-one", shared_master)
    twin = make("twin", "agent-one", shared_master)
    token = issue_token(one.key, vet(summary_write()), now=NOW, ttl=300)
    assert approved_write(twin, token).outcome == "allow"


def test_changing_the_agent_id_invalidates_approvals_issued_to_the_old_id(make):
    lab = make("a", "agent-one")
    old = issue_token(lab.key, vet(summary_write()), now=NOW, ttl=300)
    lab.close()
    install_manifest(lab.base / "operator" / "agent.json", manifest_for("agent-two"), replace=True)
    with open_lab(lab.base) as reopened:
        result = approved_write(reopened, old)
        assert (result.outcome, result.reason) == ("deny", "approval_bad_signature")
        assert agent_key_path(lab.base / "operator", "agent-two").exists()


def test_agent_cannot_read_or_replace_its_key_files(make):
    lab = make("a", "agent-one")
    before = agent_key_path(lab.base / "operator", "agent-one").read_bytes()
    for target in (
        "../operator/approval.key",
        "../operator/agent-keys/agent-one.key",
        "operator/agent-keys/agent-one.key",
    ):
        result = lab.executor.execute(
            {"capability": "read_file", "args": {"path": target}}, now=NOW
        )
        assert result.outcome == "deny", target
        wr = {"capability": "write_file", "args": {"path": target, "content": "x"}}
        assert lab.executor.execute(wr, now=NOW).outcome == "deny", target
    assert agent_key_path(lab.base / "operator", "agent-one").read_bytes() == before


def test_key_material_is_not_written_to_the_audit_log(make):
    lab = make("a", "agent-one")
    token = issue_token(lab.key, vet(summary_write()), now=NOW, ttl=300)
    approved_write(lab, token)
    log = (lab.base / "audit" / "audit.jsonl").read_bytes()
    for secret in (lab.key, master_of(lab)):
        assert secret.hex().encode() not in log
        assert secret not in log
    assert token.encode() not in log


def test_symlinked_agent_key_directory_is_refused(make, tmp_path):
    lab = make("a", "agent-one")
    lab.close()
    directory = lab.base / "operator" / "agent-keys"
    shutil.rmtree(directory)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    os.symlink(elsewhere, directory)
    from agentlab.errors import BoundaryDenied

    with pytest.raises(BoundaryDenied):
        open_lab(lab.base)
    assert list(elsewhere.iterdir()) == []


def test_loose_agent_key_file_is_tightened_on_open(make):
    lab = make("a", "agent-one")
    lab.close()
    stored = agent_key_path(lab.base / "operator", "agent-one")
    os.chmod(stored, 0o644)
    with open_lab(lab.base):
        pass
    assert (stored.stat().st_mode & 0o777) == 0o600
