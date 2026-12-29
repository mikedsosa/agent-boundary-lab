"""Per-agent approval credentials (AGF-03).

A workspace holds one master approval key, `operator/approval.key`. When an
agent manifest is installed, approvals are not signed with the master key.
They are signed with a key derived from it for that one agent:

    agent key = HMAC-SHA256(master key, "agentlab-agent-approval-v1" || 0x00 || agent_id)

The derived key depends on the agent id, so an approval issued for one agent
does not verify for another agent, even when both workspaces share the same
master key. `operator/agent-keys/<agent_id>.key` stores the derived key (mode
0600) so it can be inspected and replaced by the operator.

Limits: this is one lab credential, the approval signing key. The lab has no
downstream services, so there are no per-tool credentials, no per-user
identity, and no rotation schedule. The same OS user that runs the lab can
read every key file.
"""

import hashlib
import hmac
import os
from pathlib import Path

from agentlab.errors import BoundaryDenied

KEYS_DIR = "agent-keys"
_CONTEXT = b"agentlab-agent-approval-v1\x00"


def derive_agent_key(master: bytes, agent_id: str) -> bytes:
    if type(master) is not bytes or len(master) != 32:
        raise BoundaryDenied("key_invalid", "approval key must be 32 bytes")
    if type(agent_id) is not str or not agent_id:
        raise BoundaryDenied("key_invalid", "agent id is not allowed")
    return hmac.new(master, _CONTEXT + agent_id.encode("ascii"), hashlib.sha256).digest()


def agent_key_path(operator: Path, agent_id: str) -> Path:
    return Path(operator) / KEYS_DIR / f"{agent_id}.key"


def store_agent_key(operator: Path, agent_id: str, key: bytes) -> Path:
    """Write the derived key for `agent_id`. Operator-side; called when the lab opens."""
    directory = Path(operator) / KEYS_DIR
    if directory.is_symlink():
        raise BoundaryDenied("key_permissions", "agent key directory must not be a symlink")
    directory.mkdir(mode=0o700, exist_ok=True)
    os.chmod(directory, 0o700)
    path = agent_key_path(operator, agent_id)
    if path.is_symlink():
        raise BoundaryDenied("key_permissions", "agent key path must not be a symlink")
    if path.exists():
        if path.read_bytes() == key and (path.stat().st_mode & 0o077) == 0:
            return path
        os.unlink(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, key)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(path, 0o600)
    return path
