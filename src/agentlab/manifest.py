"""Agent manifest (AGF-01): who owns the agent, what it may use, and its ceilings.

One JSON file per agent, stored in operator/agent.json (outside the sandbox).
The executor loads it when the lab opens and then:

  - denies any capability the manifest does not list (tool_not_in_manifest),
  - takes the run ceilings from the manifest's `limits`,
  - writes the agent id and the manifest's SHA-256 into every audit event, so a
    log line says which agent and which version of its declaration acted,
  - in strict mode, refuses to act at all when no valid manifest is present.

What this does not do: it cannot check that the named owner is a real, reachable
person or that the manifest is reviewed on a schedule. Those are organizational
controls. This shows the boundary refuses to run an agent with no declared owner
and tool list, and that the declaration is bound into the audit trail.
"""

import errno
import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from agentlab.actions import CAPABILITIES
from agentlab.codec import canonical_json
from agentlab.errors import BoundaryDenied
from agentlab.limits import Limits

STATE_NAME = "agent.json"
MAX_BYTES = 4096
FIELDS = frozenset({"v", "agent_id", "owner", "purpose", "tools", "model", "version", "limits"})
_AGENT_ID = re.compile(r"[a-z][a-z0-9-]{2,39}")
_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+-]{0,19}")
_PRINTABLE = re.compile(r"[ -~]+")
_PLACEHOLDER_OWNERS = frozenset({"tbd", "unknown", "none", "n/a", "na", "nobody", "owner", "team"})


@dataclass(frozen=True)
class Manifest:
    agent_id: str
    owner: str
    purpose: str
    tools: frozenset[str]
    model: str
    version: str
    limits: Limits
    sha256: str

    def summary(self) -> dict:
        return {
            "agent_id": self.agent_id,
            "owner": self.owner,
            "version": self.version,
            "tools": sorted(self.tools),
            "manifest_sha256": self.sha256,
        }


def parse_manifest(raw: object) -> Manifest:
    """Validate a decoded manifest. Raises BoundaryDenied('manifest_invalid', ...)."""
    if type(raw) is not dict or set(raw) != FIELDS:
        raise _invalid("manifest fields are not exact")
    if raw["v"] != 1 or type(raw["v"]) is not int:
        raise _invalid("manifest version is not allowed")
    agent_id = raw["agent_id"]
    if type(agent_id) is not str or not _AGENT_ID.fullmatch(agent_id):
        raise _invalid("agent_id must be 3-40 chars of a-z, 0-9, hyphen")
    owner = _text(raw["owner"], "owner", 3, 80)
    if owner.strip().lower() in _PLACEHOLDER_OWNERS:
        raise _invalid("owner must name an accountable person")
    purpose = _text(raw["purpose"], "purpose", 10, 200)
    model = _text(raw["model"], "model", 1, 80)
    version = raw["version"]
    if type(version) is not str or not _VERSION.fullmatch(version):
        raise _invalid("version is not allowed")
    tools = raw["tools"]
    if (
        type(tools) is not list
        or not tools
        or len(tools) != len(set(map(str, tools)))
        or any(type(t) is not str or t not in CAPABILITIES for t in tools)
    ):
        raise _invalid("tools must be a unique, non-empty list of known capabilities")
    try:
        limits = Limits.from_dict(raw["limits"])
    except BoundaryDenied as exc:
        raise _invalid(exc.detail) from None
    digest = hashlib.sha256(canonical_json(raw)).hexdigest()
    return Manifest(agent_id, owner, purpose, frozenset(tools), model, version, limits, digest)


def load_manifest(path: Path) -> Manifest | None:
    """Return the manifest at `path`, or None if the file does not exist.

    A file that exists but is not a valid manifest raises, so a damaged or
    swapped manifest stops the agent instead of silently removing its limits.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise _invalid("manifest path is a symlink") from None
        raise _invalid("manifest cannot be opened") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
            raise _invalid("manifest is not a small regular file")
        data = os.read(fd, MAX_BYTES + 1)
    finally:
        os.close(fd)
    try:
        parsed = json.loads(data.decode("ascii"))
    except (UnicodeError, json.JSONDecodeError):
        raise _invalid("manifest is not ASCII JSON") from None
    return parse_manifest(parsed)


def install_manifest(path: Path, raw: object, *, replace: bool = False) -> Manifest:
    """Validate and store a manifest in canonical form. Operator action."""
    manifest = parse_manifest(raw)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, canonical_json(raw))
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        if not replace and path.exists():
            raise _invalid("a manifest is already installed; use replace")
        os.replace(tmp, path)
    except BaseException:
        if tmp.exists():
            os.unlink(tmp)
        raise
    return manifest


def _text(value: object, name: str, low: int, high: int) -> str:
    if type(value) is not str or not (low <= len(value) <= high) or not _PRINTABLE.fullmatch(value):
        raise _invalid(f"{name} must be {low}-{high} printable ASCII characters")
    return value


def _invalid(detail: str) -> BoundaryDenied:
    return BoundaryDenied("manifest_invalid", detail)
