"""Change control for the tool allowlist, the policy constants and the manifest (AGF-11).

A *policy snapshot* is the set of code constants that decide what the tools may
do: the capability list and exact argument sets, the read, list and write roots,
the size and depth limits, the approval lifetime, the output-filter patterns and
the cost table. `policy_sha256` is the SHA-256 of their canonical JSON, so any
change to one of them changes the hash.

`operator/baseline.json` records the policy hash and the manifest hash that the
operator accepted. It is written only by the `accept-baseline` command, and
`drift-check` compares the live hashes with it and writes its result into the
audit chain. Enforcement is opt-in: when the workspace has a baseline, the
executor denies every action while the live policy or manifest differs from it
(`policy_drift`, `manifest_drift`). Without a baseline, nothing changes for
existing workspaces.

Limits: the baseline is a file in operator/ and the same OS user that runs the
lab can edit it. This shows drift is detected and recorded inside the boundary,
not that the baseline is tamper-proof. It is not a change record with who
approved a change, and it does not cover prompts, model versions or third-party
tool packages (the lab has none of those).
"""

import errno
import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from agentlab import fs, paths
from agentlab.actions import CAPABILITIES
from agentlab.approval import MAX_TTL_SECONDS
from agentlab.codec import canonical_json
from agentlab.errors import BoundaryDenied
from agentlab.limits import COSTS, DEFAULT_COST
from agentlab.outfilter import INSTRUCTION_PATTERNS, SECRET_PATTERNS

STATE_NAME = "baseline.json"
MAX_STATE_BYTES = 2048
SNAPSHOT_VERSION = 1
_HASH = re.compile(r"[0-9a-f]{64}")
_KEYS = frozenset({"v", "policy_sha256", "manifest_sha256"})


def _secret_patterns() -> list[list[str]]:
    return [[name, pattern.pattern] for name, pattern in SECRET_PATTERNS]


def _instruction_patterns() -> list[str]:
    return [pattern.pattern for pattern in INSTRUCTION_PATTERNS]


def policy_snapshot() -> dict:
    """The code constants that decide what the tools may do."""
    return {
        "v": SNAPSHOT_VERSION,
        "capabilities": {name: sorted(fields) for name, fields in CAPABILITIES.items()},
        "read_roots": sorted(paths.READ_ROOTS),
        "list_roots": sorted(paths.LIST_ROOTS),
        "write_root": paths.WRITE_ROOT,
        "max_bytes": paths.MAX_BYTES,
        "max_depth": paths.MAX_DEPTH,
        "max_path_chars": paths.MAX_PATH_CHARS,
        "max_component": paths.MAX_COMPONENT,
        "approval_max_ttl_seconds": MAX_TTL_SECONDS,
        "secret_patterns": _secret_patterns(),
        "instruction_patterns": _instruction_patterns(),
        "max_list_entries": fs.MAX_LIST,
        "costs": dict(COSTS),
        "default_cost": DEFAULT_COST,
    }


def policy_sha256() -> str:
    return hashlib.sha256(canonical_json(policy_snapshot())).hexdigest()


@dataclass(frozen=True)
class Baseline:
    policy_sha256: str
    manifest_sha256: str  # "" when no manifest was installed when the baseline was recorded


class BaselineStore:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def read(self) -> Baseline | None:
        """The recorded baseline, or None if none was recorded. A damaged one raises."""
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise _invalid("baseline path is a symlink") from None
            raise _invalid("baseline cannot be opened") from None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_STATE_BYTES:
                raise _invalid("baseline is not a small regular file")
            raw = os.read(fd, MAX_STATE_BYTES + 1)
        finally:
            os.close(fd)
        try:
            parsed = json.loads(raw.decode("ascii"))
        except (UnicodeError, json.JSONDecodeError):
            raise _invalid("baseline is not JSON") from None
        if type(parsed) is not dict or set(parsed) != _KEYS or parsed["v"] != 1:
            raise _invalid("baseline fields are not exact")
        policy = parsed["policy_sha256"]
        manifest = parsed["manifest_sha256"]
        if type(policy) is not str or not _HASH.fullmatch(policy):
            raise _invalid("baseline policy hash is not allowed")
        if type(manifest) is not str or (manifest != "" and not _HASH.fullmatch(manifest)):
            raise _invalid("baseline manifest hash is not allowed")
        return Baseline(policy, manifest)

    def accept(self, policy: str, manifest: str) -> Baseline:
        """Record the current hashes as accepted. Operator action."""
        body = {"v": 1, "policy_sha256": policy, "manifest_sha256": manifest}
        data = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("ascii")
        tmp = self.path.with_name(f".{self.path.name}.{os.getpid()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.replace(tmp, self.path)
        except OSError:
            os.unlink(tmp)
            raise
        return Baseline(policy, manifest)


def compare(baseline: Baseline, policy: str, manifest: str) -> list[str]:
    """Names of what drifted: [] , ['policy'], ['manifest'] or both."""
    drifted = []
    if baseline.policy_sha256 != policy:
        drifted.append("policy")
    if baseline.manifest_sha256 != manifest:
        drifted.append("manifest")
    return drifted


def _invalid(detail: str) -> BoundaryDenied:
    return BoundaryDenied("baseline_invalid", detail)
