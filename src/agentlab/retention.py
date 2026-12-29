"""Audit log retention and redaction checks (AGF-14).

`operator/retention.json` holds one setting, `keep_records`: how many of the
newest audit records to keep. `agentlab prune-audit` is the operator action
that applies it. It removes the older records from the live log and writes a
checkpoint, `audit/audit.checkpoint`, holding the hash of the last removed
record and how many were removed. Verification starts the chain from that
checkpoint instead of the genesis value, so the kept records still verify.

Limits: pruning is an operator action, not automatic, and it deletes records
from the live log only. Copies made earlier, exported anchors and backups are
not touched, so a deletion is only as complete as the operator's handling of
copies. The checkpoint keeps the kept records verifiable; it does not prove
what the removed records said. The same OS user can edit the setting.
"""

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

from agentlab import audit
from agentlab.errors import BoundaryDenied

STATE_NAME = "retention.json"
CHECKPOINT_SUFFIX = ".checkpoint"
MAX_STATE_BYTES = 1024
MIN_KEEP = 1
MAX_KEEP = 10_000_000
_HASH = re.compile(r"[0-9a-f]{64}")


def read_keep(operator: Path) -> int | None:
    """The configured number of records to keep, or None if no setting exists."""
    path = Path(operator) / STATE_NAME
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError:
        raise _invalid("retention setting cannot be opened") from None
    try:
        raw = os.read(fd, MAX_STATE_BYTES + 1)
    finally:
        os.close(fd)
    try:
        parsed = json.loads(raw.decode("ascii"))
    except (UnicodeError, json.JSONDecodeError):
        raise _invalid("retention setting is not JSON") from None
    if type(parsed) is not dict or set(parsed) != {"v", "keep_records"} or parsed["v"] != 1:
        raise _invalid("retention fields are not exact")
    keep = parsed["keep_records"]
    if type(keep) is not int or not (MIN_KEEP <= keep <= MAX_KEEP):
        raise _invalid("keep_records is not an allowed integer")
    return keep


def write_keep(operator: Path, keep: int) -> None:
    if type(keep) is not int or not (MIN_KEEP <= keep <= MAX_KEEP):
        raise _invalid("keep_records is not an allowed integer")
    path = Path(operator) / STATE_NAME
    data = json.dumps({"v": 1, "keep_records": keep}, sort_keys=True, separators=(",", ":"))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, data.encode("ascii"))
        os.fsync(fd)
    finally:
        os.close(fd)


def checkpoint_path(log: Path) -> Path:
    return Path(str(log) + CHECKPOINT_SUFFIX)


@dataclass(frozen=True)
class Checkpoint:
    anchor: str
    dropped: int


def read_checkpoint(log: Path) -> Checkpoint | None:
    path = checkpoint_path(log)
    if path.is_symlink():
        raise _invalid("checkpoint must not be a symlink")
    if not path.exists():
        return None
    try:
        parsed = json.loads(path.read_text(encoding="ascii"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise _invalid("checkpoint is not JSON") from None
    if type(parsed) is not dict or set(parsed) != {"v", "anchor", "dropped"} or parsed["v"] != 1:
        raise _invalid("checkpoint fields are not exact")
    anchor, dropped = parsed["anchor"], parsed["dropped"]
    if type(anchor) is not str or not _HASH.fullmatch(anchor):
        raise _invalid("checkpoint anchor is not allowed")
    if type(dropped) is not int or dropped < 1:
        raise _invalid("checkpoint count is not allowed")
    return Checkpoint(anchor, dropped)


def verify_with_retention(log: Path) -> tuple[bool, str]:
    """Verify the chain, starting from the checkpoint when the log was pruned."""
    log = Path(log)
    try:
        checkpoint = read_checkpoint(log)
    except BoundaryDenied:
        return False, "checkpoint_invalid"
    ok, detail = audit.verify(log)
    if checkpoint is None or ok:
        return ok, detail
    return _verify_from(log, checkpoint.anchor)


def _verify_from(log: Path, start: str) -> tuple[bool, str]:
    """Same checks as audit.verify, but the first record must follow `start`."""
    import hashlib
    import hmac

    from agentlab.codec import canonical_json

    try:
        raw = log.read_bytes()
        tip = Path(str(log) + ".tip").read_text(encoding="ascii").strip()
    except OSError:
        return False, "unreadable"
    if not _HASH.fullmatch(tip):
        return False, "bad tip"
    if raw == b"" or not raw.endswith(b"\n") or b"\r" in raw:
        return False, "pruned log is not well formed"
    previous = start
    lines = raw.split(b"\n")[:-1]
    for index, line in enumerate(lines, start=1):
        try:
            parsed = json.loads(line.decode("ascii"))
        except (UnicodeError, json.JSONDecodeError):
            return False, f"bad line {index}"
        if type(parsed) is not dict or "hash" not in parsed or "prev" not in parsed:
            return False, f"bad line {index}"
        declared = parsed.pop("hash")
        if type(declared) is not str or not _HASH.fullmatch(declared):
            return False, f"bad hash {index}"
        if parsed.get("prev") != previous:
            return False, f"chain break {index}"
        if not hmac.compare_digest(hashlib.sha256(canonical_json(parsed)).hexdigest(), declared):
            return False, f"hash mismatch {index}"
        previous = declared
    if not hmac.compare_digest(previous, tip):
        return False, "tip mismatch"
    return True, "ok"


@dataclass(frozen=True)
class PruneResult:
    removed: int
    kept: int


def prune(log: Path, keep: int) -> PruneResult:
    """Drop all but the newest `keep` records. Refuses a log that does not verify."""
    log = Path(log)
    if type(keep) is not int or not (MIN_KEEP <= keep <= MAX_KEEP):
        raise _invalid("keep_records is not an allowed integer")
    ok, _ = verify_with_retention(log)
    if not ok:
        raise BoundaryDenied("log_invalid", "the audit chain does not verify")
    lines = [line for line in log.read_bytes().split(b"\n") if line]
    if len(lines) <= keep:
        return PruneResult(0, len(lines))
    cut = len(lines) - keep
    removed_last = json.loads(lines[cut - 1])["hash"]
    earlier = read_checkpoint(log)
    dropped_total = cut + (earlier.dropped if earlier else 0)
    kept = b"\n".join(lines[cut:]) + b"\n"
    fd = os.open(log, os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW)
    try:
        os.write(fd, kept)
        os.fsync(fd)
    finally:
        os.close(fd)
    body = {"v": 1, "anchor": removed_last, "dropped": dropped_total}
    cp = checkpoint_path(log)
    fd = os.open(cp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, json.dumps(body, sort_keys=True, separators=(",", ":")).encode("ascii"))
        os.fsync(fd)
    finally:
        os.close(fd)
    return PruneResult(cut, keep)


def _invalid(detail: str) -> BoundaryDenied:
    return BoundaryDenied("retention_invalid", detail)
