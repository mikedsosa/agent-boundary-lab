"""Audit tip export (AGF-08): keep a copy of the chain tip outside the workspace.

The hash chain detects an edit or a dropped record only while the tip file is
still the one this process wrote. Replacing the log and the tip together
verifies. An *anchor* is a small record holding the tip and the number of
records, written to a path the operator chooses outside the workspace. A later
check compares the live log with the anchor:

    ok                   the log extends the anchored history (or is unchanged)
    rewritten_history    the anchored record no longer has the anchored hash
    log_shorter_than_anchor
                         the log has fewer records than the anchor says it had
    log_invalid          the live chain does not verify on its own
    anchor_invalid       the anchor file is not a valid anchor

Limits: the anchor is only as safe as the place it is kept. It is a plain file
with no signature, so whoever can write to that place can forge it. Keeping it
somewhere the agent's OS user cannot write is an operational choice the lab
cannot enforce or check. Nothing here reaches a network or another machine.
"""

import fcntl
import hmac
import json
import os
from dataclasses import dataclass
from pathlib import Path

from agentlab import audit
from agentlab.codec import canonical_json
from agentlab.errors import BoundaryDenied

MAX_ANCHOR_BYTES = 1024
_KEYS = frozenset({"v", "tip", "records"})


@dataclass(frozen=True)
class Anchor:
    tip: str
    records: int


def _chain_hashes(log: Path) -> list[str] | None:
    """Record hashes in order, or None if the log does not verify on its own."""
    tip_path = Path(str(log) + ".tip")
    if log.is_symlink() or tip_path.is_symlink():
        return None
    if not log.exists() and not tip_path.exists():
        return []  # nothing has been logged yet: an empty chain with the genesis tip
    ok, _ = audit.verify(log, tip_path)
    if not ok:
        return None
    raw = log.read_bytes()
    if raw == b"":
        return []
    return [json.loads(line)["hash"] for line in raw.split(b"\n")[:-1]]


def read_anchor(path: Path) -> Anchor:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        raise BoundaryDenied("anchor_invalid", "anchor cannot be opened") from None
    try:
        raw = os.read(fd, MAX_ANCHOR_BYTES + 1)
    finally:
        os.close(fd)
    try:
        parsed = json.loads(raw.decode("ascii"))
    except (UnicodeError, json.JSONDecodeError):
        raise BoundaryDenied("anchor_invalid", "anchor is not JSON") from None
    if type(parsed) is not dict or set(parsed) != _KEYS or parsed["v"] != 1:
        raise BoundaryDenied("anchor_invalid", "anchor fields are not exact")
    tip, records = parsed["tip"], parsed["records"]
    if type(tip) is not str or not audit._HASH.fullmatch(tip):
        raise BoundaryDenied("anchor_invalid", "anchor tip is not allowed")
    if type(records) is not int or records < 0:
        raise BoundaryDenied("anchor_invalid", "anchor count is not allowed")
    if records == 0 and tip != audit.GENESIS:
        raise BoundaryDenied("anchor_invalid", "empty anchor must hold the genesis tip")
    return Anchor(tip, records)


def export_tip(log: Path, destination: Path, *, workspace: Path) -> Anchor:
    """Write the current tip and record count to `destination`, outside `workspace`."""
    log, destination, workspace = Path(log), Path(destination), Path(workspace)
    parent = destination.parent
    try:
        parent.resolve().relative_to(workspace.resolve())
    except ValueError:
        pass
    else:
        raise BoundaryDenied("anchor_location", "anchor must be written outside the workspace")
    if destination.is_symlink():
        raise BoundaryDenied("anchor_location", "anchor path must not be a symlink")
    hashes = _chain_hashes(log)
    if hashes is None:
        raise BoundaryDenied("log_invalid", "the audit chain does not verify")
    anchor = Anchor(hashes[-1] if hashes else audit.GENESIS, len(hashes))
    data = canonical_json({"v": 1, "tip": anchor.tip, "records": anchor.records}) + b"\n"
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    return anchor


def check_anchor(log: Path, anchor_path: Path) -> tuple[bool, str]:
    """Compare the live log with an exported anchor."""
    try:
        anchor = read_anchor(Path(anchor_path))
    except BoundaryDenied:
        return False, "anchor_invalid"
    hashes = _chain_hashes(Path(log))
    if hashes is None:
        return False, "log_invalid"
    if len(hashes) < anchor.records:
        return False, "log_shorter_than_anchor"
    if anchor.records == 0:
        return True, "ok"
    if not hmac.compare_digest(hashes[anchor.records - 1], anchor.tip):
        return False, "rewritten_history"
    return True, "ok"
