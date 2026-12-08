"""Operator kill switch and approval revocation (AGF-09).

State is one small JSON file in operator/, outside the sandbox and outside every
tool root. The executor reads it before every action, so a stop takes effect on
the very next proposal, not at the end of a run. A state file that exists but
cannot be read as expected is treated as a stop (fail closed).

Revoking also moves a "not before" time forward when the operator reinstates:
an approval token issued before or at that time is refused, so approvals that were
pending when the stop was pulled do not come back to life.

Limits: the file sits on the same machine as the operator and runs as the same
OS user as the lab. Anything with that user's rights can delete or edit it. This
shows the stop is enforced inside the boundary, not that it is tamper-proof.
"""

import errno
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from agentlab.errors import BoundaryDenied

STATE_NAME = "revocation.json"
MAX_STATE_BYTES = 1024
MAX_REASON = 100
_REASON = re.compile(r"[ -~]*")
_KEYS = frozenset({"v", "active", "not_before", "since", "reason"})


@dataclass(frozen=True)
class Revocation:
    active: bool
    not_before: int
    since: int
    reason: str


NOT_REVOKED = Revocation(False, 0, 0, "")


class RevocationStore:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def read(self) -> Revocation:
        """Return the current state. A missing file means no stop has been pulled."""
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return NOT_REVOKED
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise _unreadable("state path is a symlink") from None
            raise _unreadable("state file cannot be opened") from None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_STATE_BYTES:
                raise _unreadable("state file is not a small regular file")
            raw = os.read(fd, MAX_STATE_BYTES + 1)
        finally:
            os.close(fd)
        return _parse(raw)

    def revoke(self, now: int, reason: str = "") -> Revocation:
        """Pull the stop. Calling it again keeps the original time and reason."""
        _require_time(now)
        _require_reason(reason)
        current = self.read()
        if current.active:
            return current
        state = Revocation(True, current.not_before, now, reason)
        self._write(state)
        return state

    def reinstate(self, now: int) -> Revocation:
        """Lift the stop. Approvals issued before or at `now` stay invalid."""
        _require_time(now)
        current = self.read()
        if not current.active:
            return current
        state = Revocation(False, now, now, "")
        self._write(state)
        return state

    def _write(self, state: Revocation) -> None:
        body = {
            "v": 1,
            "active": state.active,
            "not_before": state.not_before,
            "since": state.since,
            "reason": state.reason,
        }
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


def _parse(raw: bytes) -> Revocation:
    try:
        parsed = json.loads(raw.decode("ascii"))
    except (UnicodeError, json.JSONDecodeError):
        raise _unreadable("state file is not JSON") from None
    if type(parsed) is not dict or set(parsed) != _KEYS or parsed["v"] != 1:
        raise _unreadable("state fields are not exact")
    active = parsed["active"]
    not_before = parsed["not_before"]
    since = parsed["since"]
    reason = parsed["reason"]
    if type(active) is not bool:
        raise _unreadable("state flag is not allowed")
    for value in (not_before, since):
        if type(value) is not int or value < 0:
            raise _unreadable("state time is not allowed")
    if type(reason) is not str or len(reason) > MAX_REASON or not _REASON.fullmatch(reason):
        raise _unreadable("state reason is not allowed")
    return Revocation(active, not_before, since, reason)


def _unreadable(detail: str) -> BoundaryDenied:
    return BoundaryDenied("revocation_unreadable", detail)


def _require_time(now: int) -> None:
    if type(now) is not int or now < 0:
        raise BoundaryDenied("malformed", "clock must be a positive integer")


def _require_reason(reason: str) -> None:
    if type(reason) is not str or len(reason) > MAX_REASON or not _REASON.fullmatch(reason):
        raise BoundaryDenied("bad_args", "reason must be short printable ASCII")
