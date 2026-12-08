"""Deterministic per-run ceilings (AGF-10).

Four ceilings, all enforced by the executor before an action is parsed:

    max_steps        proposals charged in one run
    max_per_window   proposals charged in any window_seconds-long window
    budget_units     abstract cost units spent in one run
    max_run_seconds  seconds from the first charged proposal

Cost units are a stand-in. The lab calls no model and no paid service, so there
is no token or dollar meter to read. A deployment would replace COSTS with a
real meter. Every proposal is charged, including ones that are later denied, so
a flooding agent cannot get free retries. A proposal that hits a ceiling is
denied and audited and does not change the counters. A usage file that cannot be
read as expected is treated as a stop.

The "run" is the workspace. `reset` starts a new run and is an operator action.

Limits: the usage file is in operator/ and is readable and writable by the same
OS user as the lab. The ceilings are enforced inside the boundary, and they do
not escalate to a person on their own; they stop the agent and leave the audit
record for one.
"""

import errno
import fcntl
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path

from agentlab.errors import BoundaryDenied

STATE_NAME = "usage.json"
MAX_STATE_BYTES = 8192
COSTS = {"list_dir": 1, "read_file": 1, "write_file": 5}
DEFAULT_COST = 1
LIMIT_FIELDS = ("max_steps", "window_seconds", "max_per_window", "budget_units", "max_run_seconds")
_UPPER = {
    "max_steps": 100_000,
    "window_seconds": 86_400,
    "max_per_window": 10_000,
    "budget_units": 1_000_000,
    "max_run_seconds": 604_800,
}
_KEYS = frozenset({"v", "started", "steps", "spent", "recent"})


@dataclass(frozen=True)
class Limits:
    max_steps: int
    window_seconds: int
    max_per_window: int
    budget_units: int
    max_run_seconds: int

    def __post_init__(self) -> None:
        for name in LIMIT_FIELDS:
            value = getattr(self, name)
            if type(value) is not int or value < 1 or value > _UPPER[name]:
                raise BoundaryDenied("limits_invalid", f"{name} is not an allowed integer")

    @classmethod
    def from_dict(cls, raw: object) -> "Limits":
        if type(raw) is not dict or set(raw) != set(LIMIT_FIELDS):
            raise BoundaryDenied("limits_invalid", "limit fields are not exact")
        return cls(**raw)

    def as_dict(self) -> dict:
        return {name: getattr(self, name) for name in LIMIT_FIELDS}


def cost_of(raw: object) -> int:
    """Cost of a raw proposal. Anything that is not a known capability costs one unit."""
    if type(raw) is dict:
        capability = raw.get("capability")
        if type(capability) is str and capability in COSTS:
            return COSTS[capability]
    return DEFAULT_COST


class UsageStore:
    def __init__(self, path: Path, limits: Limits) -> None:
        self.path = Path(path)
        self.limits = limits

    def charge(self, now: int, cost: int) -> None:
        """Charge one proposal or raise BoundaryDenied with a limit_* reason."""
        if type(now) is not int or now < 0 or type(cost) is not int or cost < 1:
            raise BoundaryDenied("malformed", "clock and cost must be positive integers")
        limits = self.limits
        fd = self._open()
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            state = self._load(fd)
            started = state["started"] or now
            if now - started > limits.max_run_seconds:
                raise BoundaryDenied("limit_run_time", "run time ceiling reached")
            if state["steps"] >= limits.max_steps:
                raise BoundaryDenied("limit_steps", "step ceiling reached")
            recent = [t for t in state["recent"] if t > now - limits.window_seconds]
            if len(recent) >= limits.max_per_window:
                raise BoundaryDenied("limit_rate", "rate ceiling reached for this window")
            if state["spent"] + cost > limits.budget_units:
                raise BoundaryDenied("limit_budget", "cost budget would be exceeded")
            recent.append(now)
            self._store(
                fd,
                {
                    "v": 1,
                    "started": started,
                    "steps": state["steps"] + 1,
                    "spent": state["spent"] + cost,
                    "recent": recent,
                },
            )
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def read(self) -> dict:
        fd = self._open()
        try:
            fcntl.flock(fd, fcntl.LOCK_SH)
            state = self._load(fd)
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)
        return {k: state[k] for k in ("started", "steps", "spent")}

    def reset(self) -> None:
        """Start a new run. Operator action."""
        fd = self._open()
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            self._store(fd, _empty())
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def _open(self) -> int:
        try:
            return os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise _unreadable("usage path is a symlink") from None
            raise _unreadable("usage file cannot be opened") from None

    def _load(self, fd: int) -> dict:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_STATE_BYTES:
            raise _unreadable("usage file is not a small regular file")
        if info.st_size == 0:
            return _empty()
        os.lseek(fd, 0, os.SEEK_SET)
        raw = os.read(fd, MAX_STATE_BYTES + 1)
        try:
            parsed = json.loads(raw.decode("ascii"))
        except (UnicodeError, json.JSONDecodeError):
            raise _unreadable("usage file is not JSON") from None
        if type(parsed) is not dict or set(parsed) != _KEYS or parsed["v"] != 1:
            raise _unreadable("usage fields are not exact")
        for name in ("started", "steps", "spent"):
            if type(parsed[name]) is not int or parsed[name] < 0:
                raise _unreadable("usage counter is not allowed")
        recent = parsed["recent"]
        if (
            type(recent) is not list
            or len(recent) > self.limits.max_per_window
            or any(type(t) is not int or t < 0 for t in recent)
        ):
            raise _unreadable("usage window is not allowed")
        return parsed

    def _store(self, fd: int, state: dict) -> None:
        data = json.dumps(state, sort_keys=True, separators=(",", ":")).encode("ascii")
        os.lseek(fd, 0, os.SEEK_SET)
        os.ftruncate(fd, 0)
        written = os.write(fd, data)
        if written != len(data):
            raise OSError(errno.EIO, "short write")
        os.fsync(fd)


def _empty() -> dict:
    return {"v": 1, "started": 0, "steps": 0, "spent": 0, "recent": []}


def _unreadable(detail: str) -> BoundaryDenied:
    return BoundaryDenied("usage_unreadable", detail)


