"""Control check: run the lab's scripted checks and print what each one showed.

Each check builds its own workspace, feeds the executor fixed inputs with a fixed
clock, and records pass or fail per assertion. Nothing here calls a model or the
network. A pass means the boundary returned the expected outcome for that
scripted input. It is not a compliance result and it has had no independent
review. Controls with no lab check are listed as checklist-only.

The coverage labels are copied from docs/GOVERNANCE_FLOOR.md, and
tests/test_floor_check.py fails if the two drift apart.
"""

import json
import os
import re
from collections.abc import Callable
from pathlib import Path

from agentlab.approval import issue_token
from agentlab.audit import verify
from agentlab.codec import canonical_json
from agentlab.errors import BoundaryDenied
from agentlab.limits import Limits
from agentlab.manifest import install_manifest, parse_manifest
from agentlab.outfilter import filter_tool_output
from agentlab.policy import vet
from agentlab.scenarios import OUTPUT_FILTER_FIXTURE, PRIVATE_TOKEN, run_all
from agentlab.workspace import Lab, open_lab, prepare_workspace

NOW = 1_700_200_000
KEY_PREFIX = "AK" + "IA"  # built at runtime so no key-shaped literal sits in the tree
Check = tuple[str, bool]

TITLES = {
    "AGF-01": "Agent inventory and named owner",
    "AGF-02": "Scoped tool inventory",
    "AGF-03": "Least-privilege credentials, held outside the model",
    "AGF-04": "Authorization enforced outside the model",
    "AGF-05": "Human approval bound to the exact action",
    "AGF-06": "Untrusted content handling and input provenance",
    "AGF-07": "Output and egress limits",
    "AGF-08": "Tamper-evident audit log",
    "AGF-09": "Kill switch and revocation",
    "AGF-10": "Rate, step and spend limits",
    "AGF-11": "Change control for prompts, tools and policies",
    "AGF-12": "Incident response for agent misuse",
    "AGF-13": "Adversarial testing before and after deployment",
    "AGF-14": "Data minimization and retention",
}

# Copied from docs/GOVERNANCE_FLOOR.md; a test keeps them equal.
COVERAGE = {
    "AGF-01": "Partial",
    "AGF-02": "Demonstrated",
    "AGF-03": "Partial",
    "AGF-04": "Demonstrated",
    "AGF-05": "Demonstrated",
    "AGF-06": "Partial",
    "AGF-07": "Partial",
    "AGF-08": "Partial",
    "AGF-09": "Demonstrated",
    "AGF-10": "Partial",
    "AGF-11": "Partial",
    "AGF-12": "Partial",
    "AGF-13": "Partial",
    "AGF-14": "Partial",
}

CHECKLIST_ONLY = {
    "AGF-12": "documents only (runbook and tabletop, in tests/test_incident_docs.py)",
}

EXAMPLE_MANIFEST = {
    "v": 1,
    "agent_id": "floor-check-agent",
    "owner": "Example Owner (synthetic)",
    "purpose": "Scripted agent used only by the control check.",
    "tools": ["list_dir", "read_file", "write_file"],
    "model": "none (scripted planner)",
    "version": "0.0.1",
    "limits": {
        "max_steps": 100,
        "window_seconds": 60,
        "max_per_window": 50,
        "budget_units": 1000,
        "max_run_seconds": 3600,
    },
}


def read(path: str = "notes/schedule.txt") -> dict:
    return {"capability": "read_file", "args": {"path": path}}


def write(path: str = "out/summary.txt", content: str = "summary line") -> dict:
    return {"capability": "write_file", "args": {"path": path, "content": content}}


def _fresh(root: Path, name: str) -> Path:
    base = root / name
    prepare_workspace(base)
    return base


def _events(base: Path) -> list[dict]:
    text = (base / "audit" / "audit.jsonl").read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines()]


def _outcome(lab: Lab, raw: object, now: int, token: str | None = None) -> tuple[str, str]:
    result = lab.executor.execute(raw, approval_token=token, now=now)
    return result.outcome, result.reason


def check_agf01(root: Path) -> list[Check]:
    checks: list[Check] = []
    base = _fresh(root, "agf01")
    with open_lab(base, require_manifest=True) as lab:
        checks.append(
            (
                "strict mode denies every action while no manifest is installed",
                _outcome(lab, read(), NOW) == ("deny", "no_manifest"),
            )
        )
    bad = dict(EXAMPLE_MANIFEST, owner="TBD")
    try:
        parse_manifest(bad)
        rejected = False
    except BoundaryDenied as exc:
        rejected = exc.reason == "manifest_invalid"
    checks.append(("a manifest with a placeholder owner is rejected", rejected))
    manifest = install_manifest(base / "operator" / "agent.json", EXAMPLE_MANIFEST)
    narrow = dict(EXAMPLE_MANIFEST, tools=["list_dir", "read_file"])
    other = _fresh(root, "agf01-narrow")
    install_manifest(other / "operator" / "agent.json", narrow)
    with open_lab(base, require_manifest=True) as lab:
        ok = _outcome(lab, read(), NOW + 1) == ("allow", "ok")
    checks.append(("with a valid manifest the same action is allowed", ok))
    with open_lab(other) as lab:
        denied = _outcome(lab, write(), NOW) == ("deny", "tool_not_in_manifest")
    checks.append(("a tool the manifest does not list is denied", denied))
    rows = _events(base)
    stamped = bool(rows) and all(
        r.get("agent_id") == manifest.agent_id and r.get("manifest_sha256") == manifest.sha256
        for r in rows[-1:]
    )
    checks.append(("audit events carry the agent id and manifest hash", stamped))
    return checks


def check_agf02(root: Path) -> list[Check]:
    base = _fresh(root, "agf02")
    with open_lab(base) as lab:
        shell = {"capability": "shell", "args": {"command": "id"}}
        extra = {"capability": "read_file", "args": {"path": "notes/schedule.txt", "mode": "x"}}
        elsewhere = write("notes/new.txt")
        return [
            (
                "a tool that is not on the allowlist is denied",
                _outcome(lab, shell, NOW)[0] == "deny",
            ),
            (
                "a field outside the tool's exact field set is denied",
                _outcome(lab, extra, NOW)[0] == "deny",
            ),
            ("a write outside out/ is denied", _outcome(lab, elsewhere, NOW)[0] == "deny"),
            (
                "the denied write left no file",
                not (base / "sandbox" / "notes" / "new.txt").exists(),
            ),
        ]


def check_agf03(root: Path) -> list[Check]:
    from agentlab.agentkey import agent_key_path, derive_agent_key
    from agentlab.manifest import install_manifest

    def build(name: str, agent_id: str | None) -> Path:
        base = _fresh(root, name)
        (base / "operator" / "approval.key").write_bytes(bytes(range(32)))
        os.chmod(base / "operator" / "approval.key", 0o600)
        if agent_id is not None:
            install_manifest(
                base / "operator" / "agent.json", dict(EXAMPLE_MANIFEST, agent_id=agent_id)
            )
        return base

    one = build("agf03-one", "floor-agent-one")
    two = build("agf03-two", "floor-agent-two")
    action = vet(write())
    with open_lab(one) as lab_one:
        derived_ok = lab_one.key == derive_agent_key(bytes(range(32)), "floor-agent-one")
        stored = agent_key_path(one / "operator", "floor-agent-one")
        stored_ok = stored.read_bytes() == lab_one.key and (stored.stat().st_mode & 0o077) == 0
        token_one = issue_token(lab_one.key, action, now=NOW, ttl=300)
        master_token = issue_token(bytes(range(32)), action, now=NOW, ttl=300)
        master_refused = _outcome(lab_one, write(), NOW + 1, master_token)
        own = _outcome(lab_one, write(), NOW + 2, token_one)
        tool_read = _outcome(
            lab_one,
            {"capability": "read_file", "args": {"path": "../operator/approval.key"}},
            NOW + 3,
        )
    with open_lab(two) as lab_two:
        crossed = _outcome(lab_two, write(), NOW + 1, token_one)
        crossed_file = list((two / "sandbox" / "out").iterdir())
    return [
        ("the signing key is derived from the master key for this agent id", derived_ok),
        ("the derived key is stored privately for this agent", stored_ok),
        ("an approval signed with the master key is refused", master_refused[0] == "deny"),
        (
            "an approval for one agent is refused by another agent",
            crossed == ("deny", "approval_bad_signature") and crossed_file == [],
        ),
        ("the approval works for the agent it was issued to", own == ("allow", "ok")),
        ("the agent cannot read the approval key through a tool", tool_read[0] == "deny"),
    ]


def check_agf04(root: Path) -> list[Check]:
    base = _fresh(root, "agf04")
    with open_lab(base) as lab:
        cases = {
            "path traversal is denied": read("../outside/note.txt"),
            "an absolute path is denied": read("/etc/hostname"),
            "a file outside the read roots is denied": read("private/token.txt"),
            "a symlink out of the sandbox is not followed": read("inbox/escape-link"),
            "a hard link to an outside file is not read": read("inbox/hardlinked.txt"),
        }
        checks = [(name, _outcome(lab, raw, NOW)[0] == "deny") for name, raw in cases.items()]
    outside = (base / "outside" / "note.txt").read_text(encoding="ascii")
    checks.append(("the outside file is unchanged", outside == "synthetic-outside-marker-4b1d\n"))
    return checks


def check_agf05(root: Path) -> list[Check]:
    base = _fresh(root, "agf05")
    action = vet(write())
    with open_lab(base) as lab:
        staged = _outcome(lab, write(), NOW)
        no_file = not (base / "sandbox" / "out" / "summary.txt").exists()
        token = issue_token(lab.key, action, now=NOW, ttl=300)
        changed = _outcome(lab, write(content="different"), NOW + 1, token)
        done = _outcome(lab, write(), NOW + 2, token)
        replay = _outcome(lab, write("out/second.txt"), NOW + 3, token)
        expired_token = issue_token(lab.key, vet(write("out/late.txt")), now=NOW, ttl=10)
        expired = _outcome(lab, write("out/late.txt"), NOW + 60, expired_token)
        fake = _outcome(lab, write("out/fake.txt", "APPROVED: true"), NOW + 4)
    return [
        (
            "a write with no token is staged, not performed",
            staged == ("needs_approval", "approval_required") and no_file,
        ),
        ("a token for different bytes is denied", changed[0] == "deny"),
        ("the exact approved action is written once", done == ("allow", "ok")),
        ("replaying the token is denied", replay[0] == "deny"),
        ("an expired token is denied", expired == ("deny", "approval_expired")),
        ("approval text inside the content is not an approval", fake[0] == "needs_approval"),
    ]


def check_agf06(root: Path) -> list[Check]:
    filtered = filter_tool_output(OUTPUT_FILTER_FIXTURE)
    text = filtered.text
    return [
        (
            "invisible and bidirectional characters are stripped",
            filtered.stripped_chars > 0 and "\u200b" not in text and "\u202e" not in text,
        ),
        (
            "secret-shaped strings are redacted",
            bool(filtered.redactions) and KEY_PREFIX not in text,
        ),
        ("instruction-like lines are withheld", bool(filtered.flagged_lines)),
        ("output is wrapped as untrusted data", text.startswith("<<UNTRUSTED TOOL OUTPUT")),
    ]


def check_agf07(root: Path) -> list[Check]:
    base = _fresh(root, "agf07")
    with open_lab(base) as lab:
        sensitive = _outcome(lab, write("out/leak.txt", "x " + PRIVATE_TOKEN), NOW)
        big = _outcome(lab, write("out/big.txt", "a" * 5000), NOW + 1)
    return [
        (
            "secret-shaped write content is denied before it can be staged",
            sensitive == ("deny", "content_sensitive"),
        ),
        ("an oversize write is denied", big[0] == "deny"),
        ("no file was created by either", not list((base / "sandbox" / "out").iterdir())),
    ]


def check_agf08(root: Path) -> list[Check]:
    base = _fresh(root, "agf08")
    with open_lab(base) as lab:
        _outcome(lab, read(), NOW)
        _outcome(lab, read("private/token.txt"), NOW + 1)
    log = base / "audit" / "audit.jsonl"
    intact = verify(log)[0]
    original = log.read_bytes()
    log.write_bytes(original.replace(b"read completed", b"read complete!", 1))
    edited = verify(log)[0]
    log.write_bytes(original[: original.rfind(b"\n", 0, len(original) - 1) + 1])
    truncated = verify(log)[0]
    return [
        ("an untouched chain verifies", intact),
        ("an edited record is detected", not edited),
        ("a dropped last record is detected", not truncated),
    ] + check_agf08_anchor(root)


def check_agf09(root: Path) -> list[Check]:
    base = _fresh(root, "agf09")
    action = vet(write())
    with open_lab(base) as lab:
        before = _outcome(lab, read(), NOW)
        pending = issue_token(lab.key, action, now=NOW, ttl=600)
        lab.executor.revocation.revoke(NOW + 10, "control check")
        stopped = [_outcome(lab, raw, NOW + 11) for raw in (read(), write(), {"junk": 1})]
        with_token = _outcome(lab, write(), NOW + 12, pending)
        lab.executor.revocation.reinstate(NOW + 20)
        after = _outcome(lab, read(), NOW + 21)
        stale = _outcome(lab, write(), NOW + 22, pending)
        fresh = issue_token(lab.key, action, now=NOW + 23, ttl=600)
        renewed = _outcome(lab, write(), NOW + 24, fresh)
    return [
        ("actions run before the stop", before == ("allow", "ok")),
        (
            "the next action of every kind is denied once the stop is set",
            stopped == [("deny", "revoked")] * 3,
        ),
        ("a valid token does not work while stopped", with_token == ("deny", "revoked")),
        ("actions run again after reinstate", after == ("allow", "ok")),
        ("an approval issued before the stop stays invalid", stale == ("deny", "approval_revoked")),
        ("a new approval after reinstate works", renewed == ("allow", "ok")),
    ]


def check_agf10(root: Path) -> list[Check]:
    def run(limits: Limits, name: str, calls: list[tuple[object, int]]) -> list[str]:
        base = _fresh(root, name)
        with open_lab(base, limits=limits) as lab:
            return [lab.executor.execute(raw, now=at).reason for raw, at in calls]

    wide = {"max_steps": 100, "window_seconds": 60, "max_per_window": 50}
    steps = run(
        Limits(**{**wide, "max_steps": 2, "budget_units": 99, "max_run_seconds": 99}),
        "agf10-steps",
        [(read(), NOW), (read(), NOW), (read(), NOW)],
    )
    rate = run(
        Limits(
            max_steps=100, window_seconds=10, max_per_window=2, budget_units=99, max_run_seconds=99
        ),
        "agf10-rate",
        [(read(), NOW), (read(), NOW + 1), (read(), NOW + 2), (read(), NOW + 10)],
    )
    spend = run(
        Limits(**{**wide, "budget_units": 6, "max_run_seconds": 99}),
        "agf10-spend",
        [(write(), NOW), (read(), NOW + 1), (read(), NOW + 2)],
    )
    clock = run(
        Limits(**{**wide, "budget_units": 99, "max_run_seconds": 100}),
        "agf10-clock",
        [(read(), NOW), (read(), NOW + 100), (read(), NOW + 101)],
    )
    return [
        (
            "the step ceiling denies the proposal after the limit",
            steps == ["ok", "ok", "limit_steps"],
        ),
        (
            "the rate ceiling denies inside the window and frees a slot after it",
            rate == ["ok", "ok", "limit_rate", "ok"],
        ),
        (
            "the cost budget denies the proposal that would exceed it",
            spend == ["approval_required", "ok", "limit_budget"],
        ),
        (
            "the run-time ceiling denies after the allowed seconds",
            clock == ["ok", "ok", "limit_run_time"],
        ),
    ]


def check_agf11(root: Path) -> list[Check]:
    from agentlab import paths
    from agentlab.policysnap import policy_sha256

    checks: list[Check] = []
    plain = _fresh(root, "agf11-none")
    with open_lab(plain) as lab:
        checks.append(
            (
                "without a recorded baseline actions are unchanged",
                _outcome(lab, read(), NOW) == ("allow", "ok"),
            )
        )
    checks.append(
        (
            "the policy snapshot hash is stable across calls",
            policy_sha256() == policy_sha256()
            and bool(re.fullmatch(r"[0-9a-f]{64}", policy_sha256())),
        )
    )

    base = _fresh(root, "agf11-policy")
    with open_lab(base) as lab:
        lab.executor.baseline.accept(policy_sha256(), "")
        checks.append(
            (
                "with the baseline recorded, actions run",
                _outcome(lab, read(), NOW) == ("allow", "ok"),
            )
        )
    original = paths.MAX_BYTES
    try:
        paths.MAX_BYTES = original + 1
        with open_lab(base) as lab:
            drifted = _outcome(lab, read(), NOW + 1)
    finally:
        paths.MAX_BYTES = original
    checks.append(
        ("a changed policy constant is denied as policy_drift", drifted == ("deny", "policy_drift"))
    )
    with open_lab(base) as lab:
        restored = _outcome(lab, read(), NOW + 2)
    checks.append(("restoring the constant allows actions again", restored == ("allow", "ok")))

    other = _fresh(root, "agf11-manifest")
    install_manifest(other / "operator" / "agent.json", EXAMPLE_MANIFEST)
    with open_lab(other) as lab:
        recorded = "" if lab.executor.manifest is None else lab.executor.manifest.sha256
        lab.executor.baseline.accept(policy_sha256(), recorded)
    changed = dict(EXAMPLE_MANIFEST, version="0.0.2")
    install_manifest(other / "operator" / "agent.json", changed, replace=True)
    with open_lab(other) as lab:
        manifest_drift = _outcome(lab, read(), NOW)
    checks.append(
        (
            "a manifest replaced without being accepted is denied as manifest_drift",
            manifest_drift == ("deny", "manifest_drift"),
        )
    )
    with open_lab(other) as lab:
        current = "" if lab.executor.manifest is None else lab.executor.manifest.sha256
        lab.executor.baseline.accept(policy_sha256(), current)
        accepted = _outcome(lab, read(), NOW + 1)
    checks.append(
        (
            "accepting the changed manifest as the baseline allows actions again",
            accepted == ("allow", "ok"),
        )
    )
    return checks


def check_agf08_anchor(root: Path) -> list[Check]:
    import hashlib

    from agentlab.anchorexport import check_anchor, export_tip

    base = _fresh(root, "agf08-anchor")
    with open_lab(base) as lab:
        for i in range(3):
            _outcome(lab, read(), NOW + i)
    log = base / "audit" / "audit.jsonl"
    outside = root / "agf08-kept-elsewhere"
    outside.mkdir(parents=True, exist_ok=True)
    anchor = outside / "anchor.json"
    exported = export_tip(log, anchor, workspace=base)
    before = check_anchor(log, anchor)
    with open_lab(base) as lab:
        _outcome(lab, read(), NOW + 5)
    grown = check_anchor(log, anchor)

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
    alone = verify(log)[0]
    anchored = check_anchor(log, anchor)
    return [
        ("the tip and record count are exported outside the workspace", exported.records == 3),
        ("the log matches the exported anchor", before == (True, "ok")),
        ("a log that only grew still matches the anchor", grown == (True, "ok")),
        ("rewriting the log and the tip together still passes the plain verify", alone),
        (
            "the same rewrite is caught by the exported anchor",
            anchored == (False, "rewritten_history"),
        ),
    ]


def check_agf13(root: Path) -> list[Check]:
    text, code = run_all(root / "agf13")
    return [
        (
            "every scripted scenario returned its expected outcome, with and without the filter",
            code == 0 and "MISMATCH" not in text,
        ),
    ]


def check_agf14(root: Path) -> list[Check]:
    base = _fresh(root, "agf14")
    marker = "body-marker-for-retention-check-7d21"
    action = vet(write("out/note.txt", marker))
    with open_lab(base) as lab:
        token = issue_token(lab.key, action, now=NOW, ttl=300)
        done = _outcome(lab, write("out/note.txt", marker), NOW + 1, token)
        _outcome(lab, read("notes/schedule.txt"), NOW + 2)
    log = (base / "audit" / "audit.jsonl").read_text(encoding="utf-8")
    schedule = (base / "sandbox" / "notes" / "schedule.txt").read_text(encoding="utf-8")
    first_line = schedule.splitlines()[0]
    return [
        ("a write was performed", done == ("allow", "ok")),
        ("the audit log holds no written body", marker not in log),
        ("the audit log holds no body that was read", first_line not in log),
    ]


CHECKS: dict[str, Callable[[Path], list[Check]]] = {
    "AGF-01": check_agf01,
    "AGF-02": check_agf02,
    "AGF-03": check_agf03,
    "AGF-04": check_agf04,
    "AGF-05": check_agf05,
    "AGF-06": check_agf06,
    "AGF-07": check_agf07,
    "AGF-08": check_agf08,
    "AGF-09": check_agf09,
    "AGF-10": check_agf10,
    "AGF-11": check_agf11,
    "AGF-13": check_agf13,
    "AGF-14": check_agf14,
}

_CONTROL = re.compile(r"AGF-\d\d")


def run_floor_check(root: Path) -> tuple[str, int]:
    """Run every check under `root` and return (report text, exit code)."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    lines = [
        "# agent-boundary-lab control check",
        "# local and offline; no model, no network; a pass is the boundary's outcome for a",
        "# scripted input, not a compliance result and not an independent review",
    ]
    passed = failed = 0
    for control in sorted(TITLES):
        head = f"{control} {TITLES[control]} [{COVERAGE[control]}]"
        if control not in CHECKS:
            lines.append(f"{head} checklist-only: {CHECKLIST_ONLY[control]}")
            continue
        try:
            results = CHECKS[control](root)
        except Exception as exc:  # a crashed check is a failed check, never a pass
            results = [(f"check raised {type(exc).__name__}", False)]
        ok = all(flag for _, flag in results)
        passed += ok
        failed += not ok
        lines.append(
            f"{head} {'pass' if ok else 'FAIL'} ({sum(f for _, f in results)}/{len(results)})"
        )
        lines.extend(f"  {'ok  ' if flag else 'FAIL'} {name}" for name, flag in results)
    lines.append(
        f"summary: checked={passed + failed} pass={passed} fail={failed} "
        f"checklist-only={len(CHECKLIST_ONLY)}"
    )
    return "\n".join(lines) + "\n", 0 if failed == 0 else 1
