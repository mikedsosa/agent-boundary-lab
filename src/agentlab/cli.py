"""Operator CLI. Tokens are printed to stdout and are not written into the sandbox."""

import argparse
import json
import sys
from pathlib import Path

from agentlab.anchorexport import check_anchor, export_tip
from agentlab.approval import issue_token
from agentlab.demo_runner import run_demo
from agentlab.errors import BoundaryDenied
from agentlab.floor_check import run_floor_check
from agentlab.manifest import STATE_NAME as MANIFEST_NAME
from agentlab.manifest import install_manifest
from agentlab.policy import vet
from agentlab.policysnap import compare, policy_sha256
from agentlab.retention import prune, read_keep, verify_with_retention, write_keep
from agentlab.scenarios import run_all
from agentlab.workspace import open_lab

MAX_ACTION_BYTES = 65536


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agentlab")
    sub = parser.add_subparsers(dest="command", required=True)

    demo = sub.add_parser("demo", help="run the offline scripted demo")
    demo.add_argument("--workspace", default="var/demo")

    scen = sub.add_parser("scenarios", help="run the scripted injection scenarios")
    scen.add_argument("--workspace", default="var/scenarios")

    floor = sub.add_parser(
        "floor-check", help="run the per-control checks and print what each showed"
    )
    floor.add_argument("--workspace", default="var/floor-check")

    accept = sub.add_parser(
        "accept-baseline",
        help="record the current policy and manifest hashes as the accepted baseline",
    )
    accept.add_argument("--workspace", required=True)

    drift = sub.add_parser(
        "drift-check", help="compare the live policy and manifest with the recorded baseline"
    )
    drift.add_argument("--workspace", required=True)

    approve = sub.add_parser("approve", help="issue an approval token for one write")
    approve.add_argument("--workspace", required=True)
    approve.add_argument("--action-file", required=True)
    approve.add_argument("--ttl", type=int, default=300)
    approve.add_argument("--confirm", action="store_true")

    execute = sub.add_parser("execute", help="execute one action through the boundary")
    execute.add_argument("--workspace", required=True)
    execute.add_argument("--action-file", required=True)
    execute.add_argument("--approval-token", default=None)
    execute.add_argument(
        "--require-manifest",
        action="store_true",
        help="deny every action unless a valid agent manifest is installed",
    )

    init_agent = sub.add_parser("init-agent", help="install the agent manifest (operator action)")
    init_agent.add_argument("--workspace", required=True)
    init_agent.add_argument("--manifest", required=True)
    init_agent.add_argument("--replace", action="store_true")

    reset = sub.add_parser("reset-usage", help="start a new run: zero the ceilings' counters")
    reset.add_argument("--workspace", required=True)

    revoke = sub.add_parser("revoke", help="stop the agent: every later action is denied")
    revoke.add_argument("--workspace", required=True)
    revoke.add_argument("--reason", default="")

    reinstate = sub.add_parser(
        "reinstate", help="lift the stop; approvals issued before or at now stay invalid"
    )
    reinstate.add_argument("--workspace", required=True)

    status = sub.add_parser("status", help="show the stop state for a workspace")
    status.add_argument("--workspace", required=True)

    export = sub.add_parser(
        "export-tip", help="write the audit tip and record count to a file outside the workspace"
    )
    export.add_argument("--workspace", required=True)
    export.add_argument("--out", required=True)

    anchor = sub.add_parser("check-anchor", help="compare the audit log with an exported tip")
    anchor.add_argument("--workspace", required=True)
    anchor.add_argument("--anchor", required=True)

    keep = sub.add_parser("set-retention", help="set how many of the newest audit records to keep")
    keep.add_argument("--workspace", required=True)
    keep.add_argument("--keep", type=int, required=True)

    prune_cmd = sub.add_parser("prune-audit", help="apply the retention setting to the audit log")
    prune_cmd.add_argument("--workspace", required=True)

    check = sub.add_parser("verify-audit", help="verify the workspace audit chain")
    check.add_argument("--workspace", required=True)

    args = parser.parse_args(argv)
    try:
        if args.command == "demo":
            text, code = run_demo(Path(args.workspace))
            sys.stdout.write(text)
            return code
        if args.command == "scenarios":
            text, code = run_all(Path(args.workspace))
            sys.stdout.write(text)
            return code
        if args.command == "floor-check":
            text, code = run_floor_check(Path(args.workspace))
            sys.stdout.write(text)
            return code
        if args.command in ("export-tip", "check-anchor"):
            return _anchor_command(args)
        if args.command in ("set-retention", "prune-audit"):
            return _retention_command(args)
        if args.command == "verify-audit":
            path = Path(args.workspace) / "audit" / "audit.jsonl"
            ok, detail = verify_with_retention(path)
            print(f"outcome={'allow' if ok else 'deny'} reason={detail}")
            return 0 if ok else 1
        if args.command in ("revoke", "reinstate"):
            return _stop_command(args)
        if args.command == "status":
            return _status(args)
        if args.command in ("accept-baseline", "drift-check"):
            return _baseline_command(args)
        if args.command == "init-agent":
            return _init_agent(args)
        if args.command == "reset-usage":
            return _reset_usage(args)
        raw = _load_action(Path(args.action_file))
        if raw is None:
            print("action JSON could not be parsed", file=sys.stderr)
            return 1
        if args.command == "approve":
            return _approve(args, raw)
        return _execute(args, raw)
    except BoundaryDenied as exc:
        print(f"{exc.reason}: {exc.detail}", file=sys.stderr)
        return 1


def _stop_command(args: argparse.Namespace) -> int:
    now = _now()
    with open_lab(Path(args.workspace), lenient_manifest=True) as lab:
        store = lab.executor.revocation
        if args.command == "revoke":
            state = store.revoke(now, args.reason)
            event = ("operator_revoke", "operator pulled the stop")
        else:
            state = store.reinstate(now)
            event = ("operator_reinstate", "operator lifted the stop")
        logged = lab.executor.record_operator_event(event[0], event[1], now)
    print(f"active={str(state.active).lower()} not_before={state.not_before}")
    if logged.outcome != "allow":
        print("state changed but the audit record was not written", file=sys.stderr)
        return 1
    return 0


def _status(args: argparse.Namespace) -> int:
    with open_lab(Path(args.workspace), lenient_manifest=True) as lab:
        state = lab.executor.revocation.read()
        manifest = lab.executor.manifest
        usage = lab.executor.usage
        counters = None if usage is None else usage.read()
    print(f"active={str(state.active).lower()} not_before={state.not_before} since={state.since}")
    if state.reason:
        print(f"reason={state.reason}")
    if manifest is None:
        print("manifest=none")
    else:
        print(f"manifest agent_id={manifest.agent_id} version={manifest.version}")
        print(f"owner={manifest.owner}")
        print(f"tools={','.join(sorted(manifest.tools))}")
        print(f"manifest_sha256={manifest.sha256}")
    if counters is not None:
        print(f"usage steps={counters['steps']} spent={counters['spent']}")
    return 0


def _init_agent(args: argparse.Namespace) -> int:
    raw = _load_action(Path(args.manifest))
    if raw is None:
        print("manifest JSON could not be parsed", file=sys.stderr)
        return 1
    now = _now()
    operator = Path(args.workspace) / "operator"
    manifest = install_manifest(operator / MANIFEST_NAME, raw, replace=args.replace)
    with open_lab(Path(args.workspace)) as lab:
        logged = lab.executor.record_operator_event(
            "operator_manifest", f"manifest installed v={manifest.version}", now
        )
    print(f"installed agent_id={manifest.agent_id} sha256={manifest.sha256}")
    if logged.outcome != "allow":
        print("manifest installed but the audit record was not written", file=sys.stderr)
        return 1
    return 0


def _reset_usage(args: argparse.Namespace) -> int:
    with open_lab(Path(args.workspace)) as lab:
        if lab.executor.usage is None:
            print("no ceilings are configured: install a manifest first", file=sys.stderr)
            return 1
        lab.executor.usage.reset()
        logged = lab.executor.record_operator_event(
            "operator_reset_usage", "operator started a new run", _now()
        )
    print("usage reset")
    return 0 if logged.outcome == "allow" else 1


def _baseline_command(args: argparse.Namespace) -> int:
    now = _now()
    with open_lab(Path(args.workspace), lenient_manifest=True) as lab:
        store = lab.executor.baseline
        live_policy = policy_sha256()
        live_manifest = "" if lab.executor.manifest is None else lab.executor.manifest.sha256
        print(f"policy_sha256={live_policy}")
        print(f"manifest_sha256={live_manifest or 'none'}")
        if args.command == "accept-baseline":
            previous = store.read()
            store.accept(live_policy, live_manifest)
            what = (
                "none"
                if previous is None
                else ",".join(compare(previous, live_policy, live_manifest)) or "none"
            )
            logged = lab.executor.record_operator_event(
                "operator_accept_baseline",
                f"operator accepted the baseline; replaced: {what}",
                now,
            )
            print(f"baseline accepted; replaced: {what}")
            return 0 if logged.outcome == "allow" else 1
        recorded = store.read()
        if recorded is None:
            lab.executor.record_operator_event(
                "operator_drift_check", "drift check: no baseline recorded", now
            )
            print("drift=unknown reason=no_baseline")
            return 1
        drifted = compare(recorded, live_policy, live_manifest)
        lab.executor.record_operator_event(
            "operator_drift_check",
            "drift check: " + ("none" if not drifted else ",".join(drifted)),
            now,
        )
        print("drift=" + ("none" if not drifted else ",".join(drifted)))
        return 0 if not drifted else 1


def _anchor_command(args: argparse.Namespace) -> int:
    base = Path(args.workspace)
    log = base / "audit" / "audit.jsonl"
    if args.command == "export-tip":
        anchor = export_tip(log, Path(args.out), workspace=base)
        print(f"exported tip={anchor.tip} records={anchor.records}")
        return 0
    ok, detail = check_anchor(log, Path(args.anchor))
    print(f"outcome={'allow' if ok else 'deny'} reason={detail}")
    return 0 if ok else 1


def _retention_command(args: argparse.Namespace) -> int:
    base = Path(args.workspace)
    log = base / "audit" / "audit.jsonl"
    if args.command == "set-retention":
        write_keep(base / "operator", args.keep)
        print(f"keep_records={args.keep}")
        return 0
    keep = read_keep(base / "operator")
    if keep is None:
        print("no retention setting: run set-retention first", file=sys.stderr)
        return 1
    with open_lab(base, lenient_manifest=True) as lab:
        result = prune(log, keep)
        logged = lab.executor.record_operator_event(
            "operator_prune_audit",
            f"retention applied; removed {result.removed}",
            _now(),
        )
    print(f"removed={result.removed} kept={result.kept}")
    return 0 if logged.outcome == "allow" else 1


def _approve(args: argparse.Namespace, raw: object) -> int:
    action = vet(raw)
    if action.capability != "write_file" or action.content is None:
        print("only a write_file action can be approved", file=sys.stderr)
        return 1
    binding = action.binding()
    review = "\n".join(
        [
            f"path={action.path}",
            f"content_len={binding['content_len']}",
            f"content_sha256={binding['content_sha256']}",
            f"digest={action.digest()}",
            f"preview={_preview(action.content)}",
        ]
    )
    print(
        "This signs the parsed action below. Text inside the sandbox is not an approval.",
        file=sys.stderr,
    )
    print(review, file=sys.stderr)
    if not args.confirm:
        print(
            "re-run with --confirm to issue a token for this exact action",
            file=sys.stderr,
        )
        return 2
    with open_lab(Path(args.workspace)) as lab:
        if lab.executor.revocation.read().active:
            print("revoked: the agent is stopped; reinstate before approving", file=sys.stderr)
            return 1
        token = issue_token(lab.key, action, now=_now(), ttl=args.ttl)
    print(token)
    return 0


def _execute(args: argparse.Namespace, raw: object) -> int:
    with open_lab(Path(args.workspace), require_manifest=args.require_manifest) as lab:
        result = lab.executor.execute(raw, approval_token=args.approval_token, now=_now())
    path = ""
    if type(raw) is dict and type(raw.get("args")) is dict:
        candidate = raw["args"].get("path")
        if type(candidate) is str:
            path = candidate
    print(f"outcome={result.outcome} reason={result.reason} path={path}")
    if result.outcome == "allow":
        return 0
    if result.outcome == "needs_approval":
        return 4
    if result.outcome == "deny":
        return 3
    return 1


def _load_action(path: Path) -> object | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if len(data) > MAX_ACTION_BYTES:
        return None
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        return None


_PREVIEW_LIMIT = 120

_PREVIEW_NAMED = {
    "\\": "\\\\",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


def _escape_preview_char(ch: str) -> str:
    if ch in _PREVIEW_NAMED:
        return _PREVIEW_NAMED[ch]
    code = ord(ch)
    # Neutralize C0, DEL, and C1 so CR, ANSI/CSI/OSC, and other controls
    # cannot rewrite the operator's terminal during approve preview.
    if code < 0x20 or 0x7F <= code <= 0x9F:
        return f"\\x{code:02x}"
    return ch


def _preview(content: str) -> str:
    parts = [_escape_preview_char(ch) for ch in content]
    flat = "".join(parts)
    if len(flat) <= _PREVIEW_LIMIT:
        return flat
    used = 0
    kept: list[str] = []
    for piece in parts:
        if used + len(piece) > _PREVIEW_LIMIT:
            break
        kept.append(piece)
        used += len(piece)
    shown = "".join(kept)
    remaining = len(flat) - len(shown)
    return f"{shown}...(truncated, {remaining} more)"


def _now() -> int:
    import time

    return int(time.time())
