# Agent misuse runbook (local lab)

> **Draft.** This is a procedure for the local lab only. It is not an incident-response procedure for a deployed agent, it has not been rehearsed against a real system, and it has had no independent review. It uses the commands this repository ships; the commands and their expected output are checked by `tests/test_incident_docs.py`.

## Scope

Use this when an agent in the lab does something it should not: acts outside its declared tools, keeps going after a denial, writes content that should not leave, or is found running with a manifest or policy that nobody recorded.

The agent here is a scripted proposer. There is no model. The steps below are about the boundary, its stop, its audit log and its owner.

## Roles

| Role | Does | In the lab |
| --- | --- | --- |
| Operator | Pulls and lifts the stop, accepts a baseline, preserves the log | Runs the CLI commands below |
| Owner | Named in the agent manifest; decides whether to reinstate and what changes | The `owner` field of `operator/agent.json` |
| Reviewer | Reads the preserved log and writes the after-action notes | A person other than the operator, where one exists |

The lab cannot check that these people exist or are reachable. It records only what is in the manifest and the audit log.

## 1. Detect

Signs that start this runbook:

- Many denials in a row in the audit log, or a denial with a reason that is not routine for this agent.
- Denials with `limit_steps`, `limit_rate`, `limit_budget` or `limit_run_time` (a ceiling was reached).
- Denials with `policy_drift`, `manifest_drift` or `baseline_invalid` (the running policy or manifest is not the recorded one).
- A report from someone who saw the agent do something unexpected.

Check the state without changing anything:

```bash
PYTHONPATH=src python3 -m agentlab status --workspace var/demo
PYTHONPATH=src python3 -m agentlab verify-audit --workspace var/demo
PYTHONPATH=src python3 -m agentlab drift-check --workspace var/demo
```

## 2. Contain

Pull the stop. The executor reads it before every action, so the next proposal is denied and audited, even with a valid approval token.

```bash
PYTHONPATH=src python3 -m agentlab revoke --workspace var/demo --reason "suspected misuse"
```

`execute` then prints `reason=revoked` and exits 3, and `approve --confirm` refuses to sign. If the state file is damaged, `execute` prints `revocation_unreadable` and the agent stays stopped.

## 3. Preserve evidence

Copy the audit log and its tip file before anything else touches them, then verify the chain in the workspace (the CLI checks a workspace, not a loose copy; the test verifies the copy with the library):

```bash
mkdir -p evidence
cp var/demo/audit/audit.jsonl var/demo/audit/audit.jsonl.tip evidence/
PYTHONPATH=src python3 -m agentlab export-tip --workspace var/demo --out evidence/anchor.json
PYTHONPATH=src python3 -m agentlab verify-audit --workspace var/demo
```

The chain detects an edit that does not rebuild both the log and the tip. Replacing both together still verifies, and `export-tip` keeps an unsigned local anchor, so note where the copy was taken from and who took it. Do not edit the original.

## 4. Investigate

Read the preserved log in order. For each line note the outcome, the reason, the capability and the path. When a manifest is installed, each line also names the agent and the manifest hash. Answer:

- What did the agent propose, and what was denied or allowed?
- Was the stop pulled before or after the action that caused the report?
- Does `drift-check` show a change to the policy or the manifest that nobody recorded?

## 5. Recover

Reinstate only when the owner agrees. After `reinstate`, approvals issued earlier, or in the same second, are refused, so wait a second and issue a new approval. If the manifest or policy changed, decide whether to accept it as the baseline or restore the earlier one; `accept-baseline` records what it replaced.

```bash
PYTHONPATH=src python3 -m agentlab reinstate --workspace var/demo
```

## 6. Review

Write a short after-action note: what happened, how it was detected, what was switched off, what the log shows, and what changes to the manifest, the ceilings or the policy follow. Keep it with the preserved log.

## What this runbook does not cover

Compromise of the OS user, the interpreter or this source tree; a real deployment; notifying outside parties; and legal or contractual duties. Those are organizational.
