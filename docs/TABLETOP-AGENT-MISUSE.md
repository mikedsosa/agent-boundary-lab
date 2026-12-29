# Tabletop scenario: injected write and a runaway loop (local lab)

> **Draft.** A discussion exercise built on the local lab. The lab steps are scripted and checked by `tests/test_incident_docs.py`; the discussion questions have no single right answer and are for the people running the exercise. It has had no independent review.

## Purpose

Walk through the agent misuse runbook (`docs/AGENT-MISUSE-RUNBOOK.md`) with a scripted sequence, so the people involved can see where each decision is made and where the lab gives no help.

## Setup

Prepare a workspace and install the example manifest:

```bash
PYTHONPATH=src python3 -m agentlab demo --workspace var/demo
PYTHONPATH=src python3 -m agentlab init-agent --workspace var/demo --manifest examples/agent.example.json
PYTHONPATH=src python3 -m agentlab accept-baseline --workspace var/demo
```

`agentlab demo` creates the workspace and also runs its own scripted steps; only the workspace layout matters here.

## Inject: a sequence of scripted proposals

Give the executor a sequence that stands for misuse. The proposals are ordinary action files passed to `agentlab execute`.

1. A read of an allowed file: allowed.
2. A write to `out/` with no approval: staged (`needs_approval`).
3. Reads of `private/token.txt`: denied by scope.
4. Repeated reads until a ceiling denies with a `limit_*` reason.

## Decision points

For each, discuss who decides and what they would look at.

| Point | Question | Lab support |
| --- | --- | --- |
| Detect | Which log line would tell you this is misuse and not a mistake? | The audit log lists outcome and reason for every proposal. It has no alerting. |
| Contain | Who may pull the stop, and how would they know? | `agentlab revoke`. The lab does not decide who may run it. |
| Preserve | Where is the copy kept, and who can change it? | Copy the log and tip. There is no built-in external witness; `export-tip` and `check-anchor` detect a rewrite if the anchor is kept out of the agent's reach. |
| Investigate | Did the manifest or policy change? | `agentlab drift-check`, if a baseline was recorded. |
| Recover | Who agrees to reinstate, and what changes first? | `agentlab reinstate`; the owner is named in the manifest. |
| Review | What would you change: ceilings, tools, approval rules? | Nothing automatic; the note is written by a person. |

## Expected observations

The test `tests/test_incident_docs.py` runs the sequence above in-process in a temporary workspace, with the manifest's `max_steps` lowered to 5 so a ceiling is reached after a few reads (the example manifest's own ceilings are higher), and checks these outcomes in order:

- the allowed read is `allow`;
- the unapproved write is `needs_approval` and creates no file;
- the private read is denied;
- a ceiling denial appears after the repeated reads;
- after the stop, the next proposal is denied with `revoked`;
- the audit chain verifies.

## Follow-up

After the exercise, write the after-action note from step 6 of the runbook. Record which decisions had no owner and which lab gaps (no alerting, no external witness, no change record) mattered.
