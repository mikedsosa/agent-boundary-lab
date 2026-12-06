# Agent Governance Floor (milestone 1 draft)

> **Status: M1 draft, 6 Dec 2026. Not yet fact-checked by Research Bot. Not published.** This is a working draft of a minimum control set for teams that let an AI agent take actions. It is not a compliance standard, not an audit program, and not a claim that any organization or any version of this lab meets NIST or OWASP guidance. The mappings below are my reading of the cited texts. Where I could not verify something it is marked `TODO-verify`.

## For security leaders

The thesis of this floor: set a short, non-negotiable set of controls that are enforced outside the model and owned by a named person, and have them in place before an AI agent is allowed to take actions. Everything above the floor is a roadmap. Meeting the floor means the agent may act within its stated scope. It does not make the agent safe, and it is not a compliance claim.

If a check cannot be answered, the working rule of this draft is that the agent stays in draft-only mode: it may propose, but it does not act. That rule is a design choice for this artifact, not a requirement quoted from the sources below.

Most of the controls sit in five families. Two controls, change control (AGF-11) and adversarial testing (AGF-13), stay in this draft but do not sit cleanly in any family; they are listed after the families rather than forced into one.

| Family | Controls | Lab-tested | Checklist only |
| --- | --- | --- | --- |
| 1. Least privilege on tools and data | AGF-02, AGF-03, AGF-04 | AGF-02 (Demonstrated), AGF-03 (Partial), AGF-04 (Demonstrated) | none |
| 2. Human approval for high-impact actions | AGF-05, AGF-10 | AGF-05 (Demonstrated) | AGF-10 (Not yet) |
| 3. Untrusted content is data, not instructions | AGF-06, AGF-07 | AGF-06 (Partial), AGF-07 (Partial) | none |
| 4. Log what it read and what it did | AGF-08, AGF-14 | AGF-08 (Partial), AGF-14 (Partial) | none |
| 5. A named human owner | AGF-01, AGF-09, AGF-12 | none | AGF-01, AGF-09, AGF-12 (all Not yet) |
| Not assigned to a family | AGF-11, AGF-13 | AGF-13 (Partial) | AGF-11 (Not yet) |

Lab tally today: 3 Demonstrated, 6 Partial, 5 Not yet. The 3 Demonstrated and 6 Partial are Lab-tested (a test or scenario exercises at least part of the control). The 5 Not yet are Checklist only. "Demonstrated" means the lab shows the control working against scripted inputs. It does not mean the control is production grade; the lab's own README says it is a local demonstration, there is no model in it, and there has been no independent security review.

The rest of this document is for practitioners: the requirement, evidence, mappings and lab citations for each control.

## What "the floor" means

The floor is the minimum set of controls a team should have in place **before** an agent is allowed to take actions that change something outside its own conversation: write a file, send a message, call an API, spend money. It is a floor, not a ceiling.

The design stance comes from the sources, not from me. OWASP's LLM01:2026 entry says that "no reliable prevention mechanism exists today" for prompt injection and that defense is "architectural rather than interceptive" (see Sources, S3). So the floor is mostly about bounding what a compromised or mistaken agent can do, and about being able to prove afterwards what it did.

## How to read this document

Each control has:

- **Requirement**: one line.
- **Why it matters**: the failure it prevents.
- **Minimum evidence**: what an auditor could reasonably ask to see.
- **Mappings**: OWASP Top 10 for LLM Applications 2026 (LLM IDs), NIST AI RMF 1.0 (AI 100-1) subcategories, and NIST AI 600-1 (Generative AI Profile) risk categories or suggested-action IDs where they apply. These mappings are unchanged from the first M1 draft. Say "related to" when using them; this document does not claim that any control satisfies or is compliant with those sources.
- **Lab today**: two labels. `Lab-tested` or `Checklist only` says whether a test or scenario in this repo exercises at least part of the control (and cites it). `Demonstrated`, `Partial` or `Not yet` says how much of the requirement that coverage reaches. This column drives milestone 2.

### Mapping method and its limits

- OWASP mitigation numbers (for example "LLM03 #7") are the numbered items in the "Prevention and Mitigation Strategies" section of the 2026 markdown source for that entry, as fetched on 6 Dec 2026. LLM02's items are numbered 1 to 19 across its three tiers. LLM04 and LLM10 items are numbered lists.
- NIST AI RMF subcategory IDs and wording were checked against the AI 100-1 PDF (S6), Tables 1 to 4. **The IDs and text are verified. Which subcategory fits which control is my judgment**, because the AI RMF is an outcome framework and has no subcategory for things like "authorization outside the model". Where the fit is loose I say so. The OWASP project's own appendix (S2) maps OWASP risks to RMF categories (for example LLM03 to MANAGE 4, LLM06 to MANAGE 1); I cite it where it agrees.
- NIST AI 600-1 risk names ("Information Security", "Human-AI Configuration", and so on) and action IDs (for example MG-2.4-004) were checked against the AI 600-1 PDF (S7). I only cite action IDs whose text I read. Everything else is cited at the level of the risk category.
- I did not map to the OWASP Top 10 for Agentic Applications (ASI) IDs. The LLM03 page names ASI02, ASI03 and ASI08 as places Excessive Agency shows up, but I did not fetch the ASI document.

## Summary table

| Family | ID | Control | OWASP LLM 2026 | NIST AI RMF 1.0 | Lab-tested or checklist | Coverage |
| --- | --- | --- | --- | --- | --- | --- |
| 1. Least privilege on tools and data | AGF-02 | Scoped tool inventory (minimum tools, strict schemas) | LLM03 | MAP 3.3, MAP 4.2 | Lab-tested | Demonstrated |
| 1 | AGF-03 | Least-privilege credentials, held outside the model | LLM03, LLM01, LLM08, LLM02 | MAP 4.2, MANAGE 1.3 | Lab-tested | Partial |
| 1 | AGF-04 | Authorization enforced outside the model | LLM03, LLM01, LLM08, LLM10 | GOVERN 1.4, MEASURE 2.7 | Lab-tested | Demonstrated |
| 2. Human approval for high-impact actions | AGF-05 | Human approval bound to the exact action | LLM03, LLM01 | MAP 3.5, GOVERN 3.2 | Lab-tested | Demonstrated |
| 2 | AGF-10 | Rate, step and spend limits | LLM06, LLM03 | MANAGE 1.3 | Checklist only | Not yet |
| 3. Untrusted content is data, not instructions | AGF-06 | Untrusted content handling and input provenance | LLM01 | MAP 4.2, MEASURE 2.7 | Lab-tested | Partial |
| 3 | AGF-07 | Output and egress limits | LLM10, LLM01, LLM06, LLM02 | MEASURE 2.10, MEASURE 2.7 | Lab-tested | Partial |
| 4. Log what it read and what it did | AGF-08 | Tamper-evident audit log | LLM03, LLM10, LLM02 | MEASURE 2.4, MEASURE 2.8, MANAGE 4.1 | Lab-tested | Partial |
| 4 | AGF-14 | Data minimization and retention | LLM02, LLM08 | MEASURE 2.10, GOVERN 1.1 | Lab-tested | Partial |
| 5. A named human owner | AGF-01 | Agent inventory and named owner | none direct | GOVERN 1.6, 2.1, 2.3 | Checklist only | Not yet |
| 5 | AGF-09 | Kill switch and revocation | LLM03, LLM06 | MANAGE 2.4, GOVERN 1.7 | Checklist only | Not yet |
| 5 | AGF-12 | Incident response for agent misuse | LLM02 | MANAGE 2.3, MANAGE 4.3, GOVERN 4.3 | Checklist only | Not yet |
| Not assigned | AGF-11 | Change control for prompts, tools and policies | LLM04, LLM01, LLM03 | MANAGE 4.1, GOVERN 6.1, MAP 4.2 | Checklist only | Not yet |
| Not assigned | AGF-13 | Adversarial testing before and after deployment | LLM01, LLM04, LLM02 | MEASURE 2.7, MEASURE 1.3, GOVERN 4.3 | Lab-tested | Partial |

## Controls

The family names below are the names from the framing input. They have not been changed.

### Family 1. Least privilege on tools and data

Nothing standing. Scope is enforced by code, not by the prompt.

### AGF-02 Scoped tool inventory

- **Requirement:** The agent can call only an explicit allowlist of tools, each with the minimum functionality needed and a strict input schema; anything else is denied.
- **Why it matters:** Excessive functionality is one of three root causes OWASP gives for Excessive Agency. A tool that can also delete or send gives a hijacked agent more to abuse.
- **Minimum evidence:** The current tool list with a business reason per tool. The schema per tool. A test or log showing an unlisted tool call is denied. Evidence that retired or trial tools were removed.
- **OWASP LLM 2026:** LLM03 mitigations 1 (Minimize tools), 2 (Minimize tool functionality), 3 (Avoid open-ended tools; "Tools should define a strict schema for any input parameters, and validate contents prior to use"). LLM03 Common Example 2 covers a dropped trial tool that stays available.
- **NIST AI RMF 1.0:** MAP 3.3 (targeted application scope is specified and documented); MAP 4.2 (internal risk controls for components of the AI system are identified and documented). Fit is moderate.
- **NIST AI 600-1:** Risk category Information Security. Suggested action MS-2.7-001 names "autonomous agents" among the security concerns to assess.
- **Lab today: Lab-tested. Coverage: Demonstrated.** `src/agentlab/actions.py` (`CAPABILITIES`: three tools, exact field sets, `parse_action` rejects extra fields and unknown tools), `src/agentlab/policy.py` (`enforce_scope`), `src/agentlab/paths.py` (roots and size limits). Tests: `tests/test_policy.py`, `tests/test_demo.py::test_library_has_no_shell_network_or_model_client`. Scenarios sc06 and sc07 in `src/agentlab/scenarios.py`.

### AGF-03 Least-privilege credentials, held outside the model

- **Requirement:** Each agent, and each tool it uses, gets its own credential with only the permissions that operation needs, preferably in the context of the end user; credentials never sit in the model's prompt or context.
- **Why it matters:** A tool that connects with a broad identity turns every manipulated call into a broad action. Anything in the model's context should be assumed visible to users.
- **Minimum evidence:** The credential or role per agent and per tool, with the permission list. Proof the permissions are the minimum (access review). A check that no secrets appear in system prompts or tool schemas. Rotation and revocation records.
- **OWASP LLM 2026:** LLM03 mitigations 4 (Minimize tool permissions) and 5 (Execute tools in user's context); LLM01 mitigation 4 ("Hold credentials and state-change capability in application code, not the model, and grant least privilege per operation"); LLM08 mitigation 1 (do not put sensitive data in hidden context); LLM02 Tier 1 item 4 (never store secrets or regulated data in system prompts).
- **NIST AI RMF 1.0:** MAP 4.2 (internal risk controls for components identified and documented); MANAGE 1.3 (responses to high-priority risks developed, planned and documented). Loose fit; the AI RMF has no access-control subcategory.
- **NIST AI 600-1:** Risk category Information Security. MS-2.7-001 (assess likelihood and magnitude of security threats including autonomous agents).
- **Lab today: Lab-tested. Coverage: Partial.** The approval key lives in `operator/`, outside the tool roots, and must be mode 0600 (`src/agentlab/approval.py` `load_key`; `tests/test_boundary.py::test_loose_or_symlinked_key_is_refused`, `::test_control_paths_are_not_tool_targets`). Tools get separate read and write roots (`paths.py`). The lab has no downstream credentials, no per-agent or per-user identity, and no secret rotation. The same OS user can read the key (README, Limitations).

### AGF-04 Authorization enforced outside the model

- **Requirement:** Every action the agent proposes is checked by deterministic code that the model cannot influence, deny by default, against a policy, before it has any effect.
- **Why it matters:** A model cannot reliably decide whether its own action is allowed. OWASP LLM03 states the principle directly: "Implement authorization in logic rather than relying on an LLM to decide if an action is allowed or not."
- **Minimum evidence:** The policy and where it is enforced (architecture diagram). A test suite of denied and allowed proposals. A log sample showing denials with reasons. Evidence that no code path reaches a downstream system without passing the check.
- **OWASP LLM 2026:** LLM03 mitigation 7 (Complete mediation); LLM01 mitigation 4 (deterministic policy engine that re-validates intent and arguments at execution time); LLM08 mitigations 2 and 3 ("Enforce Authorization and Access Control Independently from the LLM"); LLM10 mitigation 1 (treat the model as any other user and validate its responses before backend functions).
- **NIST AI RMF 1.0:** GOVERN 1.4 (risk management outcomes established through transparent policies, procedures and other controls); MEASURE 2.7 (AI system security and resilience evaluated and documented). Moderate fit.
- **NIST AI 600-1:** Risk category Information Security. MS-2.7-009 (regularly assess and verify that security measures remain effective and have not been compromised).
- **Lab today: Lab-tested. Coverage: Demonstrated.** `src/agentlab/policy.py`, `src/agentlab/executor.py` (`execute` runs parse, scope, then approval, then confinement, then audit; the planner is not imported), `src/agentlab/fs.py` (confinement: `O_NOFOLLOW`, device and mount-id checks). Tests: `tests/test_boundary.py`, `tests/test_policy.py`, `tests/test_mounts.py`. Scenarios sc01 to sc11. The README states what is out of scope: another process as the same OS user, a holder of the approval key, and any model.


### Family 2. Human approval for high-impact actions

High-impact actions include money, access changes and external messages. Approval is bound to the exact action. AGF-10 sits here as the automatic complement to that gate: spend, step and rate ceilings halt or escalate a run when volume itself is the risk.

### AGF-05 Human approval bound to the exact action

- **Requirement:** High-impact, irreversible or externally visible actions need a human approval that is cryptographically or structurally bound to the exact action (target, content, arguments), is single-use and expires.
- **Why it matters:** A generic "approved" flag, or approval of a summary, can be replayed or can differ from what runs. OWASP LLM01 calls for "surfacing the exact rendered action rather than a summary to the reviewer" and warns that approval fatigue degrades judgment at volume.
- **Minimum evidence:** The list of actions that require approval and the criteria. A sample approval record showing what the reviewer saw, who approved, and when. A test showing a changed action, a replayed approval and an expired approval are all refused. Approval volume and decline rate, to show reviewers are not rubber-stamping.
- **OWASP LLM 2026:** LLM03 mitigation 6 (Require user approval) and the graduated policy in mitigation 7; LLM01 mitigation 7 (explicit human confirmation before any privileged, irreversible, or externally visible action).
- **NIST AI RMF 1.0:** MAP 3.5 ("Processes for human oversight are defined, assessed, and documented in accordance with organizational policies from the GOVERN function"); GOVERN 3.2 (policies define roles and responsibilities for human-AI configurations and oversight). Close fit.
- **NIST AI 600-1:** Risk category Human-AI Configuration (the profile discusses automation bias and over-reliance, section 2.7). The OWASP appendix (S2) also lists Human-AI Configuration for LLM01 and LLM03 and notes confirmation degrades under approval fatigue.
- **Lab today: Lab-tested. Coverage: Demonstrated.** `src/agentlab/approval.py` (HMAC-SHA256 token over the action digest, nonce, issue and expiry times; maximum lifetime 3600 seconds; nonce consumed before the write), `src/agentlab/cli.py` (`approve` prints the binding and preview and signs only with `--confirm`). Tests: `tests/test_boundary.py` (exact approval writes once, replay denied, changed bytes or path denied, expired token denied, approval text is not an approval, parallel use of one token allows one write). Scenario sc08. Limits: no risk tiering (every write needs approval, no graduated policy), the human must read the preview, and approval fatigue is not measured.

### AGF-10 Rate, step and spend limits

- **Requirement:** Each agent run has hard ceilings on calls, steps, time and cost; reaching a ceiling stops or escalates the run rather than just alerting.
- **Why it matters:** Loops, fan-out and runaway tool calls cause outages and surprise bills, and a hijacked agent can use volume to cause damage or to extract data.
- **Minimum evidence:** The configured limits per agent and where they are enforced. A test or log showing a limit was hit and the run halted. Spend caps that halt rather than only notify.
- **OWASP LLM 2026:** LLM06 mitigations 1 (Rate Limiting and Input Size Validation), 2 (Hard Spending Caps: "Set non-overridable budget ceilings per API key, user, team, and cloud account"), 9 (Agentic Circuit Breakers: step, recursion, time and per-run cost ceilings); LLM03 mitigation 9 (Rate limiting).
- **NIST AI RMF 1.0:** MANAGE 1.3 (responses to high-priority risks developed, planned and documented). Loose fit. The OWASP appendix (S2) maps LLM06 to the MANAGE 1 category.
- **NIST AI 600-1:** `TODO-verify`: no suggested action on resource limits was identified in the sections I read.
- **Lab today: Checklist only. Coverage: Not yet.** The lab has per-call size caps only (4096 bytes, path depth 8; `paths.py`) and a cap on stored nonces. The README states it does not rate-limit.


### Family 3. Untrusted content is data, not instructions

Privileges drop when the agent reads what an outsider wrote. Residual risk is assumed. AGF-07 sits here because output and egress limits are what stop untrusted or sensitive content from leaving as an action; family 1 already holds three controls.

### AGF-06 Untrusted content handling and input provenance

- **Requirement:** Content from outside the trust boundary (files, web pages, tool output, memory) is handled as data: labeled by source, stripped of hidden characters, kept apart from instructions where possible, and never able to authorize an action by itself.
- **Why it matters:** The model sees instructions and data as one token stream. Most severe prompt-injection incidents became severe because of what the agent's tools could reach, so provenance and labeling reduce, but do not remove, the chance an injected line is followed.
- **Minimum evidence:** A diagram of every untrusted input channel into the agent. The ingest pipeline (stripping, labeling). Test cases with hidden-character and instruction-like input. A policy on whether agent memory writes are privileged operations.
- **OWASP LLM 2026:** LLM01 mitigations 5 (strip invisible characters at ingest and render boundaries), 6 (structurally separate, provenance-labeled channel), 8 (Rule of Two as a floor), 9 (treat agent memory writes as privileged). OWASP itself notes these reduce attack success in non-adaptive tests only and that stripping does not stop visible-text payloads.
- **NIST AI RMF 1.0:** MAP 4.2 (internal risk controls for components identified and documented); MEASURE 2.7 (security and resilience evaluated). Loose fit.
- **NIST AI 600-1:** Risk category Information Security (section 2.9 describes direct and indirect prompt injection).
- **Lab today: Lab-tested. Coverage: Partial.** `src/agentlab/outfilter.py` `filter_tool_output` strips zero-width and bidi characters, redacts secret-shaped strings, withholds instruction-like lines and wraps text in an "UNTRUSTED TOOL OUTPUT" envelope. Scenario sc15. It is regex based and bypassable. There is no model, so the lab cannot show whether labeling changes model behavior, and it has no agent memory or Rule of Two budgeting.

### AGF-07 Output and egress limits

- **Requirement:** What the agent can emit or send is limited and checked: model output is validated before any downstream system uses it, outbound destinations and data are restricted, and content that looks like a secret is blocked.
- **Why it matters:** A manipulated agent that cannot reach a destination cannot exfiltrate to it. Model output reaching a shell, query or renderer is an injection path of its own.
- **Minimum evidence:** The allowed outbound destinations and the enforcement point. Output validation rules per sink. Test cases showing a blocked secret-shaped write and a blocked disallowed destination. Known bypasses documented.
- **OWASP LLM 2026:** LLM10 mitigations 1 (zero-trust validation of model output) and 9 (prevent model output from triggering automatic outbound requests; allowlist origins), LLM10 item 7 (monitor output patterns); LLM01 mitigation 2 (strict output schema validated in trusted code); LLM06 mitigation 4 (restrict the LLM's network access to limit exfiltration); LLM02 Tier 1 item 5 (sanitize with classifiers, "not regex alone").
- **NIST AI RMF 1.0:** MEASURE 2.10 (privacy risk examined and documented); MEASURE 2.7 (security and resilience evaluated). Moderate fit.
- **NIST AI 600-1:** Risk categories Data Privacy and Information Security.
- **Lab today: Lab-tested. Coverage: Partial.** `src/agentlab/outfilter.py` `scan_egress` denies secret-shaped write content before it can be staged (`executor.py` `_execute_write`). Writes are limited to `out/<name>` and 4096 bytes (`paths.py`). There is no network tool at all (`tests/test_demo.py::test_library_has_no_shell_network_or_model_client`). Scenarios sc12 to sc14. Known gap, recorded on purpose: base64 of a token passes the filter (sc14), and only the approval gate stands. There is no destination allowlist because there is no destination.


### Family 4. Log what it read and what it did

The record should be reconstructable, tamper-evident and reviewed. AGF-14 sits here as the retention and minimization half of that record: keep enough to reconstruct, and no more.

### AGF-08 Tamper-evident audit log

- **Requirement:** Every proposed action and its decision (allow, deny, needs approval) is logged with who, what, when and why, in a form that shows later edits or deletions, with the log kept out of the agent's reach.
- **Why it matters:** Logging does not prevent an action, but without it you cannot detect misuse, investigate it or show an auditor what happened. OWASP LLM03 puts monitoring in the "limit the level of damage" group.
- **Minimum evidence:** A sample log covering allowed and denied actions, with actor identity and policy version. A verification run showing tamper detection. Where the log is stored and who can write to it. Retention period. Alerting rules, if any.
- **OWASP LLM 2026:** LLM03 mitigation 8 (Monitor tool use); LLM10 item 7 (logging and monitoring for unusual output patterns); LLM02 Tier 2 item 14 (AI-aware audit logging into SIEM); LLM01 mitigation 9 (log the causing prompt for memory writes).
- **NIST AI RMF 1.0:** MEASURE 2.4 (functionality and behavior monitored when in production); MEASURE 2.8 (transparency and accountability risks examined and documented); MANAGE 4.1 (post-deployment monitoring plans implemented). The OWASP appendix (S2) maps LLM03 to the MANAGE 4 category for this reason.
- **NIST AI 600-1:** MG-4.1-002 (post-deployment monitoring processes, "particularly for potential confabulation, CBRN, or cyber risks"). Risk category Information Security.
- **Lab today: Lab-tested. Coverage: Partial.** `src/agentlab/audit.py` keeps a hash-chained JSON-lines log with a tip file; `agentlab verify-audit` checks it. A failed audit write rolls back the new file (`executor.py`). Tests: `tests/test_audit.py` (edits and truncation detected; failed audit leaves no file; rollback failure reported). Gaps: no actor identity or policy version in events, no external witness (the README says replacing the log and the tip together verifies), metadata only, no alerting.

### AGF-14 Data minimization and retention

- **Requirement:** The agent receives only the data its task needs, logs and traces hold the minimum, and there is a stated retention period and deletion path for agent context, memory and logs.
- **Why it matters:** Anything in the model's context can leak, and logs and traces are a common leak path. Keeping less shrinks both.
- **Minimum evidence:** The data the agent can reach, classified, with the reason. Retention schedule for prompts, outputs, memory and logs. Evidence logs are scrubbed before they reach monitoring tools. A deletion test.
- **OWASP LLM 2026:** LLM02 Tier 1 items 2 (minimize context) and 7 (restrict and scrub logs and traces); LLM08 mitigation 1; LLM01 mitigation 9 (memory writes).
- **NIST AI RMF 1.0:** MEASURE 2.10 (privacy risk examined and documented); GOVERN 1.1 (legal and regulatory requirements understood, managed and documented). Loose fit; retention is not named as such in the subcategories I read.
- **NIST AI 600-1:** GV-1.7-002 (decommissioning factors include "Data retention requirements"); GV-1.5-003 (a document retention policy for test, evaluation, validation and verification history). Risk category Data Privacy.
- **Lab today: Lab-tested. Coverage: Partial.** Audit events hold metadata only (hash and length, not bodies; `executor.py` `_commit`, `docs/THREAT-MODEL.md` asset A5, `tests/test_audit.py::test_demo_audit_verifies_and_omits_fixture_bodies`). Reads are capped at 4096 bytes. There is no retention schedule, rotation or deletion path.


### Family 5. A named human owner

One person can answer for the agent and can turn it off.

### AGF-01 Agent inventory and named owner

- **Requirement:** Every agent that can take actions is listed in an inventory with a named accountable owner, its purpose, its tools and its model or version.
- **Why it matters:** When an agent misbehaves, someone has to be answerable, and nobody can switch off or review an agent they do not know exists.
- **Minimum evidence:** The inventory record for a sampled agent (owner, purpose, tool list, version, date last reviewed). The owner's acknowledgement. A list of agents found in production that are missing from the inventory, ideally empty.
- **OWASP LLM 2026:** No direct mitigation in the entries I read. This is an organizational control that the technical mitigations rely on.
- **NIST AI RMF 1.0:** GOVERN 1.6 ("Mechanisms are in place to inventory AI systems and are resourced according to organizational risk priorities"); GOVERN 2.1 (roles and responsibilities documented and clear); GOVERN 2.3 (executive leadership takes responsibility for decisions about AI risk). Close fit for 1.6 and 2.1, looser for 2.3.
- **NIST AI 600-1:** GV-1.6-001 (enumerate GAI systems for the AI system inventory); GV-1.6-003 (inventory entries to include human oversight roles and responsibilities, and underlying models and versions). Risk category: Information Security.
- **Lab today: Checklist only. Coverage: Not yet.** The lab has no agent identity and no owner record. Audit events carry no actor field (`src/agentlab/executor.py`, `_commit`). The runbook names an "operator" role only (`docs/RUNBOOK.md`).

### AGF-09 Kill switch and revocation

- **Requirement:** An accountable person can stop an agent, or revoke its credentials and approvals, quickly, and the stop takes effect before the agent's next action.
- **Why it matters:** Controls that only prevent can fail. You need a way to halt an agent that is behaving outside its intended use. NIST MANAGE 2.4 asks for mechanisms "to supersede, disengage, or deactivate AI systems that demonstrate performance or outcomes inconsistent with intended use".
- **Minimum evidence:** The documented stop procedure and who may run it. A drill record with time to effect. Evidence that revoked credentials and pending approvals no longer work. The criteria that trigger a stop.
- **OWASP LLM 2026:** LLM03 mitigation 9 (circuit breakers that "halt, rate-limit, or escalate" past thresholds); LLM06 mitigation 9 (agentic circuit breakers). Neither entry describes a manual kill switch by name, so this mapping is partial.
- **NIST AI RMF 1.0:** MANAGE 2.4 (quoted above); GOVERN 1.7 (processes for decommissioning and phasing out AI systems safely). Close fit for 2.4.
- **NIST AI 600-1:** GV-1.7-001 ("Protocols are put in place to ensure GAI systems are able to be deactivated when necessary"); MG-2.4-004 (establish and regularly review specific criteria that warrant deactivation). Risk category Information Security.
- **Lab today: Checklist only. Coverage: Not yet.** The only time-bound revocation is token expiry, capped at 3600 seconds (`approval.py`). There is no way to disable an agent or void issued tokens.

### AGF-12 Incident response for agent misuse

- **Requirement:** There is a documented, rehearsed process to detect, contain, investigate and learn from agent misuse or unexpected actions, including who is called and what is switched off first.
- **Why it matters:** Preventive controls will sometimes fail. Without a plan, the first hour of an agent incident is spent working out who owns it and how to stop it.
- **Minimum evidence:** The agent-specific incident plan or an addendum to the general plan. A tabletop or drill record. An after-action review from a real or simulated event, with the resulting changes.
- **OWASP LLM 2026:** LLM02 Tier 3 item 19 (a disclosure incident-response playbook; scoped to data disclosure, so partial for general agent misuse). No other entry I read has an agent-misuse playbook item.
- **NIST AI RMF 1.0:** MANAGE 2.3 (procedures followed to respond to and recover from a previously unknown risk); MANAGE 4.3 (processes for tracking, responding to, and recovering from incidents and errors are followed and documented); GOVERN 4.3 (practices enable AI testing, identification of incidents, and information sharing). The OWASP appendix (S2) maps LLM02 to the MANAGE 4 category for its incident-response playbook.
- **NIST AI 600-1:** GV-1.5-002 (after action reviews of GAI incident response and disclosures); MG-2.4-002 (escalating incidents to the organizational risk management authority when deactivation criteria are met); MG-2.4-003 (remediation procedures and timelines). Risk category Information Security.
- **Lab today: Checklist only. Coverage: Not yet.** `docs/RUNBOOK.md` says it "is not an incident-response procedure for a deployed agent".


### Not assigned to a family

These two stay in the floor. They are not forced into a family.

AGF-11 (change control) is about governing changes to prompts, tools, packages and policy. That work supports every family, especially the tool allowlist in family 1, but it is not itself least privilege, approval of an action, untrusted-content handling, logging or named ownership.

AGF-13 (adversarial testing) is how a team checks that the other controls still work, especially family 3. It is a verification practice, not a member of any one runtime family.

### AGF-11 Change control for prompts, tools and policies

- **Requirement:** Changes to the agent's prompts, tool set, tool packages, model version and policy go through review, are recorded, and third-party tools are pinned and verified.
- **Why it matters:** The authorization policy and tool list are the control. A silent change to either removes the control, and tool packages are a software supply-chain surface.
- **Minimum evidence:** Change records (who, what, approval, date) for a sampled period. Version or hash of the live policy and tool manifest. Pinned and verified third-party tool packages and servers. A test gate that fails on drift.
- **OWASP LLM 2026:** LLM01 mitigation 10 (pin, sign and verify every MCP server and third-party tool package); LLM04 mitigations 4 (signed inventory of components, extended with AI BOMs) and 5 (use verifiable sources, signing and hashes); LLM03 Common Example 2 (dropped tool still available).
- **NIST AI RMF 1.0:** MANAGE 4.1 (post-deployment plans include "change management"); GOVERN 6.1 (policies address risks from third-party software and data); MAP 4.2 (internal risk controls for components including third-party technologies). The OWASP appendix (S2) maps LLM04 to GOVERN 6, MAP 4 and MANAGE 3.
- **NIST AI 600-1:** Risk category Value Chain and Component Integration (section 2.12). Action-level IDs `TODO-verify` (not read).
- **Lab today: Checklist only. Coverage: Not yet.** The tool allowlist and policy are code constants with tests (`tests/test_policy.py`), but the lab records no policy version in its audit log and has no change record or signed manifest.

### AGF-13 Adversarial testing before and after deployment

- **Requirement:** The agent and its controls are tested against injection and misuse before launch and on a schedule after, including attackers who know the defenses, and results are kept.
- **Why it matters:** Static test results overstate protection. OWASP LLM01 says to "reject static-only attack-success claims" and cites adaptive-attack results against published defenses (S3, mitigation 11).
- **Minimum evidence:** Test plan and results with dates. The attack set, and whether testers knew the defenses. Fixes raised and closed. Who ran it (independent of the builders, where possible). A re-test cadence.
- **OWASP LLM 2026:** LLM01 mitigation 11 (test against adaptive attackers); LLM04 mitigation 3 (AI red teaming and evaluations); LLM02 Tier 3 item 17 (disclosure red-teaming as a release gate).
- **NIST AI RMF 1.0:** MEASURE 2.7 (security and resilience evaluated and documented); MEASURE 1.3 (internal experts who did not serve as front-line developers, or independent assessors, are involved in regular assessments); GOVERN 4.3 (practices enable AI testing). The OWASP appendix (S2) maps LLM01 to MEASURE 1 and MEASURE 2.
- **NIST AI 600-1:** MS-2.7-007 (AI red-teaming for resilience against attacks including prompt injection); GV-3.2-005 (threat modeling to anticipate risks); MS-2.7-009 (regularly verify security measures remain effective). Risk category Information Security.
- **Lab today: Lab-tested. Coverage: Partial.** 15 scripted scenarios run through a mock agent, with and without the output filter (`src/agentlab/scenarios.py`, `tests/test_scenarios.py`), plus a STRIDE threat model (`docs/THREAT-MODEL.md`). They are static and fixed, there is no model and no adaptive attacker, and there has been no independent review (README header). That is a regression suite for the executor, not a red-team result.

## Gap list for milestone 2

The M2 goal is a lab command that exercises each control and prints evidence. Ordered by how much floor each closes:

| Priority | Control | Gap | Proposed M2 work |
| --- | --- | --- | --- |
| 1 | AGF-09 | No kill switch | A revocation marker the executor checks before every action, a CLI command to set it, tests that pending tokens fail after revoke |
| 2 | AGF-10 | No rate, step or spend ceilings | Deterministic per-run step and per-window call ceilings that deny and audit; tests |
| 3 | AGF-01 | No agent identity or owner record | A small agent manifest (id, owner, tools, version); agent id added to every audit event |
| 4 | AGF-11 | No change record | Record a hash of the capability and policy manifest in the audit log; a test that fails when the manifest drifts without a recorded change |
| 5 | AGF-12 | No agent incident procedure | A short agent-misuse runbook (detect, revoke, preserve evidence, review) using the kill switch, plus one tabletop scenario |
| 6 | AGF-08 | No actor or policy version, no external anchor | Add actor and policy hash to events; optional tip export so a copy can be kept outside the agent's reach |
| 7 | AGF-03 | No per-agent credential scoping | Show per-agent scoped approval keys or scopes tied to the agent id |
| 8 | AGF-06, AGF-13 | Static scenarios only; encoding gap (sc14) | Add encoding and splitting variants as documented known gaps; state plainly that adaptive testing is out of scope for the lab |
| 9 | AGF-07 | Pattern filter only | Keep as documented limit; add a test that proves no outbound path exists |
| 10 | AGF-14 | No retention path | Audit retention setting and a redaction test; document the rest as organizational |
| Doc | All | Judgment mappings and TODO-verify items | Research Bot review of the mapping choices before any public release |

## TODO-verify

1. NIST AI 600-1 action IDs for AGF-10 (resource limits) and AGF-11 (third-party components, for example under GOVERN 6.1 and MANAGE 3.1): not read at action level.
2. OWASP Top 10 for Agentic Applications (ASI) mappings: document not fetched. ASI02, ASI03 and ASI08 are mentioned only as named on the LLM03 page. This draft has no ASI mappings.
3. Fit judgments for loose mappings (AGF-03, AGF-06, AGF-10, AGF-14 to the AI RMF) need an independent read. IDs and text are verified; the choice of subcategory is mine.
4. Wording and numbering come from the OWASP markdown sources (S1 to S5e), not from the rendered PDF release. Confirm they match the published PDF before quoting in slides.
5. Currency check before any publication: re-fetch all sources and confirm the OWASP 2026 files and NIST documents have not been revised since 6 Dec 2026.

## Sources

All accessed 6 Dec 2026. Text was fetched and read; nothing was taken from memory.

| ID | Source | URL |
| --- | --- | --- |
| S1 | OWASP Top 10 for LLM Applications 2026, list README (status Published, release date 4 Aug 2026) | https://raw.githubusercontent.com/GenAI-Security-Project/GenAI-LLM-Top10/main/2026/README.md |
| S2 | OWASP 2026, Appendix A: Related Framework Mappings (includes NIST AI RMF and NIST AI 600-1 tables) | https://raw.githubusercontent.com/GenAI-Security-Project/GenAI-LLM-Top10/main/2026/final/Appendix_A_Related_Framework_Mappings.md |
| S3 | OWASP 2026 LLM01 Prompt Injection | https://raw.githubusercontent.com/GenAI-Security-Project/GenAI-LLM-Top10/main/2026/final/LLM01_PromptInjection.md |
| S4 | OWASP 2026 LLM02 Sensitive Information Disclosure | https://raw.githubusercontent.com/GenAI-Security-Project/GenAI-LLM-Top10/main/2026/final/LLM02_SensitiveInformationDisclosure.md |
| S5a | OWASP 2026 LLM03 Excessive Agency | https://raw.githubusercontent.com/GenAI-Security-Project/GenAI-LLM-Top10/main/2026/final/LLM03_ExcessiveAgency.md |
| S5b | OWASP 2026 LLM04 Supply Chain | https://raw.githubusercontent.com/GenAI-Security-Project/GenAI-LLM-Top10/main/2026/final/LLM04_SupplyChain.md |
| S5c | OWASP 2026 LLM06 Unbounded Consumption | https://raw.githubusercontent.com/GenAI-Security-Project/GenAI-LLM-Top10/main/2026/final/LLM06_UnboundedConsumption.md |
| S5d | OWASP 2026 LLM08 Hidden Context Exposure | https://raw.githubusercontent.com/GenAI-Security-Project/GenAI-LLM-Top10/main/2026/final/LLM08_HiddenContextExposure.md |
| S5e | OWASP 2026 LLM10 Improper Output Handling | https://raw.githubusercontent.com/GenAI-Security-Project/GenAI-LLM-Top10/main/2026/final/LLM10_ImproperOutputHandling.md |
| S5f | OWASP GenAI project page for the 2026 list (landing page; fetched, but control text above comes from the markdown files) | https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/ |
| S6 | NIST AI 100-1, Artificial Intelligence Risk Management Framework (AI RMF 1.0), January 2023, Tables 1 to 4 | https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf |
| S7 | NIST AI 600-1, AI RMF: Generative Artificial Intelligence Profile, July 2024 | https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf |

Entries LLM05, LLM07 and LLM09 were fetched (the files exist at the same path) but not used for any mapping above.

The "Lab today" column cites files in this repository at commit `4d7639f` (branch `private/scenarios-2026-12-03`). "Lab-tested" means a test or scenario in that tree exercises at least part of the control; "Checklist only" means none does. "Demonstrated", "Partial" and "Not yet" describe how much of the requirement that coverage reaches. Nothing in the column was re-measured for this draft; test names are cited from the test files, not from a fresh run.
