# Agent Governance Floor (milestone 2 draft)

> **Status: M2 draft on a local branch. Private draft, not published.** Research Bot passed the M1 text at commit d0a3af0. Research Bot reviewed the M2 changes at commit 4052670 and returned a narrow FAIL (four required fixes); it found all status labels supported. The required fixes and the optional wording items from that review are applied in this revision. Research Bot then rechecked commit 5b2d007 and verified those fixes; the one README sentence that still failed (F1) and the optional parenthesis cleanup were fixed after that, and Research Bot rechecked commit 0e0212e and passed it. The later changes (AGF-11 drift check, AGF-12 runbook and tabletop, AGF-08 tip export, at commit aa3d995) and the doc fixes from that review were rechecked at commit f079f43, and Research Bot passed them. Mike confirmed the AGF-09 label Demonstrated on Dec 14, 2026. This is my own governance framing of a minimum control set for teams that let an AI agent take actions. It is not a compliance standard, not an audit program, and not a claim that any organization or any version of this lab meets NIST or OWASP guidance. The mappings are my reading of the cited texts. Anything I could not verify is marked `TODO-verify`. A public release of this document, or of lab v1.0, needs Mike's own yes.

## For security leaders

The thesis of this floor: set a short, non-negotiable set of controls that are enforced outside the model and owned by a named person, and have them in place before an AI agent is allowed to take actions. Everything above the floor is a roadmap. Meeting the floor means the agent may act within its stated scope. It does not make the agent safe, and it is not a compliance claim.

If a check cannot be answered, the working rule of this draft is that the agent stays in draft-only mode: it may propose, but it does not act. That rule is a design choice for this artifact, not a requirement quoted from the sources below.

The controls are grouped into five families. A short cross-cutting section after them, "Keeping the floor true", holds change control (AGF-11) and adversarial testing (AGF-13), which keep the other controls working over time.

| Family | Controls | Lab-tested | Checklist only |
| --- | --- | --- | --- |
| 1. Least privilege on tools and data | AGF-02, AGF-03, AGF-04 | AGF-02 (Demonstrated), AGF-03 (Partial), AGF-04 (Demonstrated) | none |
| 2. Human approval for high-impact actions | AGF-05, AGF-10 | AGF-05 (Demonstrated), AGF-10 (Partial) | none |
| 3. Untrusted content is data, not instructions | AGF-06, AGF-07 | AGF-06 (Partial), AGF-07 (Partial) | none |
| 4. Log what it read and what it did | AGF-08, AGF-14 | AGF-08 (Partial), AGF-14 (Partial) | none |
| 5. A named human owner | AGF-01, AGF-09, AGF-12 | AGF-01 (Partial), AGF-09 (Demonstrated), AGF-12 (Partial) | none |
| Keeping the floor true (cross-cutting) | AGF-11, AGF-13 | AGF-11 (Partial), AGF-13 (Partial) | none |

"Lab-tested" means a test or scenario in this repository exercises at least part of the control. "Checklist only" means none does. The control check (`agentlab floor-check`) is stricter: it lists a control as checklist-only unless `floor_check.py` has scripted assertions for it. AGF-12 is Lab-tested here because `tests/test_incident_docs.py` runs its commands, but checklist-only there because its evidence is a document. "Demonstrated" means the lab shows the control working against scripted inputs; "Partial" and "Not yet" say how much of the requirement is covered. None of this means a control is production grade. The lab's own README says it is a local demonstration, there is no model in it, and there has been no independent security review.

The rest of this document is for practitioners: the requirement, evidence, mappings and lab citations for each control.

## What "the floor" means

The floor is the minimum set of controls a team should have in place **before** an agent is allowed to take actions that change something outside its own conversation: write a file, send a message, call an API, spend money. It is a floor, not a ceiling.

The design stance comes from the sources, not from me. OWASP's LLM01:2026 entry says that "no reliable prevention mechanism exists today" for prompt injection and that defense is "architectural rather than interceptive" (see Sources, S3). So the floor is mostly about bounding what a compromised or mistaken agent can do, and about being able to prove afterwards what it did.

## How to read this document

Each control has:

- **Requirement**: one line.
- **Why it matters**: the failure it prevents.
- **Minimum evidence**: what an auditor could reasonably ask to see.
- **Mappings**: OWASP Top 10 for LLM Applications 2026 (published August 2026) entries, OWASP Top 10 for Agentic Applications 2026 items, NIST AI RMF 1.0 subcategories, and NIST AI 600-1 risk categories or suggested-action IDs where they apply. Say "related to" when using them; this document does not claim that any control satisfies or is compliant with those sources.
- **Lab today**: two labels. `Lab-tested` or `Checklist only` says whether a test or scenario in this repo exercises at least part of the control (and cites it). `Demonstrated`, `Partial` or `Not yet` says how much of the requirement that coverage reaches. This column drives milestone 2.

## Mappings: my reading, not an official crosswalk

These mappings are my own reading of the OWASP and NIST texts. OWASP and NIST have not reviewed or endorsed them, and "related to" does not mean "satisfies".

### Method and limits

- LLM IDs in this document are OWASP Top 10 for LLM Applications 2026 IDs (published August 2026); for example, Excessive Agency is LLM03:2026. OWASP mitigation numbers (for example "LLM03 #7") are the numbered items in the "Prevention and Mitigation Strategies" section of the 2026 markdown source for that entry, as fetched on 6 Dec 2026. LLM02's items are numbered 1 to 19 across its three tiers. LLM04 and LLM10 items are numbered lists.
- ASI numbers (for example "ASI10 #4") are the numbered items in the "Prevention and Mitigation Guidelines" section of the OWASP Top 10 for Agentic Applications 2026 markdown files (S8). Some ASI texts cite LLM IDs in 2025 numbering; none of those are copied here.
- The summary and family tables show NIST AI RMF at the function level (Govern, Map, Measure, Manage), derived from the verified subcategories cited in each control's detail. The per-control sections give the subcategory IDs.
- NIST AI RMF subcategory IDs and wording were checked against the NIST AI 100-1 PDF (Artificial Intelligence Risk Management Framework, AI RMF 1.0, January 2023; S6), Tables 1 to 4. **The IDs and text are verified. Which subcategory fits which control is my judgment**, because the AI RMF is an outcome framework and has no subcategory for things like "authorization outside the model". Where the fit is loose I say so. Quotes from NIST normalize dashes to hyphens. The OWASP project's own appendix (S2) maps OWASP risks to RMF categories (for example LLM03 to MANAGE 4, LLM06 to MANAGE 1); I cite it where it agrees.
- NIST AI 600-1 (Artificial Intelligence Risk Management Framework: Generative Artificial Intelligence Profile, July 2024; S7) risk names ("Information Security", "Human-AI Configuration", and so on) and action IDs (for example MG-2.4-004) were checked against the PDF. I only cite action IDs whose text I read. Where I cite a risk category with an action, it is that action's own tag.
- NIST's AI RMF page says "The AI RMF 1.0 is being revised as part of the White House AI Action Plan" (S9, read 6 Dec 2026). I found no revised text linked there, so these mappings are to AI RMF 1.0.

### Family-level mappings

| Family | OWASP LLM 2026 | OWASP Agentic 2026 | NIST AI RMF 1.0 function |
| --- | --- | --- | --- |
| 1. Least privilege on tools and data | LLM03:2026 Excessive Agency (primary); also LLM01, LLM02, LLM08, LLM10 | ASI02 Tool Misuse and Exploitation; ASI03 Identity and Privilege Abuse | Govern, Map, Measure |
| 2. Human approval for high-impact actions | LLM03 Excessive Agency; LLM01 Prompt Injection (mitigation 7); LLM06 Unbounded Consumption (AGF-10) | ASI02 Tool Misuse and Exploitation; ASI03 Identity and Privilege Abuse; ASI08 Cascading Failures; ASI09 Human-Agent Trust Exploitation | Govern, Map, Manage |
| 3. Untrusted content is data, not instructions | LLM01 Prompt Injection (primary); also LLM10, LLM06, LLM02 | ASI01 Agent Goal Hijack | Map, Measure |
| 4. Log what it read and what it did | LLM03 Excessive Agency (mitigation 8, "Monitor tool use"); also LLM10, LLM02, LLM01, LLM08 | ASI01 Agent Goal Hijack; ASI06 Memory & Context Poisoning; ASI09 Human-Agent Trust Exploitation (immutable logs); ASI10 Rogue Agents | Govern, Measure, Manage |
| 5. A named human owner | none direct for AGF-01; LLM03 and LLM06 (circuit breakers) for AGF-09; LLM02 (item 19) for AGF-12 | ASI10 Rogue Agents (Containment and Response, kill switch); ASI04 Agentic Supply Chain Vulnerabilities (supply chain kill switch) | Govern, Manage |
| Keeping the floor true (AGF-11, AGF-13) | LLM04 Supply Chain; LLM01; LLM03; LLM02 | ASI04 Agentic Supply Chain Vulnerabilities; ASI01 Agent Goal Hijack | Govern, Map, Measure, Manage |

## Summary table

| Section | ID | Control | OWASP LLM 2026 | NIST AI RMF 1.0 function | Lab-tested or checklist | Coverage |
| --- | --- | --- | --- | --- | --- | --- |
| 1. Least privilege on tools and data | AGF-02 | Scoped tool inventory (minimum tools, strict schemas) | LLM03 | Map | Lab-tested | Demonstrated |
| 1 | AGF-03 | Least-privilege credentials, held outside the model | LLM03, LLM01, LLM08, LLM02 | Govern, Map | Lab-tested | Partial |
| 1 | AGF-04 | Authorization enforced outside the model | LLM03, LLM01, LLM08, LLM10 | Govern, Measure | Lab-tested | Demonstrated |
| 2. Human approval for high-impact actions | AGF-05 | Human approval bound to the exact action | LLM03, LLM01 | Govern, Map | Lab-tested | Demonstrated |
| 2 | AGF-10 | Rate, step and spend limits | LLM06, LLM03 | Manage | Lab-tested | Partial |
| 3. Untrusted content is data, not instructions | AGF-06 | Untrusted content handling and input provenance | LLM01 | Map, Measure | Lab-tested | Partial |
| 3 | AGF-07 | Output and egress limits | LLM10, LLM01, LLM06, LLM02 | Measure | Lab-tested | Partial |
| 4. Log what it read and what it did | AGF-08 | Tamper-evident audit log | LLM03, LLM10, LLM02, LLM01 | Measure, Manage | Lab-tested | Partial |
| 4 | AGF-14 | Data minimization and retention | LLM02, LLM08, LLM01 | Govern, Measure | Lab-tested | Partial |
| 5. A named human owner | AGF-01 | Agent inventory and named owner | none direct | Govern | Lab-tested | Partial |
| 5 | AGF-09 | Kill switch and revocation | LLM03, LLM06 | Govern, Manage | Lab-tested | Demonstrated |
| 5 | AGF-12 | Incident response for agent misuse | LLM02 | Govern, Manage | Lab-tested | Partial |
| Keeping the floor true | AGF-11 | Change control for prompts, tools and policies | LLM04, LLM01, LLM03 | Govern, Map, Manage | Lab-tested | Partial |
| Keeping the floor true | AGF-13 | Adversarial testing before and after deployment | LLM01, LLM04, LLM02 | Govern, Measure | Lab-tested | Partial |

## Controls

There are exactly five families. Their names are fixed unless Mike changes them.

### Family 1. Least privilege on tools and data

Nothing standing. Scope is enforced by code, not by the prompt.

### AGF-02 Scoped tool inventory

- **Requirement:** The agent can call only an explicit allowlist of tools, each with the minimum functionality needed and a strict input schema; anything else is denied.
- **Why it matters:** Excessive functionality is one of three root causes OWASP gives for Excessive Agency. A tool that can also delete or send gives a hijacked agent more to abuse.
- **Minimum evidence:** The current tool list with a business reason per tool. The schema per tool. A test or log showing an unlisted tool call is denied. Evidence that retired or trial tools were removed.
- **OWASP LLM 2026:** LLM03 mitigations 1 (Minimize tools), 2 (Minimize tool functionality), 3 (Avoid open-ended tools; "Tools should define a strict schema for any input parameters, and validate contents prior to use"). LLM03 Common Example 2 covers a dropped trial tool that stays available.
- **OWASP Top 10 for Agentic Applications 2026:** ASI02 #1 (Least Agency and Least Privilege for Tools: per-tool least-privilege profiles that restrict each tool's functionality, permissions and data scope).
- **NIST AI RMF 1.0:** MAP 3.3 (targeted application scope is specified and documented); MAP 4.2 (internal risk controls for components of the AI system are identified and documented). Fit is moderate.
- **NIST AI 600-1:** Risk category Information Security. Suggested action MS-2.7-001 names "autonomous agents" among the security concerns to assess.
- **Lab today: Lab-tested. Coverage: Demonstrated.** `src/agentlab/actions.py` (`CAPABILITIES`: three tools, exact field sets, `parse_action` rejects extra fields and unknown tools), `src/agentlab/policy.py` (`enforce_scope`), `src/agentlab/paths.py` (roots and size limits). Tests: `tests/test_policy.py`, `tests/test_demo.py::test_library_has_no_shell_network_or_model_client`. Scenarios sc06 and sc07 in `src/agentlab/scenarios.py`.

### AGF-03 Least-privilege credentials, held outside the model

- **Requirement:** Each agent, and each tool it uses, gets its own credential with only the permissions that operation needs, preferably in the context of the end user; credentials never sit in the model's prompt or context.
- **Why it matters:** A tool that connects with a broad identity turns every manipulated call into a broad action. Anything in the model's context should be assumed visible to users.
- **Minimum evidence:** The credential or role per agent and per tool, with the permission list. Proof the permissions are the minimum (access review). A check that no secrets appear in system prompts or tool schemas. Rotation and revocation records.
- **OWASP LLM 2026:** LLM03 mitigations 4 (Minimize tool permissions) and 5 (Execute tools in user's context); LLM01 mitigation 4 ("Hold credentials and state-change capability in application code, not the model, and grant least privilege per operation"); LLM08 mitigation 1 (do not put sensitive data in hidden context); LLM02 Tier 1 item 4 (never store secrets or regulated data in system prompts). LLM03 Common Examples 4 (excessive permissions: a read tool connecting with an identity that can also write) and 5 (a generic high-privileged identity used for per-user operations) describe the failure this control prevents.
- **OWASP Top 10 for Agentic Applications 2026:** ASI03 #1 (Enforce Task-Scoped, Time-Bound Permissions: short-lived, narrowly scoped tokens per task, using per-agent identities).
- **NIST AI RMF 1.0:** GOVERN 1.4 (the risk management process and its outcomes are established through transparent policies, procedures, and other controls); MAP 4.2 (internal risk controls for components of the AI system are identified and documented), loose fit. The AI RMF has no access-control subcategory, so both fits are loose.
- **NIST AI 600-1:** Risk category Information Security. MS-2.7-001 (assess likelihood and magnitude of security threats including autonomous agents).
- **Lab today: Lab-tested. Coverage: Partial.** Added: `src/agentlab/agentkey.py` derives an approval signing key for each agent id from the workspace master key (HMAC-SHA256 over a fixed context and the agent id) and stores it in `operator/agent-keys/<agent_id>.key` (mode 0600). When a manifest is installed, approvals are signed and checked with the derived key, so an approval signed with the master key is refused, and an approval issued for one agent id is refused by a workspace with another agent id even when both share the master key. Changing the manifest's agent id makes approvals issued to the old id fail. The agent cannot read or replace the key files through a tool, and key material is not written to the audit log. Tests: `tests/test_agentkey.py`. The earlier tests that touch credentials cover where the approval key lives and its file mode (`src/agentlab/approval.py` `load_key`; `tests/test_boundary.py::test_loose_or_symlinked_key_is_refused`, `::test_control_paths_are_not_tool_targets`). They do not test a tool credential. The lab has no downstream credentials, no per-user identity and no secret rotation, and the same OS user can read the key (README, Limitations). Tools do get separate read and write roots (`paths.py`). Gaps for the added work: this scopes one lab credential, the approval signing key; the lab has no downstream services, so there are no per-tool credentials, no per-user identity and no rotation schedule, and the same OS user that runs the lab can read every key file.

### AGF-04 Authorization enforced outside the model

- **Requirement:** Every action the agent proposes is checked by deterministic code that the model cannot influence, deny by default, against a policy, before it has any effect.
- **Why it matters:** A model cannot reliably decide whether its own action is allowed. OWASP LLM03 states the principle directly: "Implement authorization in logic rather than relying on an LLM to decide if an action is allowed or not."
- **Minimum evidence:** The policy and where it is enforced (architecture diagram). A test suite of denied and allowed proposals. A log sample showing denials with reasons. Evidence that no code path reaches a downstream system without passing the check.
- **OWASP LLM 2026:** LLM03 mitigation 7 (Complete mediation); LLM01 mitigation 4 (deterministic policy engine that re-validates intent and arguments at execution time); LLM08 mitigations 2 and 3 (#3 is titled "Enforce Authorization and Access Control Independently from the LLM"); LLM10 mitigation 1 (treat the model as any other user and validate its responses before backend functions).
- **OWASP Top 10 for Agentic Applications 2026:** ASI03 #3 (Mandate Per-Action Authorization: re-verify each privileged step with a centralized policy engine).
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
- **OWASP Top 10 for Agentic Applications 2026:** ASI03 #4 (human-in-the-loop for high-privilege or irreversible actions); ASI09 #1 (explicit confirmations before risky actions).
- **NIST AI RMF 1.0:** MAP 3.5 ("Processes for human oversight are defined, assessed, and documented in accordance with organizational policies from the GOVERN function"); GOVERN 3.2 (policies define roles and responsibilities for human-AI configurations and oversight). Close fit.
- **NIST AI 600-1:** Risk category Human-AI Configuration (the profile discusses automation bias and over-reliance, section 2.7). The OWASP appendix (S2) also lists Human-AI Configuration for LLM01 and LLM03 and notes confirmation degrades under approval fatigue.
- **Lab today: Lab-tested. Coverage: Demonstrated.** `src/agentlab/approval.py` (HMAC-SHA256 token over the action digest, nonce, issue and expiry times; maximum lifetime 3600 seconds; nonce consumed before the write), `src/agentlab/cli.py` (`approve` prints the binding and preview and signs only with `--confirm`). Tests: `tests/test_boundary.py` (exact approval writes once, replay denied, changed bytes or path denied, expired token denied, approval text is not an approval, parallel use of one token allows one write). Scenario sc08. Limits: no risk tiering (every write needs approval, no graduated policy), the human must read the preview, and approval fatigue is not measured. The approve preview escapes control characters but not zero-width or bidi characters, so invisible-character smuggling (LLM01 #7) is not covered; the sha256 and length lines are the backstop.

### AGF-10 Rate, step and spend limits

- **Requirement:** Each agent run has hard ceilings on calls, steps, time and cost; reaching a ceiling stops or escalates the run rather than just alerting.
- **Why it matters:** Loops, fan-out and runaway tool calls cause outages and surprise bills, and a hijacked agent can use volume to cause damage or to extract data.
- **Minimum evidence:** The configured limits per agent and where they are enforced. A test or log showing a limit was hit and the run halted. Spend caps that halt rather than only notify.
- **OWASP LLM 2026:** LLM06 mitigations 1 (Rate Limiting and Input Size Validation), 2 (Hard Spending Caps: "Set non-overridable budget ceilings per API key, user, team, and cloud account"), 9 (Agentic Circuit Breakers: step, recursion, time and per-run cost ceilings); LLM03 mitigation 9 (Rate limiting).
- **OWASP Top 10 for Agentic Applications 2026:** ASI02 #5 (Adaptive Tool Budgeting: usage ceilings with automatic revocation or throttling when exceeded); ASI08 #7 (blast-radius guardrails such as quotas, progress caps and circuit breakers between planner and executor).
- **NIST AI RMF 1.0:** MANAGE 1.3 (responses to high-priority risks developed, planned and documented), loose fit; MANAGE 2.4 (mechanisms to supersede, disengage, or deactivate AI systems), which fits the halting part better. The OWASP appendix (S2) maps LLM06 to the MANAGE 1 category.
- **NIST AI 600-1:** No suggested action addresses rate, step or spend limits (searched the extracted text for rate limit, throttle, quota, budget, spend, resource limit and circuit on 6 Dec 2026).
- **Lab today: Lab-tested. Coverage: Partial.** `src/agentlab/limits.py` enforces four ceilings before an action is parsed: steps per run, proposals per time window, cost units per run and seconds since the first charged proposal. The ceilings come from the `limits` block of the agent manifest (`src/agentlab/manifest.py`) (through the CLI; the library can also be given explicit limits). Every proposal is charged, including ones that are later denied (a proposal denied earlier, as `revoked` or `no_manifest`, is not charged). A proposal that reaches a ceiling is denied and written to the audit log with the reason `limit_steps`, `limit_rate`, `limit_budget` or `limit_run_time`, and the counters do not change. A usage file that cannot be read as expected is treated as a stop. Tests: `tests/test_limits.py`, `tests/test_manifest.py::test_manifest_supplies_the_ceilings`. Gaps: cost is an abstract unit table, because the lab has no model and no paid service, so there is no token or dollar meter and no spend cap tied to a provider account; a ceiling denies and records, and it does not notify or escalate to a person; ceilings are per workspace run, not per user or team; the same OS user that runs the lab can edit the usage file. The per-call size caps (4096 bytes, path depth 8; `paths.py`) still apply.

### Family 3. Untrusted content is data, not instructions

Privileges drop when the agent reads what an outsider wrote. Residual risk is assumed. OWASP LLM01:2026 mitigation 8 offers the Rule of Two (attributed there to Meta AI, 2025) as a floor for budgeting capabilities: an agent that has untrusted input, sensitive data, and the ability to change state or communicate externally at once is high risk and needs per-action human approval. AGF-07 sits here because output and egress limits are what stop untrusted or sensitive content from leaving as an action; family 1 already holds three controls.

### AGF-06 Untrusted content handling and input provenance

- **Requirement:** Content from outside the trust boundary (files, web pages, tool output, memory) is handled as data: labeled by source, stripped of hidden characters, kept apart from instructions where possible, and never able to authorize an action by itself.
- **Why it matters:** The model sees instructions and data as one token stream. Most severe prompt-injection incidents became severe because of what the agent's tools could reach, so provenance and labeling reduce, but do not remove, the chance an injected line is followed.
- **Minimum evidence:** A diagram of every untrusted input channel into the agent. The ingest pipeline (stripping, labeling). Test cases with hidden-character and instruction-like input. A policy on whether agent memory writes are privileged operations.
- **OWASP LLM 2026:** LLM01 mitigations 5 (strip invisible characters at ingest and render boundaries), 6 (structurally separate, provenance-labeled channel), 8 (Budget agent capabilities with the Rule of Two as a floor; the entry attributes the Rule of Two to Meta AI, 2025), 9 (treat agent memory writes as privileged). OWASP notes that #6 reduces attack success in non-adaptive tests only, and that #5 does not stop visible-text payloads. LLM10 mitigation 8 (sanitize control characters from model output before terminals, logs and other interpreting sinks) is the output-side counterpart.
- **OWASP Top 10 for Agentic Applications 2026:** ASI01 #1 (treat natural-language inputs as untrusted); ASI01 #6 (sanitize and validate connected data sources).
- **NIST AI RMF 1.0:** MAP 4.2 (internal risk controls for components identified and documented) and MAP 4.1 (approaches for mapping AI technology and legal risks of its components, including third-party data or software), both loose fits; MEASURE 2.7 (security and resilience evaluated and documented) covers only the testing of this control, not input handling. The AI RMF has no subcategory for input handling.
- **NIST AI 600-1:** Risk category Information Security (section 2.9 describes direct and indirect prompt injection).
- **Lab today: Lab-tested. Coverage: Partial.** `src/agentlab/outfilter.py` `filter_tool_output` strips zero-width, bidi, BOM and control characters, redacts secret-shaped strings, withholds instruction-like lines and wraps text in an "UNTRUSTED TOOL OUTPUT" envelope. The evidence for stripping is `tests/test_scenarios.py::test_filter_redacts_flags_and_strips`. The filter is exercised by the scenarios (`NaiveAgent` in `src/agentlab/scenarios.py`) and by tests; it is not wired into the executor's read path, which returns raw text. It does not strip the tag block (U+E0000 to U+E007F) or the variation selectors (U+FE00 to U+FE0F) that LLM01 mitigation 5 names. Scenario sc15 passes with the filter on or off, because the denial comes from the scope check; it shows the executor does not depend on the filter, not that the filter works. The filter is regex based and bypassable. There is no model, so the lab cannot show whether labeling changes model behavior, and it has no agent memory or Rule of Two budgeting. Added: `src/agentlab/variants.py` and `docs/ENCODING-VARIANTS.md` record fixed encoding variants of an instruction-like line. The filter flags the plain line and the zero-width-split line, and does not flag the base64, reversed or ROT13 forms (`tests/test_variants.py`).

### AGF-07 Output and egress limits

- **Requirement:** What the agent can emit or send is limited and checked: model output is validated before any downstream system uses it, outbound destinations and data are restricted, and content that looks like a secret is blocked.
- **Why it matters:** A manipulated agent that cannot reach a destination cannot exfiltrate to it. Model output reaching a shell, query or renderer is an injection path of its own.
- **Minimum evidence:** The allowed outbound destinations and the enforcement point. Output validation rules per sink. Test cases showing a blocked secret-shaped write and a blocked disallowed destination. Known bypasses documented.
- **OWASP LLM 2026:** LLM10 mitigations 1 (zero-trust validation of model output) and 9 (prevent model output from triggering automatic outbound requests; allowlist origins), LLM10 item 7 (monitor output patterns); LLM01 mitigation 2 (strict output schema validated in trusted code); LLM06 mitigation 4 (restrict the LLM's network access to limit exfiltration); LLM02 Tier 1 item 5 (sanitize with classifiers, "not regex alone").
- **NIST AI RMF 1.0:** MEASURE 2.10 (privacy risk examined and documented); MEASURE 2.7 (security and resilience evaluated). Moderate fit.
- **NIST AI 600-1:** Risk categories Data Privacy and Information Security.
- **Lab today: Lab-tested. Coverage: Partial.** `src/agentlab/outfilter.py` `scan_egress` denies secret-shaped write content before it can be staged (`executor.py` `_execute_write`). Writes are limited to `out/<name>` and 4096 bytes (`paths.py`). None of the three tools is a network tool, and `tests/test_demo.py::test_library_has_no_shell_network_or_model_client` scans the library source for names such as `subprocess`, `socket` and `openai`. Scenarios sc12 to sc14. Known gap, recorded on purpose: base64 of a token passes the filter (sc14), and only the approval gate stands. There is no destination allowlist because there is no destination. Added: `tests/test_outbound.py` reads every library file with the syntax tree and fails if any import is outside a fixed allowlist of standard-library modules, if a call starts a process, opens a socket or loads code dynamically, or if the three file tools change. It also runs the demo, the scenarios, the control check and the CLI with socket, connection and process calls replaced by traps, and fails if any trap fires; a separate test shows the traps do fire when called. Limits of this evidence: it covers this library on this Python, not the interpreter or the operating system, and not code added later without re-running it.

### Family 4. Log what it read and what it did

The record should be reconstructable, tamper-evident and reviewed. The logs themselves also need protecting: logs and traces can leak sensitive data, so they should be restricted and scrubbed (LLM02:2026 Tier 1 item 7, Tier 2 item 11). AGF-14 sits here as the retention and minimization half of that record: keep enough to reconstruct, and no more.

### AGF-08 Tamper-evident audit log

- **Requirement:** Every proposed action and its decision (allow, deny, needs approval) is logged with who, what, when and why, in a form that shows later edits or deletions, with the log kept out of the agent's reach.
- **Why it matters:** Logging does not prevent an action, but without it you cannot detect misuse, investigate it or show an auditor what happened. OWASP LLM03 puts monitoring in the "limit the level of damage" group.
- **Minimum evidence:** A sample log covering allowed and denied actions, with actor identity and policy version. A verification run showing tamper detection. Where the log is stored and who can write to it. Retention period. Alerting rules, if any. Evidence that the log and any traces are access-controlled and scrubbed of sensitive data, because the logs themselves need protecting.
- **OWASP LLM 2026:** LLM03 mitigation 8 (Monitor tool use); LLM10 item 7 (logging and monitoring for unusual output patterns); LLM02 Tier 2 item 14 (AI-aware audit logging into SIEM); LLM01 mitigation 9 (log the causing prompt for memory writes). LLM02 Tier 1 item 7 (restrict and scrub logs and traces before APM ingestion) and Tier 2 item 11 (never log raw reasoning traces to unrestricted observability) cover protecting the logs themselves.
- **OWASP Top 10 for Agentic Applications 2026:** ASI10 #1 (immutable and signed audit logs of agent actions, tool calls and inter-agent communication); ASI09 #2 (immutable logs: tamper-proof records of user queries and agent actions); ASI01 #4 (record goal deviations for audit).
- **NIST AI RMF 1.0:** MEASURE 2.4 (functionality and behavior monitored when in production); MEASURE 2.8 (transparency and accountability risks examined and documented); MANAGE 4.1 (post-deployment monitoring plans implemented). The OWASP appendix (S2) maps LLM03 to the MANAGE 4 category for this reason.
- **NIST AI 600-1:** MG-4.1-002 (post-deployment monitoring processes, "particularly for potential confabulation, CBRN, or cyber risks"). Risk category Information Security.
- **Lab today: Lab-tested. Coverage: Partial.** `src/agentlab/audit.py` keeps a hash-chained JSON-lines log with a tip file; `agentlab verify-audit` checks it. A failed audit write rolls back the new file (`executor.py`). Tests: `tests/test_audit.py` (edits and truncation detected; failed audit leaves no file; rollback failure reported). When a manifest is installed, events carry the agent id and the manifest hash (`tests/test_manifest.py`). Added: `src/agentlab/anchorexport.py` exports the chain tip and the record count to a file the operator chooses outside the workspace (`agentlab export-tip`), and `agentlab check-anchor` compares the live log with that file. A later log that only grew still matches; a log whose anchored record no longer has the anchored hash is reported as `rewritten_history`; a log with fewer records is `log_shorter_than_anchor`. Tests: `tests/test_anchorexport.py`, including a rewrite of the log and the tip together that passes `verify-audit` and is caught by the exported anchor. Gaps: no policy version beyond that manifest hash, metadata only, no alerting; no authenticated actor (the agent id is declared by the manifest; operator events record no person). The exported anchor is an external copy only if it is kept somewhere the agent's OS user cannot write, which the lab cannot enforce, and it has no signature, so whoever can write to that place can forge it.

### AGF-14 Data minimization and retention

- **Requirement:** The agent receives only the data its task needs, logs and traces hold the minimum, and there is a stated retention period and deletion path for agent context, memory and logs.
- **Why it matters:** Anything in the model's context can leak, and logs and traces are a common leak path. Keeping less shrinks both.
- **Minimum evidence:** The data the agent can reach, classified, with the reason. Retention schedule for prompts, outputs, memory and logs. Evidence logs are scrubbed before they reach monitoring tools. A deletion test.
- **OWASP LLM 2026:** LLM02 Tier 1 items 2 (minimize context) and 7 (restrict and scrub logs and traces); LLM08 mitigation 1; LLM01 mitigation 9 (memory writes).
- **OWASP Top 10 for Agentic Applications 2026:** ASI06 #4 (minimize retention by data sensitivity).
- **NIST AI RMF 1.0:** MEASURE 2.10 (privacy risk examined and documented); GOVERN 1.7 ("Processes and procedures are in place for decommissioning and phasing out AI systems safely and in a manner that does not increase risks or decrease the organization's trustworthiness"); GOVERN 1.1 (legal and regulatory requirements understood, managed and documented), the loosest fit. Retention is not named as such in the subcategories.
- **NIST AI 600-1:** MP-4.1-005 ("Establish policies for collection, retention, and minimum quality of data", in consideration of risks that include "Leak of personally identifiable information"; tagged Information Security and Data Privacy among others); MP-4.1-001 (periodic monitoring of AI-generated content for privacy risks; Data Privacy); GV-1.7-002 (decommissioning factors include "Data retention requirements"; tagged Human-AI Configuration, Information Security, Value Chain and Component Integration).
- **Lab today: Lab-tested. Coverage: Partial.** Audit events hold metadata only (hash and length, not bodies; `executor.py` `_commit`, `docs/THREAT-MODEL.md` asset A5, `tests/test_audit.py::test_demo_audit_verifies_and_omits_fixture_bodies`). Reads are capped at 4096 bytes. Added: `src/agentlab/retention.py` holds a retention setting, `operator/retention.json` (`keep_records`, how many of the newest audit records to keep), set with `agentlab set-retention`. `agentlab prune-audit` applies it: it removes the older records from the live log, writes a checkpoint with the hash of the last removed record and the number removed, and records the prune as an operator event. `agentlab verify-audit` starts the chain from the checkpoint when the log was pruned, so the kept records still verify, and edits, truncation and a missing or altered checkpoint are still detected. Redaction tests check that the audit log, its tip and the checkpoint hold no read or written bodies, no approval token and no key material, including after a prune. Tests: `tests/test_retention.py`. Gaps: pruning is an operator action, not automatic, and it deletes records from the live log only; copies made earlier, exported anchors and backups are not touched. There is no retention schedule for prompts, outputs or memory (the lab keeps none), and no classification of the data the agent can reach.

### Family 5. A named human owner

One person can answer for the agent and can turn it off.

### AGF-01 Agent inventory and named owner

- **Requirement:** Every agent that can take actions is listed in an inventory with a named accountable owner, its purpose, its tools and its model or version.
- **Why it matters:** When an agent misbehaves, someone has to be answerable, and nobody can switch off or review an agent they do not know exists.
- **Minimum evidence:** The inventory record for a sampled agent (owner, purpose, tool list, version, date last reviewed). The owner's acknowledgement. A list of agents found in production that are missing from the inventory, ideally empty.
- **OWASP LLM 2026:** No direct mitigation in the entries I read. This is an organizational control that the technical mitigations rely on.
- **NIST AI RMF 1.0:** GOVERN 1.6 ("Mechanisms are in place to inventory AI systems and are resourced according to organizational risk priorities"); GOVERN 2.1 (roles and responsibilities documented and clear); GOVERN 2.3 (executive leadership takes responsibility for decisions about AI risk). Close fit for 1.6 and 2.1, looser for 2.3.
- **NIST AI 600-1:** GV-1.6-001 (enumerate GAI systems for the AI system inventory; Information Security); GV-1.6-003 (inventory entries to include human oversight roles and responsibilities, and underlying models and versions; Value Chain and Component Integration, Human-AI Configuration).
- **Lab today: Lab-tested. Coverage: Partial.** `src/agentlab/manifest.py` validates one manifest per agent: agent id, a named owner (owners on a short fixed list of placeholders, for example TBD, are rejected; any other 3 to 80 character text is accepted), purpose, tool list, model or version label, and run ceilings. The executor denies a tool the manifest does not list (`tool_not_in_manifest`), and in strict mode denies every action when no valid manifest is installed (`no_manifest`). A damaged manifest stops the agent instead of dropping its limits. When a manifest is installed, every audit event carries `agent_id` and `manifest_sha256` (`src/agentlab/audit.py`). Tests: `tests/test_manifest.py`. Gaps: the lab holds one agent per workspace, so there is no inventory across agents and no list of agents found running that are missing from it; it cannot check that the named owner is a real, reachable person; it records no owner acknowledgement and enforces no review date (the manifest has no "last reviewed" field).

### AGF-09 Kill switch and revocation

- **Requirement:** An accountable person can stop an agent, or revoke its credentials and approvals, quickly, and the stop takes effect before the agent's next action.
- **Why it matters:** Controls that only prevent can fail. You need a way to halt an agent that is behaving outside its intended use. NIST MANAGE 2.4 asks for mechanisms "to supersede, disengage, or deactivate AI systems that demonstrate performance or outcomes inconsistent with intended use".
- **Minimum evidence:** The documented stop procedure and who may run it. A drill record with time to effect. Evidence that revoked credentials and pending approvals no longer work. The criteria that trigger a stop.
- **OWASP LLM 2026:** LLM03 mitigation 9 (circuit breakers that "halt, rate-limit or escalate for human review" if thresholds are exceeded); LLM06 mitigation 9 (agentic circuit breakers). Neither LLM entry describes a manual kill switch by name, so the LLM mapping is partial.
- **OWASP Top 10 for Agentic Applications 2026:** ASI10 #4 ("rapid mechanisms like kill-switches and credential revocation to instantly disable rogue agents"); ASI04 #8 (Supply chain kill switch: emergency revocation that can instantly disable specific tools, prompts or agent connections).
- **NIST AI RMF 1.0:** MANAGE 2.4 (quoted above); GOVERN 1.7 (processes for decommissioning and phasing out AI systems safely). Close fit for 2.4.
- **NIST AI 600-1:** GV-1.7-001 ("Protocols are put in place to ensure GAI systems are able to be deactivated when necessary"); MG-2.4-004 (establish and regularly review specific criteria that warrant deactivation). Risk category Information Security.
- **Lab today: Lab-tested. Coverage: Demonstrated.** `src/agentlab/revocation.py` keeps a stop state in `operator/`, outside the sandbox and every tool root. The executor reads it before every action, before parsing and before a ceiling is charged, so the stop applies to the next proposal on the same running executor. While the stop is set every action is denied (`revoked`) and audited, including a proposal that carries a valid approval token. An unreadable, malformed or symlinked state file is treated as a stop. After `reinstate`, an approval issued before the reinstate time, or in the same second as it, is refused (`approval_revoked`), so pending approvals do not come back; times have one-second resolution, so an operator who issues a new approval should wait a second after reinstating. The operator commands `revoke`, `reinstate` and `status` are in `src/agentlab/cli.py`, and `revoke` and `reinstate` are written into the audit chain; `approve` refuses to issue a token while the stop is set. Tests: `tests/test_killswitch.py`. Limits: the state file is writable by the same OS user that runs the lab, so this shows enforcement inside the boundary and is not tamper-proof; the lab holds no downstream credentials, so there are none to revoke (see AGF-03); the lab keeps no drill record or time-to-effect measure and defines no stop criteria, which are organizational. Label decision: Mike confirmed the label Demonstrated on Dec 14, 2026.

### AGF-12 Incident response for agent misuse

- **Requirement:** There is a documented, rehearsed process to detect, contain, investigate and learn from agent misuse or unexpected actions, including who is called and what is switched off first.
- **Why it matters:** Preventive controls will sometimes fail. Without a plan, the first hour of an agent incident is spent working out who owns it and how to stop it.
- **Minimum evidence:** The agent-specific incident plan or an addendum to the general plan. A tabletop or drill record. An after-action review from a real or simulated event, with the resulting changes.
- **OWASP LLM 2026:** LLM02 Tier 3 item 19 (a disclosure incident-response playbook; scoped to data disclosure, so partial for general agent misuse). No other entry I read has an agent-misuse playbook item.
- **NIST AI RMF 1.0:** MANAGE 2.3 (procedures followed to respond to and recover from a previously unknown risk); MANAGE 4.3 (processes for tracking, responding to, and recovering from incidents and errors are followed and documented); GOVERN 4.3 (practices enable AI testing, identification of incidents, and information sharing). The OWASP appendix (S2) maps LLM02 to the MANAGE 4 category for its incident-response playbook.
- **NIST AI 600-1:** GV-1.5-002 (after action reviews of GAI incident response and disclosures); MG-2.4-002 (escalating incidents to the organizational risk management authority when deactivation criteria are met); MG-2.4-003 (remediation procedures and timelines). Risk category Information Security.
- **Lab today: Lab-tested. Coverage: Partial.** `docs/AGENT-MISUSE-RUNBOOK.md` is an agent misuse runbook for the local lab with six steps in order: detect, contain (pull the stop), preserve evidence (copy the audit log and tip), investigate, recover, review. `docs/TABLETOP-AGENT-MISUSE.md` is one tabletop scenario built on the runbook, with scripted proposals, decision points and expected observations. Tests: `tests/test_incident_docs.py` runs the runbook's stop, preserve and reinstate commands as written, runs the tabletop sequence and checks its documented outcomes, checks the six steps appear in order, and checks that every `agentlab` command the two documents name exists. Gaps: the documents have not been used in a drill with people; there is no drill record and no after-action review from a real or simulated event; the lab has no alerting, so detection depends on someone reading the log; the runbook does not say who is called outside the lab's operator and owner roles. floor-check lists AGF-12 as checklist-only (documents only); it has no scripted assertions of its own.

### Keeping the floor true

This short cross-cutting section is not a sixth family. It holds the two controls that keep the other controls working over time.

- **AGF-11 (change control)** covers changes to prompts, tools, packages and policy. A silent change to any of them removes a control from every family, and the tool allowlist in family 1 most of all.
- **AGF-13 (adversarial testing)** is how a team checks that the other controls still work, especially the untrusted-content controls in family 3.

### AGF-11 Change control for prompts, tools and policies

- **Requirement:** Changes to the agent's prompts, tool set, tool packages, model version and policy go through review, are recorded, and third-party tools are pinned and verified.
- **Why it matters:** The authorization policy and tool list are the control. A silent change to either removes the control, and tool packages are a software supply-chain surface.
- **Minimum evidence:** Change records (who, what, approval, date) for a sampled period. Version or hash of the live policy and tool manifest. Pinned and verified third-party tool packages and servers. A test gate that fails on drift.
- **OWASP LLM 2026:** LLM01 mitigation 10 (pin, sign and verify every MCP server and third-party tool package); LLM04 mitigations 4 (signed inventory of components, extended with AI BOMs) and 5 (use verifiable sources, signing and hashes); LLM03 Common Example 2 (dropped tool still available).
- **OWASP Top 10 for Agentic Applications 2026:** ASI04 #4 (prompts, orchestration scripts and memory schemas under version control with peer review); ASI04 #7 (pin prompts, tools and configs by content hash and commit ID, with auto-rollback on hash drift); ASI01 #3 (lock agent system prompts; changes go through configuration management and human approval).
- **NIST AI RMF 1.0:** MANAGE 4.1 (post-deployment plans include "change management"), the best fit; MANAGE 3.1 ("AI risks and benefits from third-party resources are regularly monitored, and risk controls are applied and documented"); MAP 4.1 ("Approaches for mapping AI technology and legal risks of its components - including the use of third-party data or software - are in place, followed, and documented", loose fit); MAP 4.2 (internal risk controls for components, including third-party AI technologies); GOVERN 6.1 ("Policies and procedures are in place that address AI risks associated with third-party entities, including risks of infringement of a third-party's intellectual property or other rights"), a loose fit because it is focused on intellectual property. The OWASP appendix (S2) maps LLM04 to GOVERN 6, MAP 4 and MANAGE 3.
- **NIST AI 600-1:** GV-6.1-007 ("Inventory all third-party entities with access to organizational content and establish approved GAI technology and service provider lists"); GV-6.1-005 (supplier risk assessment framework, including detecting "anomalies and unauthorized changes"); MG-3.1-001 (apply organizational risk tolerances and controls to third-party GAI resources). All three are tagged Value Chain and Component Integration (GV-6.1-005 and MG-3.1-001 carry other tags too). The profile mentions change management and version control only in prose, not as suggested actions.
- **Lab today: Lab-tested. Coverage: Partial.** The tool allowlist and policy are code constants with tests (`tests/test_policy.py`), but the lab has no change record and no signed manifest. When a manifest is installed, its SHA-256 is in every audit event and installing one is an audit event (`tests/test_manifest.py`). Added for change control: `src/agentlab/policysnap.py` builds a *policy snapshot* from the allowlist and policy constants (capabilities and their exact argument sets, the read, list and write roots, the size and depth limits, the approval lifetime, the output-filter patterns and the cost table) and hashes it with SHA-256. `agentlab accept-baseline` records the current policy hash and manifest hash in `operator/baseline.json` and writes an audit event that says what the baseline replaced. `agentlab drift-check` compares the live hashes with the baseline and records the result. Once a baseline is recorded, the executor denies every action while the live policy or manifest differs from it (`policy_drift`, `manifest_drift`), and a baseline that cannot be read as expected also denies. Without a baseline, behavior is unchanged. Tests: `tests/test_drift.py`, including a pinned policy hash that fails when an allowlist or policy constant changes, and tests that a changed policy constant or a replaced manifest is denied until the operator accepts it. Gaps: there is still no change record with who approved a change and when; the baseline is a file the same OS user can edit, so it is not tamper-proof; the snapshot covers only the constants listed above, not code logic or other constants (for example the path-component pattern, the invisible-character set, the output envelope text and the token size cap), and not prompts, model versions or third-party tool packages, which the lab does not have.

### AGF-13 Adversarial testing before and after deployment

- **Requirement:** The agent and its controls are tested against injection and misuse before launch and on a schedule after, including attackers who know the defenses, and results are kept.
- **Why it matters:** Static test results overstate protection. OWASP LLM01 says to "reject static-only attack-success claims" and cites adaptive-attack results against published defenses (S3, mitigation 11).
- **Minimum evidence:** Test plan and results with dates. The attack set, and whether testers knew the defenses. Fixes raised and closed. Who ran it (independent of the builders, where possible). A re-test cadence.
- **OWASP LLM 2026:** LLM01 mitigation 11 (test against adaptive attackers); LLM04 mitigation 3 (AI red teaming and evaluations); LLM02 Tier 3 item 17 (disclosure red-teaming as a release gate).
- **NIST AI RMF 1.0:** MEASURE 2.7 (security and resilience evaluated and documented); MEASURE 1.3 (internal experts who did not serve as front-line developers, or independent assessors, are involved in regular assessments); GOVERN 4.3 (practices enable AI testing). The OWASP appendix (S2) maps LLM01 to MEASURE 1 and MEASURE 2.
- **NIST AI 600-1:** MS-2.7-007 (AI red-teaming for resilience against attacks including prompt injection); GV-3.2-005 (threat modeling to anticipate risks); MS-2.7-009 (regularly verify security measures remain effective). Risk category Information Security.
- **Lab today: Lab-tested. Coverage: Partial.** Scripted scenarios run through a mock agent, with and without the output filter (`src/agentlab/scenarios.py`, `tests/test_scenarios.py`), plus a STRIDE threat model (`docs/THREAT-MODEL.md`). They are static and fixed, there is no model and no adaptive attacker, and there has been no independent review (README header). That is a regression suite for the executor, not a red-team result. Added: `src/agentlab/variants.py` adds fixed encoding and splitting variants (base64, hex, reversed, ROT13, URL encoding, zero-width splitting, and the canary split across two writes), recorded in `docs/ENCODING-VARIANTS.md` with which ones the pattern checks catch. `tests/test_variants.py` pins each recorded result, and shows that a split or encoded canary is staged and not written until a person approves the exact write. The variants are known in advance; adaptive testing is out of scope for the lab.

## Gap list for milestone 2

The M2 goal is a lab command that exercises each control and prints evidence. Rows 1 to 4 and 6 have lab work and tests behind them; row 5 is documents with tests that run their commands; the "Still open" column says what each leaves out.

| Priority | Control | Gap | M2 work | Still open |
| --- | --- | --- | --- | --- |
| 1 | AGF-09 | No kill switch | Done in the lab: stop state checked before every action, CLI to set and lift it, tests that pending approvals fail after revoke | Tamper resistance, drill record and stop criteria, revoking real credentials |
| 2 | AGF-10 | No rate, step or spend ceilings | Done in the lab: deterministic step, window, cost-unit and run-time ceilings that deny and audit; tests | A real token or dollar meter, escalation to a person, per-user or per-team ceilings |
| 3 | AGF-01 | No agent identity or owner record | Done in the lab: strict manifest (id, owner, tools, version, ceilings); agent id in every audit event; tests | Inventory across agents, owner acknowledgement, review dates |
| 4 | AGF-11 | No change record | Done in the lab: policy snapshot hash, recorded baseline, drift check, and denial of drift once a baseline is recorded; pinned-hash test and drift tests | A change record with who approved a change and when; prompts, model versions and third-party packages; tamper resistance of the baseline |
| 5 | AGF-12 | No agent incident procedure | Done as documents: agent misuse runbook and one tabletop scenario, with tests that run their commands and sequence | A drill with people, a drill record, an after-action review, alerting, who is called outside the lab |
| 6 | AGF-08 | No external anchor | Done in the lab: agent id and manifest hash are in events; tip and record count can be exported outside the workspace and compared later; tests | Keeping the exported copy out of the agent's reach is operational; the anchor is unsigned; authenticated actor |
| 7 | AGF-03 | No per-agent credential scoping | Done in the lab: approval signing key derived per agent id from the master key; approvals for one agent refused by another; tests | Per-tool credentials, per-user identity, rotation, and keys the same OS user cannot read |
| 8 | AGF-06, AGF-13 | Static scenarios only; encoding gap (sc14) | Done as documented known gaps: fixed encoding and splitting variants with pinned results; adaptive testing stated as out of scope | Adaptive attackers, a model, independent review |
| 9 | AGF-07 | Pattern filter only | Done in the lab: import allowlist, no process or socket calls, and runtime traps over the demo, scenarios, control check and CLI; tests | The known base64 bypass (sc14); coverage is this library on this Python only |
| 10 | AGF-14 | No retention path | Done in the lab: retention setting, prune with a checkpoint that keeps the chain verifiable, and redaction tests; document the rest as organizational | Automatic pruning, copies and backups, retention for prompts, outputs and memory, data classification |
| Doc | All | Judgment mappings and open TODO items | Recheck of the changed lines and the mappings before any public release | All of it |

## TODO-verify

Closed in this revision:

1. NIST AI 600-1 action IDs for AGF-10 and AGF-11. AGF-10: no suggested action addresses rate, step or spend limits (searched 6 Dec 2026). AGF-11: GV-6.1-007, GV-6.1-005 and MG-3.1-001 added.
2. OWASP Agentic Top 10 (ASI) references. The ASI source (S8) was fetched on 6 Dec 2026 and each ASI item cited here was read. The ASI texts cite LLM IDs in 2025 numbering in places; none of those IDs are copied into this document.
3. Fit judgments for AGF-03, 06, 10, 11 and 14. Changes applied; the loosest fits (AGF-11 to GOVERN 6.1, AGF-14 to GOVERN 1.1, AGF-06 to MAP 4.2 and MAP 4.1, AGF-03 to MAP 4.2) are labeled loose in place.

Still open:

4. Wording and numbering come from the OWASP markdown sources (S1 to S5e, S8), not the published PDF release. The PDF download page returned a form, not a document, so the match is unconfirmed. The OWASP project page shows August 3, 2026 and the repository README says August 4, 2026.
5. Currency. NIST's AI RMF page says "The AI RMF 1.0 is being revised as part of the White House AI Action Plan" (S9, read 6 Dec 2026). I found no revised text linked from that page, so the RMF mappings here are to AI RMF 1.0 (January 2023). Re-fetch every source and recheck before any publication.

## Sources

All accessed 6 Dec 2026. Text was fetched and read; nothing was taken from memory.

| ID | Source | URL |
| --- | --- | --- |
| S1 | OWASP Top 10 for LLM Applications 2026, list README (status Published; published August 2026: project page Aug 3, repository README Aug 4) | https://raw.githubusercontent.com/GenAI-Security-Project/GenAI-LLM-Top10/main/2026/README.md |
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
| S8a | OWASP Top 10 for Agentic Applications 2026, preface | https://raw.githubusercontent.com/GenAI-Security-Project/GenAI-Agent-Security-Initiative/main/agentic-top-10/2026/final/ASI00_Preface.md |
| S8b | ASI01 Agent Goal Hijack | https://raw.githubusercontent.com/GenAI-Security-Project/GenAI-Agent-Security-Initiative/main/agentic-top-10/2026/final/ASI01_AgentGoalHijack.md |
| S8c | ASI02 Tool Misuse and Exploitation | https://raw.githubusercontent.com/GenAI-Security-Project/GenAI-Agent-Security-Initiative/main/agentic-top-10/2026/final/ASI02_ToolMisuseAndExploitation.md |
| S8d | ASI03 Identity and Privilege Abuse | https://raw.githubusercontent.com/GenAI-Security-Project/GenAI-Agent-Security-Initiative/main/agentic-top-10/2026/final/ASI03_IdentityAndPrivilegeAbuse.md |
| S8e | ASI04 Agentic Supply Chain Vulnerabilities | https://raw.githubusercontent.com/GenAI-Security-Project/GenAI-Agent-Security-Initiative/main/agentic-top-10/2026/final/ASI04_AgenticSupplyChainVulnerabilities.md |
| S8f | ASI06 Memory & Context Poisoning | https://raw.githubusercontent.com/GenAI-Security-Project/GenAI-Agent-Security-Initiative/main/agentic-top-10/2026/final/ASI06_MemoryAndContextPoisoning.md |
| S8g | ASI08 Cascading Failures | https://raw.githubusercontent.com/GenAI-Security-Project/GenAI-Agent-Security-Initiative/main/agentic-top-10/2026/final/ASI08_CascadingFailures.md |
| S8h | ASI09 Human-Agent Trust Exploitation | https://raw.githubusercontent.com/GenAI-Security-Project/GenAI-Agent-Security-Initiative/main/agentic-top-10/2026/final/ASI09_HumanAgentTrustExploitation.md |
| S8i | ASI10 Rogue Agents | https://raw.githubusercontent.com/GenAI-Security-Project/GenAI-Agent-Security-Initiative/main/agentic-top-10/2026/final/ASI10_RogueAgents.md |
| S9 | NIST AI Risk Management Framework page (states that AI RMF 1.0 is being revised) | https://www.nist.gov/itl/ai-risk-management-framework |

Entries LLM05, LLM07 and LLM09 were fetched (the files exist at the same path) but not used for any mapping above.

The "Lab today" column cites files in this repository at commit `4910990` (local branch `governance-floor-m2`, built on `private/scenarios-2026-12-03`). "Lab-tested" means a test or scenario in that tree exercises at least part of the control; "Checklist only" means none does. "Demonstrated", "Partial" and "Not yet" describe how much of the requirement that coverage reaches. The test suite was run on this tree after the M2 changes and its result is recorded in the README; test names in the column are cited from the test files.

## License

The text of this document, including the control checklist and its mappings, and the other prose documents in `docs/` (`docs/*.md`), the root `README.md` and the root `THREAT_MODEL.md`, are licensed under the Creative Commons Attribution 4.0 International license (CC BY 4.0). The license text is in `LICENSE-CC-BY-4.0` at the repository root, and the official text is at https://creativecommons.org/licenses/by/4.0/legalcode.txt. The code in this repository is under the MIT license (`LICENSE`).
