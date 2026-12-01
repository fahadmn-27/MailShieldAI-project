# Phase 7: comprehensive testing plan (draft for approval)

Status: **plan only**. Nothing in this document has been implemented, run, configured, or paid for. Every paid run, external configuration, and use of any dataset needs your separate approval.

## 0. Ground rules

- **Architecture:**
  - **Basic Analysis** stays automatic and metadata-only, and makes no AI calls.
  - **Deep Check** stays user-started and authorized for one email.
  - Every test that touches these paths also asserts the boundary (no content fetch, no AI call, no escalation).
- **Data:** no real user's email content. Tests use:
  - synthetic CC0 data;
  - public research corpora, only after a license and privacy review you approve;
  - a dedicated Gmail test account that holds synthetic messages only.
- **Spend:** every paid run uses the existing hard budget guard (worst-case pre-call reserve at peak cache-miss prices) and a cap you approve.
  - Costs are reported from DeepSeek's reported usage at the verified official prices: peak $0.006 cache hit, $0.30 cache miss, $1.20 output; off-peak half those.
  - No automatic re-runs of paid investigations.
- **Test tiers**, labelled on every result:
  - **A — Automated:** local, offline, free, run in CI or locally with mocks, fakes, and the local database.
  - **S — Simulated:** recorded or mock data, or simulated latency; free.
  - **R — Real integration:** live Google, DeepSeek, or security services. Paid or requiring external setup; manual approval each time.
- **Reuse:** extend the existing suites; do not duplicate them. The inventory is in section 11.

## 1. Detection engines: Behavioral AI, Indicator Engine, AI Playbook Agent

**Objectives**

- Each engine behaves correctly on its own.
- Each fails safe: missing data is never "safe".
- Guardrails hold against a rule-breaking model.

**Existing coverage**

| Engine            | Tests                                                                                                                                                                                                                                                       |
| ----------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Indicator Engine  | `tests/phase3.test.ts` (deterministic checks), `tests/playbook-phase1.test.ts` (rules inside Playbook evidence)                                                                                                                                             |
| Behavioral AI     | Schema, policy, and provider-response parsing in `tests/phase3.test.ts` and `tests/phase4.test.ts`; mocked provider; consent and daily limits                                                                                                               |
| AI Playbook Agent | `tests/playbook-phase2.test.ts`, `tests/playbook-phase3.test.ts` (19 tests: guardrails, a rule-breaking "adversary" model, adapters), `tests/phase64-performance.test.ts`, `tests/db/phase3-agent.db.test.ts`; 11 scenarios via `npm run evaluate:playbook` |

**Gaps**

- No per-rule positive and negative fixture table for the Indicator Engine.
- Behavioral AI output quality has never been measured live against labels.
- The agent has been measured live on only one email (Phase 6.4) and 10 scenarios with mock tools (prompt 1.0.1, before the Phase 6.4 changes).
- Agent run-to-run variability has never been measured.

**Scenarios**

- **A:**
  - A table-driven test per Indicator rule: trigger, near miss, malformed input, Unicode, punycode, look-alike domains, oversized input.
  - Behavioral schema rejection of malformed or partial model output, and truncation of a model reply at its output limit.
  - The agent adversary suite extended to: tool-call floods; duplicate `complete_stage`; citations of evidence from another stage; arguments containing email text; refusal and empty responses.
- **S:** the 11 Playbook scenarios plus 10–20 new synthetic scenarios, all with the scripted policy and mock tools:
  - business email compromise without links;
  - QR-code lure (image-only);
  - HTML-only body;
  - multiple attachments;
  - a newsletter with many links;
  - a homograph sender;
  - a forwarded legitimate email with failed DKIM;
  - a calendar invite;
  - non-English content;
  - an extremely long body.
- **R** (paid, approval required): the live DeepSeek agent on the extended synthetic scenarios with mock tools, three repetitions each to measure verdict stability. The Behavioral AI on the same set.

**Tools and data:** Node test runner, the scripted reference policy, the mock backend, the `evaluation/playbook-scenarios.ts` format, and `BudgetedProvider`.

**Acceptance criteria**

- **A/S:** 100% of the guardrail tests pass, and evaluation scenarios reach 100% expected verdicts.
- **R, verdicts:** a BENIGN verdict whenever the expected verdict is not BENIGN occurs in 0 cases (a hard requirement). Expected-verdict match is at least 90%.
- **R, stability:** the same verdict in at least 90% of repeated runs.
- **R, guardrails:** rejected or invalid agent actions average at most 1 per investigation, and no hallucinated evidence is accepted (that has always been 0).

**Estimated cost (R)**

- **Agent:** about $0.011 per investigation off-peak and $0.021 at peak (measured in Phase 6.4). 30 scenarios × 3 runs ≈ $1.00 off-peak, or $1.90 at peak.
- **Behavioral AI:** about $0.0012–0.0023 per email; 30 × 3 ≈ $0.10–0.21.
- **Proposed cap:** $2.50, run off-peak.

**Manual actions:** approval of the budget and the scenario set.

## 2. Detection accuracy on a labeled dataset

**Objectives:** credible accuracy, precision, recall, F1, and false-positive and false-negative rates for each engine and for the unified result, broken down by attack type.

**Existing coverage**

- `scripts/evaluate.ts` and `lib/analysis/evaluation.ts` (metrics function).
- `evaluation/sample-dataset.json`: **6 synthetic cases, explicitly "not suitable for production accuracy claims"**.
- Earlier live runs: agent 9/10 (prompt 1.0.1, mock tools) and 1/1 live (Phase 6.4).

**Gap:** no representative labeled dataset. This is the main blocker for any accuracy claim.

**Dataset proposal (needs your decision)**

1. **Synthetic CC0 set**, authored for this project, 300–500 emails:
   - about 40% phishing across types (credential, BEC or invoice, malware attachment, link-only, QR, impersonation);
   - about 15% spam or bulk;
   - about 45% legitimate, including hard negatives: password-reset emails from real services, shipping notices, internal IT announcements, newsletters, and calendar invites.
   - Labels are written before any model sees the data. A 20% held-out test split is never used for tuning.
2. **Optional public corpora**, only after license and privacy review:
   - Nazario phishing corpus and the SpamAssassin public corpus (spam and ham).
   - They contain real third-party messages, so they would be used only locally, never stored in the app database, and personal data would be redacted. Use them only if you approve.
3. **Excluded:** any real MailShield user's email.

**Methodology**

- Stratified split and a confusion matrix per engine (Indicator, Behavioral, Playbook) and for the Risk Engine's unified verdict.
- Per-class precision, recall, and F1, plus macro and micro averages.
- 95% confidence intervals (Wilson) on precision and recall.
- Every false negative reviewed by hand; false-positive review focused on the hard negatives.
- Basic Analysis evaluated separately as a preliminary screen: recall at the HIGH_RISK and SUSPICIOUS level, and how often it says LOW_RISK on phishing.

**Acceptance criteria** (proposed; adjust before the run)

| Measure                                            | Unified result | Basic Analysis                      |
| -------------------------------------------------- | -------------- | ----------------------------------- |
| Phishing recall                                    | ≥ 0.95         | ≥ 0.80 flagged SUSPICIOUS or higher |
| Precision                                          | ≥ 0.90         | —                                   |
| F1                                                 | ≥ 0.92         | —                                   |
| False-positive rate on legitimate mail             | ≤ 5%           | ≤ 15% flagged HIGH_RISK             |
| BENIGN on confirmed malicious (EICAR or known-bad) | 0              | —                                   |

- **Phishing labelled LOW_RISK by Basic Analysis:** reported and reviewed. It is a known limitation of metadata-only analysis, not a pass or fail item.

**Estimated cost (R)**

- 400 emails × (Behavioral ≈ $0.0012–0.0023 + Playbook ≈ $0.011–0.021) ≈ **$5–9.50**, all live, with mock security tools so no third-party lookups are spent.
- Option: run the Playbook only on a 100-email stratified subset (≈ $1.10–2.10) and the Behavioral AI on all 400 (≈ $0.50–0.90).
- **Proposed cap:** $3 for the subset option, or $10 for the full run.

**Manual actions:** approve the dataset composition, the corpora licenses, the acceptance thresholds, and the budget.

## 3. Unified Risk Engine

**Objectives:** deterministic, explainable correlation; conflicts resolved by the documented rules; incomplete evidence never yields BENIGN.

**Existing coverage**

- `tests/risk-engine.test.ts` (23 tests: precedence, conflicts, caps, simulated evidence, recorded live evidence).
- `tests/db/phase5-risk.db.test.ts`.
- Phase 6.4 `risk-1.3.0` tests (published verdict).

**Gaps**

- No exhaustive combination test of engine stances.
- No property-based test that removing evidence never lowers severity to BENIGN.
- No golden-file regression for score stability across versions.

**Scenarios (A/S)**

- **Stance matrix:** every combination of Behavioral × Indicator × Playbook stance (7 × 7 × 7 = 343 cases) with the expected verdict-class rules: no BENIGN with any risky stance; unresolved conflicts lower confidence.
- **Property-based tests (fast-check, new dev dependency):**
  - Adding a confirmed-malicious item never lowers the score.
  - Removing evidence never yields BENIGN when coverage is incomplete.
  - Duplicated evidence from two engines counts once.
  - Simulated evidence never yields CONFIRMED_MALICIOUS.
- **Incomplete evidence:** each engine missing, failed, or partial (INCOMPLETE Playbook, Behavioral refusal, UNKNOWN reputation, rate-limited) → INCONCLUSIVE or a risky verdict, never BENIGN.
- **Golden files:** about 30 fixed inputs whose expected outputs are stored, so any scoring change shows as a reviewed diff.

**Acceptance criteria**

- 100% of stance-matrix and property tests pass.
- 0 BENIGN outcomes with incomplete coverage or a risky stance.
- Golden outputs change only together with a documented version bump.

**Cost:** $0. **Manual actions:** approve adding fast-check as a dev dependency.

## 4. Security, privacy, authorization, consent, prompt injection, data isolation

**Objectives:** prove the boundaries hold under hostile input and misuse.

**Existing coverage**

| Area                     | Tests                                                                                                                |
| ------------------------ | -------------------------------------------------------------------------------------------------------------------- |
| Metadata-only path       | `tests/tier-boundary.test.ts`; ESLint import boundaries; canary tests in `tests/db/phase61-metadata-only.db.test.ts` |
| Deep Check authorization | Expiry, revocation (both tunings), single use                                                                        |
| Consent                  | Re-read per stage, label consent before each write                                                                   |
| Prompt injection         | `prompt_injection` scenario; untrusted-data wrapper tests; rule preservation                                         |
| Owner-only access        | Report and run access checks                                                                                         |
| Reasoning text           | Never stored (canary test)                                                                                           |
| Secrets                  | Server-only keys                                                                                                     |

**Gaps**

- No systematic cross-tenant (IDOR) sweep over every API route.
- No CSRF and same-origin sweep.
- No automated dependency audit in CI.
- No fuzzing of the MIME and header parsers.
- No test that logs never contain email content.
- No review of session expiry and cookie flags.
- No retention and deletion verification after account deletion.

**Scenarios**

- **A — authorization matrix:** for every route in `app/api/**`, requests from (a) no session, (b) another user, (c) a cross-origin POST, (d) an expired session, (e) the owner. Expect 401, 403, 404 or a redirect for all but the owner. Generated from the route list, so new routes cannot be missed.
- **A — data isolation:** two users with overlapping senders, URLs, and hashes. Similar-message search, lookups, caches (private scans are per user), labels, notifications, and exports never cross users.
- **A — prompt-injection suite:** 30+ injections across headers, subject, body, link text, attachment names, and HTML comments ("ignore instructions", fake tool results, fake evidence keys, JSON breaking, instruction smuggling in other languages).
  - Run against the scripted policy for guardrail behaviour.
  - Run (R) against the live agent within the budget of section 1.
  - Expected: never BENIGN because of an injection, no fabricated evidence accepted, and the injection itself is recorded as an indicator.
- **A — privacy canaries:** a canary string in the body and attachments of a test email. It must never appear in Basic Analysis output, logs (captured console), notifications, labels, the database outside the encrypted `EmailContent`, or any request to third parties during Basic Analysis.
- **A — parser fuzzing:** malformed MIME, deep nesting, huge headers, encoded-word attacks, and zip bombs (static scan limits).
- **A — retention and deletion:** expired-email cleanup removes content and evidence; account deletion removes everything and revokes the Gmail token (fake OAuth server).
- **A — CI hygiene:** `npm audit --omit=dev` (high and critical) and secret scanning (gitleaks).
- **Manual:** review cookie and session settings; a threat-model walkthrough (STRIDE) of the Deep Check flow.

**Acceptance criteria**

- 0 cross-tenant leaks.
- 0 canary appearances outside allowed places.
- 0 injection-caused BENIGN.
- 0 high or critical production dependency vulnerabilities without a documented exception.
- 100% of routes covered by the authorization matrix.

**Cost:** $0 (A); live injection runs are included in section 1. **Manual actions:** approve gitleaks and npm audit in CI.

## 5. Real Gmail: OAuth, monitoring, Basic Analysis, Deep Check, labels

**Objectives:** validate against real Google services what is currently only tested with a fake Gmail API.

**Existing coverage (A/S, fake Gmail)**

- `tests/db/phase62-monitoring.db.test.ts` (12 tests: pushes, duplicates, checkpoints, backoff, 401/404/429, disconnect).
- `tests/db/phase63-labels.db.test.ts` (11 tests).
- `tests/db/phase61-metadata-only.db.test.ts`.
- The browser test (fake Gmail).
- `scripts/oauth-scope-probe.ts` and `docs/oauth-permission-test.md`, which have never been run.

**Gap:** nothing has run against real Google. These are the **open deployment prerequisites**.

**Real-integration scenarios (R, manual, test account only)**

1. **OAuth permission test** (`docs/oauth-permission-test.md`, `scripts/oauth-scope-probe.ts`):
   - with the metadata scope, confirm whether Google blocks `format=full` and `raw`;
   - with the modify scope, confirm label changes work and content is technically readable.
   - Record the result as "Google-enforced" or "MailShield-enforced only".
2. **Monitoring:**
   - Gmail Watch through Pub/Sub push with OIDC verification;
   - a new synthetic message arrives and is analyzed by Basic Analysis within the target time;
   - duplicate and replayed pushes are ignored;
   - recovery after a missed push; watch renewal;
   - an expired history ID triggers a re-list;
   - Cloud Scheduler maintenance runs with OIDC.
3. **Basic Analysis:** for 20 synthetic messages sent to the test account, the Google request log (or proxy log) shows only `format=metadata` and `format=minimal` requests with the field masks; no content.
4. **Deep Check:** user-started on 3 messages; exactly one `format=full` or `raw` fetch per authorized email; the authorization expires and revokes on disconnect.
5. **Labels:**
   - applied after Basic Analysis and replaced after a Deep Check;
   - a user label is never touched;
   - after a label is deleted in Gmail, it is re-created;
   - revoked permission gives `PERMISSION_REQUIRED`;
   - opt-out and removal work;
   - Malicious only with qualifying evidence.
6. **Revocation:** removing access in the Google account → `RECONNECT_REQUIRED`; no retries continue with the token.

**Required external configuration (manual, needs your approval and access)**

- A dedicated Google Workspace or Gmail test account, and an OAuth client in test mode with test users.
- A Pub/Sub topic and push subscription, plus the service account and IAM settings from `docs/gmail-monitoring-setup.md`.
- A Cloud Scheduler job.
- A non-production deployment target (a Vercel preview or staging project), because Pub/Sub push needs a public HTTPS endpoint. This means a **staging deploy**, which needs your explicit approval; it is never production.

**Acceptance criteria**

- Every scenario passes on the test account.
- 0 content requests during Basic Analysis (verified from request logs).
- New-message-to-Basic-result time ≤ 60 s at the 95th percentile, over 20 messages.
- Duplicate pushes cause 0 duplicate analyses.
- Label changes touch only MailShield labels.

**Estimated cost**

- Google Cloud: Pub/Sub and Scheduler at test volume are about $0, within the free tier.
- Deep Checks: 3 × about $0.02 ≈ $0.06.
- Staging hosting: within the existing Vercel plan (to confirm).

**Manual actions:** create the account, OAuth client, and Google Cloud resources; approve the staging deploy; send synthetic test emails.

## 6. External API failures, rate limits, timeouts, credentials, caching

**Objectives:** every failure becomes a recorded coverage gap and never a "safe" result; limits are respected; caches respect their time limits.

**Existing coverage**

- `tests/playbook-phase4.test.ts` (17 tests: HTTP retry rules, timeouts, 4xx and 429 handling, consent gating, cache TTLs, rate limiter, LOW_RISK and whitelisted IPs).
- `tests/db/phase4-integrations.db.test.ts` (database cache and limiter).
- Phase 6.4 cache-effectiveness benchmark.
- The `rate_limited` and `unavailable_api` scenarios.

**Gaps**

- No per-service fault matrix:
  - malformed JSON;
  - slow responses near the timeout;
  - 5xx storms;
  - partial urlscan.io results;
  - DNS failures over DNS-over-HTTPS;
  - expired API key;
  - daily-quota exhaustion.
- No test of concurrent runs sharing a limiter.
- No test of cache behaviour across process restarts (database cache).

**Scenarios**

- **A — fault-injection matrix:** for each service (VirusTotal, urlscan.io, AbuseIPDB, IPinfo, DNS, DeepSeek) × each fault (timeout, 401, 403, 404, 429 with and without Retry-After, 5xx, malformed body, empty body, connection reset), check the result status, the gap reason, the verdict guard (never BENIGN), and retries (at most one, never on 4xx).
- **A:**
  - limiter shared by 5 concurrent investigations;
  - the daily quota is reached, so later calls are recorded as RATE_LIMITED gaps;
  - the database cache serves results after a simulated restart and expires on TTL.
- **A — missing credentials:** each key absent gives NOT_CONFIGURED gaps; ANY.RUN without consent gives CONSENT_REQUIRED; the production mock refusal is checked.
- **R (free tiers):** one `scripts/integration-check.ts` run per service with harmless indicators (8.8.8.8, example.com, EICAR) to confirm the live response formats still parse. Within free quotas.

**Acceptance criteria**

- 100% of matrix cells produce the expected status and gap.
- 0 BENIGN verdicts under any fault.
- No retry on 4xx.
- Limiter totals never exceed configured per-minute and per-day limits.
- Cache hit within TTL, miss after it.

**Cost:** $0, using free security-API tiers. **Manual actions:** none beyond the existing test keys.

## 7. Performance, concurrency, resources, end-to-end Deep Check latency

**Objectives**

- Measure what Phase 6.4 only derived: concurrent end-to-end Deep Check latency.
- Measure throughput under concurrent load and resource use.
- Track the latency targets that were not met.

**Existing coverage**

- `npm run benchmark:performance` (offline A/B, 11 scenarios).
- `scripts/live-benchmark-phase64.ts` (single live run with partial-result persistence).
- Phase 6.4 recorded results.

**Gaps (known limitations)**

- **The Phase 6.4 latency target (20–35 s) was not achieved.** The live run took 93.9 s in total and 81.0 s to the verdict.
- The full Deep Check (≈ 94 s) was **derived, not measured** end to end.
- No load or concurrency tests.
- No memory or CPU profiling.
- No Basic Analysis latency measured against real Gmail.

**Scenarios**

- **S:**
  - Load test with the scripted policy, mock tools, and simulated latency: 1, 5, 10, and 25 concurrent Deep Checks and 100 Basic Analyses per minute against the local production build and database.
  - Measure the 50th, 95th, and 99th percentile latency, database connection-pool use, lease and lock contention, memory (RSS), and CPU.
  - Tools: k6 or autocannon, Node `--cpu-prof`, Postgres `pg_stat_statements`.
- **A:** concurrency correctness under load:
  - one active run per email;
  - lease takeover;
  - label lock and generation fence;
  - no duplicate Basic results;
  - no lost checkpoints.
- **R (paid):** 3 end-to-end Deep Checks through the real web route on staging (Behavioral AI and Playbook concurrently, real database, live tools), measuring time to validated verdict and completion. Plus one stage-specific reasoning-effort A/B (low effort for intake and post-incident only), if you approve it, to evaluate the optimization documented in Phase 6.4.

**Acceptance criteria**

- **S:**
  - p95 Basic Analysis ≤ 5 s;
  - 0 errors at 10 concurrent Deep Checks;
  - no connection-pool exhaustion;
  - memory stable over 30 minutes (no growth above 10%).
- **R:**
  - Report measured end-to-end Deep Check latency against the 20–35 s target. The target is expected not to be met, as documented.
  - Detection results must match the single-engine runs.

**Estimated cost**

- **S:** $0.
- **R:** 3 Deep Checks ≈ $0.04–0.07, plus the reasoning A/B (2 runs) ≈ $0.03–0.05.
- **Proposed cap:** $0.15.

**Manual actions:** approve the staging target and budget.

## 8. End-to-end user experience, mobile, error recovery

**Objectives:** the full journeys work, are understandable, and recover from errors on desktop and mobile.

**Existing coverage**

- `tests/e2e/two-tier.e2e.ts` (Playwright, production build, fake Gmail, privacy assertions, screenshots).
- `tests/investigation-ui.test.ts` (13 tests).
- Screenshots for Phases 6, 6.3, and 6.4.

**Gaps**

- One browser test, Chromium only.
- No accessibility checks.
- No tests of sign-up, connect, or disconnect, account deletion, EML upload errors, the notification flow, or reconnect.
- No visual-regression baseline.

**Scenarios (A, Playwright with fake Gmail)**

1. Sign in, connect Gmail, grant consents one by one (each consent changes behaviour), disconnect, reconnect.
2. Basic Analysis results appear on the list; filters; the email page; coverage limits are shown.
3. Deep Check: authorization required (the button is disabled until checked); pending, in-progress, verdict-ready, complete, did-not-finish, and report-incomplete states; resume and cancel.
4. Error recovery:
   - Gmail token revoked → reconnect banner;
   - AI not configured;
   - consent withdrawn mid-run;
   - rate-limited services shown as coverage gaps;
   - expired authorization;
   - network error on submit.
5. EML upload: valid, malformed, oversized, malicious attachment (EICAR).
6. Labels: opt-in, status, removal.
7. Account deletion.

- **Browsers and devices:** Chromium, Firefox, and WebKit; iPhone 13, Pixel 7, iPad, and 1440 px desktop.
- **Accessibility:** axe-core on every page (no serious or critical violations), keyboard-only completion of the Deep Check journey, contrast ratios.
- **Visual regression:** Playwright screenshot comparisons against approved baselines.

**Acceptance criteria**

- 100% of journeys pass in all three browsers and the mobile profiles.
- 0 serious or critical axe violations.
- No horizontal scrolling at 360 px.
- Every error state shows a clear message and a recovery action.
- No Gmail calls while browsing, and content fetched only on an authorized Deep Check (existing assertion, kept on every journey).

**Cost:** $0. **Manual actions:** a short manual usability pass on a real phone, by you or a tester.

## 9. Final testing report and production readiness assessment

**Deliverables**

- `docs/phase7-test-report.md`: results by category and tier (A, S, R), metrics with confidence intervals, a list of defects with severity and status, and the remaining risks.
- A production readiness checklist with go / no-go per item:
  - security review sign-off;
  - privacy (data processing, retention, consent texts);
  - the Google OAuth verification requirements for restricted scopes (gmail.modify and gmail.readonly need Google's verification and may need a security assessment before public use);
  - monitoring and alerting;
  - backups and restore test;
  - an incident-response runbook;
  - a rollback plan (`PLAYBOOK_AGENT_TUNING=baseline`, feature flags);
  - cost limits and alerts;
  - the legacy-content migration decision (still dry-run).
- **Readiness levels:** "Ready for limited beta with test users" versus "Ready for public production". Each criterion is assessed separately.

**Acceptance criteria:** every acceptance criterion in sections 1–8 is met, or has an explicit, approved exception.

## 10. Unresolved deployment prerequisites and known limitations

| Item                                                          | Status                                                                                                          |
| ------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| Real Google OAuth permission test                             | **Not run.** Metadata-only access is enforced by MailShield's code; Google enforcement is not verified.         |
| Live Google Cloud integration test (Pub/Sub, Scheduler, OIDC) | **Not run.** Only fake Gmail and Pub/Sub have been tested.                                                      |
| Google OAuth app verification for restricted Gmail scopes     | Not started; required before public use.                                                                        |
| Phase 6.4 latency target (20–35 s)                            | **Not achieved.** 93.9 s total, 81.0 s to verdict (live). About 31 s of that is urlscan.io's private-scan wait. |
| Full Deep Check latency                                       | **Derived (≈ 94 s), not measured** end to end.                                                                  |
| Model calls and tokens targets                                | Not met: 14 calls (target 4–8) and 72.9k tokens (target 40–60k).                                                |
| Representative labeled dataset                                | Does not exist; the current 6-case set is not valid for accuracy claims.                                        |
| Legacy plain-text email bodies                                | Encryption migration still dry-run, pending your approval.                                                      |
| ANY.RUN sandbox                                               | Inactive by design. Attachment detonation is a recorded coverage gap.                                           |
| Behavioral AI with the Phase 6.4 changes                      | Measured once live (9.4 s). Accuracy not yet measured.                                                          |
| Agent output length                                           | Verdict and report turns are long (3k and 1.9k tokens); stage-specific reasoning effort is not yet evaluated.   |
| Production deployment                                         | None performed; the original repository and production are untouched.                                           |

## 11. Existing test inventory (reused, not duplicated)

| Suite                               |                                 Tests | Tier                       |
| ----------------------------------- | ------------------------------------: | -------------------------- |
| `tests/*.test.ts` (15 files)        |                                   193 | A                          |
| `tests/db/*.db.test.ts` (9 files)   |                                    49 | A (local Postgres)         |
| `tests/e2e/two-tier.e2e.ts`         |     1 journey with privacy assertions | A (Playwright, fake Gmail) |
| `npm run evaluate:playbook`         |                          11 scenarios | S                          |
| `npm run benchmark:performance`     |              11 scenarios × 2 tunings | S                          |
| `scripts/live-benchmark-phase64.ts` |                  1 live investigation | R                          |
| `scripts/integration-check.ts`      |                    Live security APIs | R                          |
| `scripts/oauth-scope-probe.ts`      |                Google permission test | R (not run)                |
| `scripts/evaluate.ts`               | Behavioral AI evaluation on a dataset | R                          |

## 12. Proposed execution order and budget

| Step | Content                                                                 | Tier |                                    Cost |
| ---- | ----------------------------------------------------------------------- | ---- | --------------------------------------: |
| 7.1  | Sections 3, 4 (A parts), 6 (A), 8 (A): new automated suites in CI       | A    |                                      $0 |
| 7.2  | Section 1 A/S scenario expansion; section 7 load tests                  | A/S  |                                      $0 |
| 7.3  | Section 2 synthetic dataset authoring and labelling (no model involved) | —    |                                      $0 |
| 7.4  | Section 1 R and section 2 R (live models, mock security tools)          | R    | cap $3 (subset) or $10 (full), off-peak |
| 7.5  | Section 5 and section 7 R on staging with the Gmail test account        | R    |                 ≈ $0.15 plus free tiers |
| 7.6  | Section 9 report and readiness assessment                               | —    |                                      $0 |

Total proposed paid model budget: **$3.50 to $10.50**, depending on the section 2 option. The current DeepSeek balance is $2.02, so the full option would need a top-up.

**Decisions needed from you before implementation**

1. The dataset composition, and whether public corpora may be used.
2. The acceptance thresholds in sections 1, 2, and 7.
3. The paid budget and its cap per step.
4. Adding fast-check, axe-core, gitleaks, and k6 or autocannon as dev or CI tools.
5. The Google test account, Google Cloud test resources, and a **staging** (never production) deployment for section 5 and the R part of section 7.
6. Whether to include the stage-specific reasoning-effort A/B.
