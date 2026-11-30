# MailShield AI — Phase 4

## Phase 6.4: performance and cost optimization

The AI Playbook Agent needs fewer model calls and much less context, without changing the stages, engines, guardrails, or the agent's decisions. Full before-and-after report: [`docs/performance-phase6.4.md`](docs/performance-phase6.4.md). No paid API calls were made.

- **Measured locally** on the 11 evaluation scenarios (same code, same reference policy, mock tools, simulated latency):
  - model calls 24.7 → 9.7
  - estimated input tokens 76.7k → 32.8k
  - estimated cost −50%
  - time to verdict 39 s → 24 s
  - identical verdicts, evidence, gaps, and external calls
- **Live benchmark** (one completed run, same synthetic email, cold lookup cache): MALICIOUS_PHISHING with evidence and gaps identical to the baseline; 116.5 s → 93.9 s (81.0 s to the validated verdict), 40 → 14 model calls, 212k → 73k tokens, $0.0781 → $0.0332 on the same conservative basis ($0.0106 actual off-peak). **The 20–35 s latency target was not achieved**, and the full Deep Check latency (about 94 s) is derived from separately measured engines, not measured end to end. Bottlenecks and next steps are in the report.
- **How:** the backend pre-collects each stage's local inventory before the agent's first turn (external lookups and every decision stay with the agent); independent tool calls in a turn run concurrently; the model gets compact, structured context while storage keeps the full evidence and audit trail; the verdict is published as soon as the verdict stage completes ("Verdict ready · report in progress"); the Playbook and Behavioral AI run concurrently.
- `PLAYBOOK_AGENT_TUNING=baseline` restores the previous agent behaviour. `npm run benchmark:performance` reproduces the comparison. Migration `20261205000000_playbook_verdict_at` is additive. Risk Engine `risk-1.3.0` accepts a published verdict.
- A live benchmark needs your approval; see the report for its estimated cost against the remaining budget.

## Phase 6.3: Gmail security labels and two-tier interface

With the user's label consent, MailShield labels each analyzed Gmail message automatically: **MailShield / Low Risk, Suspicious, High Risk, Malicious, Inconclusive**, plus **MailShield / Deep Checked** as a separate coverage label. Screenshots: [`docs/screenshots/phase6.3`](docs/screenshots/phase6.3/README.md). Rules and failure handling: [`docs/two-tier-architecture.md`](docs/two-tier-architecture.md#gmail-security-labels-phase-63).

- **Mapping:** Basic Analysis gives a preliminary severity label and is never shown as safe ("Low Risk" is not a confirmation of safety). **Malicious** only after a Deep Check with independently verified malicious evidence, from a live service or a reliable local verification (tiers EXTERNAL, VERIFIED, LOCAL_ANALYSIS); mocked, simulated, header-reported, or heuristic evidence gives High Risk at most. Marking an email "not a threat" removes the severity label only.
- **Precedence:** a Deep Check result always wins. Labels are computed from the latest stored decisions inside a per-email lock with fenced writes, so a late or retried Basic result cannot overwrite a Deep Check.
- **Scope:** only MailShield label IDs (and outdated MailShield labels, which are replaced) are added or removed. Other labels are never touched. Label operations use `format=minimal` label lookups and `messages.modify`, never message content.
- **Failures:** missing labels are created (without colour if Gmail rejects the palette), deleted labels are re-created, retries are idempotent, 401/`invalid_grant` asks the user to reconnect, 403 asks for the label permission, and transient errors are retried on the next sync (bounded attempts).
- **Consent:** labels are off until the user turns them on (which requests Gmail's modify permission). Turning them off stops labelling; "Remove MailShield labels" removes only MailShield labels.
- **Interface:** the email list and email page separate the automatic **Basic Analysis** (metadata only, preliminary, coverage limits) from the user-started **Deep Check** (explicit authorization checkbox, in-progress state, then the Phase 6 investigation). Settings show separate consents for monitoring, reputation lookups, Gmail labels, AI processing, and external scans, with monitoring and label sync status.
- Migration `20261204000000_gmail_security_labels` is additive. Tests: `tests/phase63-labels.test.ts`, `tests/db/phase63-labels.db.test.ts`, and the browser test `npm run test:e2e` (mocked Gmail, local database).

## Phase 6.2: automatic Gmail monitoring

New Gmail messages are detected through Gmail Watch and a Pub/Sub push subscription and get an automatic, metadata-only Basic Analysis. Setup for Google Cloud (topic, push subscription, Cloud Scheduler, IAM, environment variables, and costs): [`docs/gmail-monitoring-setup.md`](docs/gmail-monitoring-setup.md). Nothing has been configured in Google Cloud or Vercel. **Deployment prerequisites (unresolved):** the real Google OAuth permission test and a live Google Cloud integration test with a test account.

- **Webhook security:** `/api/gmail/pubsub` accepts only a Google-signed OIDC token for its own URL and the configured service account, from the configured subscription, with a 16 KB body limit and strict payload validation.
- **Acknowledgements:** every outcome a retry would not change is acknowledged; transient failures return 503 so Pub/Sub retries.
- **No lost messages:** syncs read from the saved history checkpoint, never from the push, so lost, late, duplicate, or replayed pushes lose nothing.
- **Duplicates:** duplicate Pub/Sub messages, older history IDs, and pushes older than 7 days are acknowledged without calling Gmail. Emails and Basic results are unique per message.
- **Recovery:** missed pushes are caught up by a scheduled recovery sync. An expired history ID (404) triggers a metadata-only re-list of the latest 50 inbox messages and a new checkpoint.
- **Watch renewal:** daily (Google's recommendation), and whenever the watch is missing or expires within 48 hours.
- **Retries and rate limits:** exponential backoff (2–60 minutes, then every 6 hours; monitoring never stops for good). Google's `Retry-After` is respected. Pushes during a backoff are deferred and caught up afterwards. Failed Basic Analyses retry with backoff, up to 6 attempts.
- **Expired or revoked tokens:** HTTP 401 or `invalid_grant` turns monitoring off and asks the user to reconnect; nothing keeps retrying with the token. Disabling monitoring or disconnecting calls Gmail `stop`, and later pushes are ignored.
- **Status:** the workspace and `/api/gmail/diagnostics` show one monitoring status (active, backing off, suspended, renewal due, degraded, reconnect required, disabled, not configured) with the reason, the retry time, and the Basic Analysis backlog.
- **Scheduler:** `/api/gmail/maintenance` accepts a Cloud Scheduler OIDC token (preferred) or the shared `MONITORING_CRON_SECRET`.

## Phase 6.1: privacy-first two-tier analysis

Automatic analysis is now **metadata-only**. New Gmail messages get a **Basic Analysis** from the sender, recipients, subject, dates, and selected headers, plus sender IP and domain reputation when the user has consented to lookups. It is deterministic, makes no AI calls, and gives a preliminary result that never says an email is safe. Bodies, snippets, links, and attachments are read only in a **Deep Check**, which the user starts for one email (`POST /api/deep-check/{emailId}`); it runs the Behavioral AI, the Indicator rules, the AI Playbook Agent, and the Risk Engine under the existing consent controls. Nothing escalates automatically.

- Enforcement, the exposure review, the legacy-data strategy, and who can see what: [`docs/two-tier-architecture.md`](docs/two-tier-architecture.md).
- Google permission test for the team (no cost, dedicated test account): [`docs/oauth-permission-test.md`](docs/oauth-permission-test.md) and `scripts/oauth-scope-probe.ts`.
- **Deployment prerequisite (unresolved):** the Google permission test has not been run with a real test account. Until it is, metadata-only access is enforced by MailShield's code only, not by Google.
- Migrations `20261203000000_two_tier_separation` and `20261203010000_deep_check_scope` are additive. Existing plain-text bodies are untouched; `scripts/encrypt-legacy-content.ts` (dry run by default) can encrypt them only with explicit approval.

## Phase 6: investigation interface

The email page shows one correlated investigation when the Playbook is enabled (`PLAYBOOK_ENABLED=true`). With the flag unset, as in production, the page is unchanged. A demo at `/demo/investigation` runs the same interface on recorded and mocked data only: it makes no API, model, or security-service calls. Screenshots are in [`docs/screenshots/phase6`](docs/screenshots/phase6/README.md).

- **Three engine sections.** Behavioral AI, Indicator-based, and AI Playbook Agent are shown separately, each with its stance and where its data came from (live, local, recorded, reconstructed, mocked, or not run).
- **Risk assessment.** Severity score (0-100, labelled as severity, not a probability), level, verdict, confidence (heuristic, capped at 0.95), and completeness as separate metrics, with supporting evidence, engine disagreements and how each was resolved, and missing or UNKNOWN checks.
- **Playbook view.** All seven stages with progress and the current stage; for each stage the tools used and their outcome, verified evidence with its provenance, the short decision summary, and checks not performed with the reason. It also shows rejected agent requests, the agent's submitted verdict explanation, and the final report.
- **No raw model reasoning.** `GET /api/playbook/runs/{id}` now returns a sanitized view (`lib/investigation/view.ts`): the agent's turn-by-turn model text and tool arguments are removed and free text is clipped.
- **Consent.** Indicator lookups (saved per user), private URL scanning, and attachment upload (per run) are separate controls. Upload stays unavailable while no sandbox is active (ANY.RUN is optional and inactive). The run's consent snapshot is shown and cannot be changed by the agent.
- **Approval-gated actions.** Recommended actions start as "awaiting your approval". Approving needs a confirmation step and only records the decision as a `USER_ACTION_APPROVED` audit event (`POST /api/playbook/runs/{id}/actions/{actionId}`); MailShield never deletes, blocks, or changes anything automatically.
- **Run states.** Starting, in progress, paused for retry, no progress (timeout, with keep waiting or cancel), network or request errors, cancel with confirmation, resume of a failed run from the failed stage, and resuming an active run when the page is reopened (`GET /api/playbook/runs?emailId=`).
- **Attribution.** VirusTotal (public API, non-commercial), urlscan.io, AbuseIPDB, IPinfo Lite, and DNS verification are credited wherever their real data is shown. Simulated results are never attributed to a provider.

## Phase 5: Risk Engine

The Risk Engine (`lib/risk`, version `risk-1.5.0`) correlates the three independent engines: the Behavioral AI, the Indicator rules, and the AI Playbook Agent. The output is one deterministic, explainable assessment. The full rules, weights, thresholds, precedence, and conflict handling are in [`docs/risk-engine.md`](docs/risk-engine.md).

- **Engines stay independent.** Each engine's own verdict, evidence, and confidence are preserved and shown. The existing `hybrid-1.0.0` score, reports, Gmail labels, and notifications are unchanged. Assessments are stored separately in `RiskAssessment`.
- **Six evidence classes.** Every item is CONFIRMED_MALICIOUS, SUSPICIOUS, BENIGN_SIGNAL, NEUTRAL, UNKNOWN, or MISSING_CHECK. Simulated (mock) results are never confirmed.
- **No double counting.** Every item maps to a canonical key, so the same fact reported by several engines is one item with all its sources. The strongest source wins: external over verified, verified over reported. Correlated signals share a capped family.
- **Scoring is not averaging or voting.** The score is a risk severity index (not a probability of phishing), combined within capped families plus one bounded Behavioral AI term. Confirmed malicious evidence sets a floor of 90 (95 for two families). Benign signals never lower the score.
- **Four separate outputs.** Score/level (LOW, MEDIUM, HIGH, CRITICAL), verdict (MALICIOUS, SUSPICIOUS, SPAM_BULK, BENIGN, INCONCLUSIVE), confidence, and completeness are reported separately. Confidence is a heuristic evidence-strength rating capped at 0.95, not a calibrated probability of being correct; engines that share the same evidence earn less agreement credit. One engine with confirmed malicious evidence is enough for MALICIOUS; engines that did not run lower completeness and confidence only. Provenance of the recorded evaluation data is in [`evaluation/PROVENANCE.md`](evaluation/PROVENANCE.md). BENIGN requires complete coverage, a verified benign signal, no suspicious evidence, and no unresolved conflict. Missing data never counts as safe.
- **Conflicts are explained.** Disagreements between engines, verified-versus-reported authentication, and clean reputation versus a deceptive link are each listed with how they were resolved. Unresolved conflicts lower confidence, block BENIGN, and recommend human review.
- **API.** `GET /api/risk/{emailId}` (owner only; behind `PLAYBOOK_ENABLED`) computes and stores the assessment. It calls no model or external service. An assessment is also recomputed whenever a Playbook investigation finishes.

Apply the migration `20261202000000_risk_engine` before deploying.

## Playbook Phase 4: external security integrations

Each integration is wired to its playbook stage and called only through the agent's permitted tools. All keys are server-side environment variables; none is required for the app to run.

| Stage         | Tool (agent)                                      | Service                                                  | Sends                              | Consent needed                                                  |
| ------------- | ------------------------------------------------- | -------------------------------------------------------- | ---------------------------------- | --------------------------------------------------------------- |
| 3 Headers     | `verify_email_authentication`                     | Independent SPF, DKIM, DMARC (mailauth, MIT) against DNS | Sender domains as DNS queries only | none                                                            |
| 3 Headers     | `lookup_ip_reputation`                            | AbuseIPDB (reputation) + IPinfo Lite (ASN, country)      | The IP address                     | user setting `threatIntelLookupsEnabled`                        |
| 4 URLs        | `check_url_reputation`                            | VirusTotal URL report                                    | SHA-256 of the URL (not the URL)   | user setting                                                    |
| 4 URLs        | `check_url_reputation`                            | urlscan.io **private** scan                              | The full URL                       | per-run `allowUrlSubmission`; never for URLs that look personal |
| 5 Attachments | `get_attachment_hashes`, `static_scan_attachment` | Local in-memory hashing and static analysis              | Nothing                            | none                                                            |
| 5 Attachments | `lookup_file_hash`                                | VirusTotal file report                                   | SHA-256                            | user setting                                                    |
| 5 Attachments | `submit_to_sandbox` (optional)                    | ANY.RUN sandbox                                          | The file                           | per-run `allowFileUpload` and a paid ANY.RUN API key            |

**Safety rules:**

- A missing key is `NOT_CONFIGURED`, and missing consent is `CONSENT_REQUIRED`. A failed call is `SERVICE_UNAVAILABLE` or `TOOL_ERROR`, and a full quota or HTTP 429 is `RATE_LIMITED`. Each of these is a coverage gap and blocks BENIGN.
- An indicator a service has never seen, a low-confidence AbuseIPDB score (1-24), a pending scan, and an unevaluable SPF check are all UNKNOWN. UNKNOWN also blocks BENIGN.
- "No static findings" is recorded as an observation, never as CLEAN.
- URL submissions are private urlscan.io scans, never VirusTotal submissions.
- URLs carrying tokens, sessions, reset or unsubscribe parameters, email addresses, or long opaque IDs are never submitted, even with consent. They are only looked up by hash.
- Attachments are never executed. They are uploaded only to ANY.RUN, and only with explicit per-run consent and a configured key; the bytes are not even loaded otherwise.

**Reliability:**

- **Timeouts and retries.** Every call has a timeout (`TI_TIMEOUT_MS`, default 15 s). It retries once on network errors or 5xx only, never on 4xx or 429.
- **Rate limits.** Limits are global per service and are enforced atomically in PostgreSQL before calling. The defaults match the free tiers.
- **Cooldown.** An HTTP 429 pauses the service for its `Retry-After`.
- **Cache.** Results are cached in `ExternalLookupCache` with per-type TTLs. Private scans are cached per user. Expired entries are removed by the scheduled cleanup.

**Consent API:**

- `GET /api/playbook/settings` returns the user's lookup setting and which integrations are configured, by name only.
- `POST /api/playbook/settings` with `{"threatIntelLookupsEnabled": true}` turns indicator lookups on.
- `POST /api/playbook/runs` accepts `"allowUrlSubmission": true` and `"allowFileUpload": true` for one run.
- Each run stores a consent snapshot that the agent cannot change.

**Tool mode:** `PLAYBOOK_TOOL_MODE` defaults to `live`, where each service reports `NOT_CONFIGURED` until its key is set. `mock` is for development and is refused in production. `unavailable` disables all external tools.

**Attribution:** IPinfo Lite's free use requires attribution to IPinfo wherever its data is shown; add it with the Phase 6 UI. VirusTotal's free Public API is for non-commercial use only.

Apply the migration `20261201000000_playbook_phase4_integrations` before deploying.

## Playbook Phase 3: AI Playbook Agent

The AI agent conducts the investigation inside the enforced playbook stages. In each stage the model decides which permitted tool to call, reads the results, decides on follow-up calls (e.g. the reputation of every IP or URL a listing tool returned), records every action with its own assessment and the evidence keys it relies on, and answers the stage's decision question. It does not receive precomputed conclusions: email data and tool results reach it only through its own tool calls.

**The backend enforces, the model decides:**

- **Tool permissions.** Only the tools that implement the current stage's playbook tools are offered and accepted (`TOOL_NOT_PERMITTED` otherwise).
- **Argument validation.** Every argument is validated against a strict schema. Indicators are references from listing tools (U1, A1) or public IPs from this email's Received chain, so injected text cannot make the agent look up or contact arbitrary addresses.
- **Evidence.** Evidence is created only by tool executions. The model cites evidence by key; unknown keys are rejected.
- **No fabricated results.**
  - PERFORMED requires a successful call of a matching tool in this stage. If that tool was unavailable, the action is recorded as NOT_PERFORMED with the tool's reason.
  - NOT_APPLICABLE requires a tool result proving it.
  - CLEAN requires cited clean reputation or verification evidence.
  - BENIGN is rejected while mandatory gaps exist, and MALICIOUS requires suspicious or malicious evidence.
- **Prompt injection.** Email-derived data is wrapped as untrusted, control characters are stripped, and instruction-like text is recorded as suspicious evidence. The model's ability to act is limited to read-only tools.
- **Budgets and failures.** Each stage allows at most 14 turns and 40 tool calls. Anything unrecorded becomes a coverage gap. Provider errors and refusals fail the attempt and retry; they never produce a verdict.
- **Security verdict vs. documentation.** Each stage declares `verdictRelevant`. BENIGN is blocked by any mandatory gap in an evidence or verdict stage and by any UNKNOWN security result (for example a reputation lookup with no verdict). Gaps in the post-verdict documentation stage are reported (`documentationGapCount`) but never change the security verdict. Stage 7 records IOCs with a dedicated `record_iocs` tool that builds them only from tool evidence.
- **Turn ordering.** Within one model turn, evidence tools run first, then verdict, proposal, and report tools, then `record_action`, then `complete_stage`. Every record is still validated against the calls that succeeded, and results return in the model's order.
- **Approval-gated actions.** Response actions (quarantine, block, reset credentials...) are stored as `PROPOSED` with `requiresApproval: true`. Nothing is executed.

**Providers (provider-independent):** `PLAYBOOK_AGENT_PROVIDER` selects `deepseek` (default; reuses `DEEPSEEK_API_KEY` and `DEEPSEEK_MODEL`), `openai`, or `anthropic`. Claude is prepared but inactive: it needs `ANTHROPIC_API_KEY` and `PLAYBOOK_AGENT_MODEL` (for example `claude-haiku-5-5` or `claude-sonnet-5-5`) and uses strict tools and `PLAYBOOK_AGENT_EFFORT` (default `medium`). A Claude subscription does not include API usage; the API is billed separately. The agent's provider is independent of the Behavioral engine's `AI_PROVIDER`.

**When the agent runs:**

- The agent runs only if a provider key is configured **and** the user enabled AI analysis (the existing consent, since email content is sent to the model provider). Otherwise the run uses local collectors and records why.
- Each user is limited to `PLAYBOOK_AGENT_DAILY_LIMIT` (default 20) agent runs per day.
- Every run stores its engine, provider, model, tool mode, token usage, and estimated cost.

**External tools in Phase 3:**

- Real integrations were added in Phase 4 (see above). Until a key is configured, a tool reports `NOT_CONFIGURED`, which is a coverage gap.
- For development and tests, `PLAYBOOK_TOOL_MODE="mock"` enables labelled simulated results. Mock mode is refused when `NODE_ENV=production`.
- Runs that used mock data are flagged `simulated`.

**Evaluation:**

- `npm run evaluate:playbook` runs 11 synthetic scenarios (`evaluation/playbook-scenarios.ts`):
  - normal and phishing emails
  - a suspicious URL and a malicious attachment
  - SPF, DKIM, and DMARC failures
  - multiple indicators
  - an unavailable API and rate limiting
  - prompt injection
- It reports accuracy, recorded actions, completed stages, tool calls, rejected calls, hallucination flags, latency, tokens, and cost.
- The default provider is the scripted reference policy (free, deterministic, not an LLM). `LIVE_PLAYBOOK_EVAL=true npm run evaluate:playbook -- --provider live` evaluates the configured model and spends API credits.
- `--transcript <scenario>` prints a full investigation; see `docs/playbook-example-investigation.md`.

Apply the migration `20261130000000_playbook_phase3_agent` before deploying.

## Playbook Phase 2: workflow and job orchestration

The Playbook converts the SOC phishing playbook into a persistent, resumable investigation. It is **off by default** (`PLAYBOOK_ENABLED="true"` turns it on) and does not change existing analysis, reports, labels, notifications, or the dashboard.

- **Definition.** `lib/playbook/phishing-analysis.v1.json` defines the seven stages (Report Intake, Initial Triage, Header Analysis, URL Analysis, Attachment Analysis, Verdict, Post-Incident). Each stage has an objective, required inputs, required actions (mandatory or optional, with tools), expected outputs, completion conditions, and the next stage. It is validated at startup: stages must be in order and hand off strictly to the next one.
- **Order and completion are enforced.** A stage runs only when every earlier stage is done. Every defined action must report PERFORMED, NOT_APPLICABLE, or NOT_PERFORMED with a reason. An unreported action becomes a gap. "Not applicable" is accepted only when the definition allows it and the stage proved the fact (no URLs, no attachments, no public IPs).
- **Unknown is never safe.** A mandatory action that was not performed (tool not integrated, service unavailable, consent missing, input unavailable) is recorded as a coverage gap, and the stage is `COMPLETED_WITH_GAPS`. A BENIGN verdict is automatically downgraded to INCONCLUSIVE while mandatory gaps exist. A failed mandatory stage fails the run with verdict INCOMPLETE.
- **Persistent and resumable.** Runs, stages, evidence, and an append-only audit trail are stored in `PlaybookRun`, `PlaybookStageRun`, `PlaybookEvidence`, and `PlaybookEvent`. A worker must hold a time-limited lease, and every write re-checks it, so two workers never run the same stage. Attempts are counted before execution. A failed stage retries after 1, then 5 minutes, and fails after 3 attempts. An interrupted stage (expired lease) is resumed, completed stages are never re-executed, and a failed run can be resumed from its failed stage.
- **Execution.** Starting a run processes stages after the response, within the route's time limit. The `/api/gmail/maintenance` job resumes queued, waiting, and interrupted runs on each tick.
- **Current capability.** Stages run local, read-only collectors: metadata, original-message hash, indicator rules, Received chain, public IPs, receiver-reported SPF/DKIM/DMARC, URL hosts, attachment hashes, and a similar-message search across the user's own stored emails. Independent DNS verification, reputation lookups, sandboxing, and the AI classification are recorded as NOT_PERFORMED until Phases 3 and 4, so every run currently ends `COMPLETED_WITH_GAPS` with verdict `UNDETERMINED`.
- **API (owner only, same-origin for changes):** `POST /api/playbook/runs` with `{"emailId": "..."}` starts or returns the active run. `GET /api/playbook/runs/{id}` returns stages, actions, evidence, gaps, and the audit trail. `POST /api/playbook/runs/{id}/retry` resumes a failed run. `POST /api/playbook/runs/{id}/cancel` cancels an active run. Each email has at most one active run, and each user at most 5. Investigation data is deleted with its email or account.

Apply the migration `20261129000000_playbook_phase2_orchestration` before deploying.

## Playbook Phase 1: data capture

This phase prepares the data the upcoming AI Playbook Agent needs. It changes no analysis, scoring, report, label, or UI behavior.

- **Full headers.** Every imported Gmail message and uploaded EML now stores its complete header list in order (`StoredEmail.rawHeaders`), including the `Received` chain, `DKIM-Signature`, `Received-SPF`, and ARC headers. Capture is bounded (300 headers, 16,000 characters per value, 256 KB total) and marked `truncated` when a limit applies. Emails imported earlier have `rawHeaders = null`; later stages must report that as "not captured", never as clean.
- **Attachment digests.** EML attachments and small inline Gmail attachments are hashed (SHA-256 and MD5) in memory at import. The bytes are never written to disk, stored, opened, or executed. Larger Gmail attachments keep their `gmailAttachmentId` so the attachment-analysis stage can fetch and hash them on demand.
- **Encrypted raw EML (approved, max 30 days).** The original uploaded file is stored in `RawMessage` encrypted with AES-256-GCM. The key is derived with HKDF from `TOKEN_ENCRYPTION_KEY` for this purpose only, so no new secret is required. Each ciphertext is bound to its owner and content hash, so a row copied to another user or email fails to decrypt, and the decrypted bytes are re-verified against the stored hash. The row shares its email's retention timestamp, is deleted with the email, the "delete all stored data" action, or the account, and is removed by the scheduled cleanup.
- **Gmail raw messages are not stored.** They are fetched on demand with the existing read-only scope (`format=raw`) when an investigation needs them.
- **Access.** `loadRawMessage` in `lib/raw-message.ts` is the only reader. It runs server-side only, re-checks ownership and expiry on every call, and reports "unavailable" with a reason instead of failing open. No route returns raw bytes to the browser.

Apply the migration `20261128000000_playbook_phase1_data_capture` with a direct database connection before deploying. It is additive only. For automatic cleanup on Vercel, set `CRON_SECRET` (at least 16 random characters) in the project's environment variables.

## Phase 4: near-real-time Gmail monitoring

Phase 4 adds an optional Gmail inbox watch through one shared Google Cloud Pub/Sub topic and one authenticated push subscription. A notification starts bounded Gmail history synchronization, the existing analysis pipeline, Gmail warning-label reconciliation, and an in-app report notification for medium/high reports. Delivery and AI analysis may be delayed. **Sync now** remains available even when monitoring is off. The separate fictional `/demo` does not use Gmail.

### Google Cloud and OAuth setup

1. Enable the Gmail API and Pub/Sub API in the OAuth client's project. Declare `gmail.readonly` and `gmail.modify` on the OAuth consent screen. Existing users can keep read-only scanning and reports if they decline the separate **Upgrade Gmail permission** action. `gmail.modify` is required to change labels on individual messages; Google's scope also permits reading, composing, sending, and changing mail. This app only calls read, watch, label creation, and message label modification methods. It never calls send, trash, delete, archive, or spam methods. These Gmail scopes are **restricted** and a public deployment may require OAuth verification and a security assessment for server-side restricted data; use authorized test users for the university demo. [Gmail scope reference](https://developers.google.com/workspace/gmail/api/auth/scopes), [message modify reference](https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.messages/modify).
2. Create **one** Pub/Sub topic, for example `projects/PROJECT_ID/topics/mailshield-gmail`. Grant `roles/pubsub.publisher` on this topic to `gmail-api-push@system.gserviceaccount.com`. Do not make a topic or subscription per user. [Gmail push guide](https://developers.google.com/workspace/gmail/api/guides/push).
3. Create a user-managed service account for push identity. Create **one** push subscription on the topic with endpoint `https://YOUR_HOST/api/gmail/pubsub`, authentication enabled with that service account, and audience set to the exact same endpoint URL. The Pub/Sub service agent `service-PROJECT_NUMBER@gcp-sa-pubsub.iam.gserviceaccount.com` needs `roles/iam.serviceAccountTokenCreator` on the push service account. The administrator configuring the subscription needs permission to act as that account. [Authenticated push setup](https://cloud.google.com/pubsub/docs/authenticate-push-subscriptions).
4. Set `GMAIL_PUBSUB_TOPIC`, `GMAIL_PUBSUB_SUBSCRIPTION`, `GMAIL_PUBSUB_ENDPOINT`, `GMAIL_PUBSUB_AUDIENCE`, and `GMAIL_PUBSUB_SERVICE_ACCOUNT` in the server environment. The topic and subscription must be fully qualified names. The endpoint and audience must match exactly and use HTTPS. Set a separate random `MONITORING_CRON_SECRET` of at least 32 characters. Never expose these values to the browser or store credentials in PostgreSQL.
5. Deploy the Next.js Node runtime with a public HTTPS route and a persistent PostgreSQL database; apply the Phase 4 Prisma migration with a **direct** PostgreSQL connection before deployment. Then enable analysis consent and monitoring per mailbox. Enabling calls Gmail `users.watch` with `INBOX` filtering. A successful watch creates a stored expiration and preserves any existing history cursor. Gmail sends an initial notification, which can confirm the delivery path in the settings view. [Watch reference](https://developers.google.com/workspace/gmail/api/reference/rest/v1/users/watch).

The webhook verifies the Google-signed OIDC bearer token, expected audience, issuer, verified service-account email, and subscription name. It validates a bounded Base64URL payload and finds a stored active mailbox by email; a payload cannot nominate a MailShield user. A non-2xx response asks Pub/Sub to retry a genuine processing failure. Notification IDs, unique Gmail message IDs, a mailbox sync lock, and report status transitions make redelivery safe. The private diagnostics endpoint `/api/gmail/diagnostics` shows only the signed-in user's internal run IDs and statuses, without email bodies or tokens.

### Scheduler and recovery

Schedule an authenticated **POST** to `/api/gmail/maintenance` every 15 minutes in the deployment environment, with `Authorization: Bearer MONITORING_CRON_SECRET`. For example, use Google Cloud Scheduler's HTTP target with a secure secret header. The endpoint processes at most 20 mailboxes per invocation, renews watches expiring within 48 hours (at least daily when the scheduler runs), continues bounded history pages, and catches up changes missed by push. `MONITORING_RECOVERY_MINUTES` controls the minimum periodic sync interval, default 15 minutes. Scheduler setup and any provider charges are manual; no paid resources are provisioned by this repository. One request also runs renewal manually during development:

```powershell
$headers = @{ Authorization = "Bearer $env:MONITORING_CRON_SECRET" }
Invoke-RestMethod -Method Post -Uri "$env:APP_URL/api/gmail/maintenance" -Headers $headers
```

Each history request handles up to 50 new message IDs, stores continuation state, and advances the committed cursor only after those messages are imported. It ignores Gmail label-only changes, which prevents MailShield's own labels from triggering new analysis. If Gmail returns an expired history cursor, a recovery sync checks only the latest **50** inbox messages and establishes a new baseline. It cannot guarantee recovery of older missed mail. Failed operations have bounded retries and backoff; use **Sync now** for manual recovery. The Gmail watch lasts at most seven days, and Google recommends daily renewal. Notifications can be delayed or dropped. [Gmail sync guide](https://developers.google.com/workspace/gmail/api/guides/sync), [push guide](https://developers.google.com/workspace/gmail/api/guides/push).

To test locally, run the app on `127.0.0.1:3000`, expose only `/api/gmail/pubsub` through a trusted HTTPS tunnel, and update the subscription push endpoint, audience, and the matching environment variables to the new HTTPS URL. Restart the app. Use **Renew monitoring** to refresh the watch. Send a harmless subject such as “MailShield demo normal” to the dedicated demo Gmail account; inspect settings and `/api/gmail/diagnostics`. Use an authorized test sender and fictional content for a simulated phishing message. Do not use real malicious links or credentials. There is no unsigned development bypass.

For reports with provisional scores 40–69 or 70–100, MailShield reuses or creates the user labels **MailShield - Medium Risk** and **MailShield - High Risk**, stores their Gmail IDs, and applies only the correct one to the individual message. Low-risk and corrected “Not a threat” messages have no MailShield severity label. Undoing a correction or saving a new analysis reconciles the labels again. Other Gmail labels are untouched. These are MailShield classifications, not native Gmail security warnings. If permission or a label API call fails, website reports remain available and the label status is shown separately.

To completely disable monitoring, choose **Disable automatic monitoring** for each connected mailbox. This calls Gmail `stop` where possible and turns off local processing; **Sync now** still works. For all users, also stop the scheduler, remove the push subscription or topic in Google Cloud, and clear the Phase 4 Pub/Sub environment values. Disconnecting Gmail also stops its watch and revokes its stored token when possible.

Pub/Sub is usage priced. The current [official pricing page](https://cloud.google.com/pubsub/pricing) lists the first **10 GiB of Message Delivery Basic throughput per billing account per calendar month** as free; other throughput, transfer, retention, and scheduler charges may apply. Check the pricing page and billing controls before enabling a demo project.

This phase does not include a Gmail sidebar, Outlook, email alerts, attachment-content malware scanning, quarantine, deletion, or model fine-tuning.

MailShield AI is a university email-security project. Phase 3 added real analysis for imported Gmail messages and uploaded EML files. It combines versioned deterministic checks with a server-side AI analyst, stores structured reports in PostgreSQL, and includes a separate labeled-dataset evaluation workflow.

This phase does **not** claim that a foundation model was trained or fine-tuned. The AI is specialized through a version-controlled security prompt, a small set of reviewed examples, strict structured output, deterministic evidence, and evaluation.

The fictional Phase 1 demo remains at `/demo` and never mixes with private workspace data.

## Requirements and setup

- Node.js 20.9 or newer
- PostgreSQL 15 or newer
- A Google Cloud OAuth web client for sign-in, Gmail read access, and an optional Gmail modify upgrade for labels
- A DeepSeek or OpenAI API key only if real AI analysis is desired

```powershell
npm install
Copy-Item .env.example .env.local
npm run db:migrate
npm run dev
```

Open exactly `http://127.0.0.1:3000`. `APP_URL`, `AUTH_URL`, the browser host, and Google redirect URIs must use the same host.

Generate local secrets without committing them:

```powershell
npx auth secret
node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"
```

Use the second value for `TOKEN_ENCRYPTION_KEY`. Use a separate random value for `CLEANUP_SECRET`.

## Google Cloud setup

1. Enable the Gmail API.
2. Configure an External OAuth consent screen in Testing for a university demo and add each account under Test users.
3. Declare `openid`, `email`, `profile`, `https://www.googleapis.com/auth/gmail.readonly`, and `https://www.googleapis.com/auth/gmail.modify`. The app requests modify only during the explicit upgrade.
4. Create a Web application OAuth client.
5. Add these exact redirect URIs:

   ```text
   http://127.0.0.1:3000/api/auth/callback/google
   http://127.0.0.1:3000/api/gmail/callback
   ```

Google sign-in establishes the MailShield account. Gmail access is a separate consent flow. Read-only access supports scanning and website reports. A later explicit upgrade requests Gmail modify permission for labels. When monitoring is enabled and the scheduler and Pub/Sub path are configured, work can continue while the site is closed.

## AI configuration

MailShield supports DeepSeek and OpenAI through the maintained `openai` JavaScript SDK and the providers' Responses APIs. Strict JSON Schema output is validated again with Zod before storage. API keys are never sent to the browser, written to PostgreSQL, included in application logs, or returned in user-facing errors.

For DeepSeek, add these values to `.env.local`:

```dotenv
AI_PROVIDER="deepseek"
DEEPSEEK_API_KEY="your-server-side-key"
DEEPSEEK_BASE_URL="https://api.deepseek.com"
DEEPSEEK_MODEL="deepseek-flash"
DEEPSEEK_INPUT_USD_PER_MILLION="0.30"
DEEPSEEK_OUTPUT_USD_PER_MILLION="1.20"
```

Do not paste the key into source code, Git, or chat. Restart `npm run dev` after changing `.env.local`.

DeepSeek's current official documentation lists `https://api.deepseek.com` as the OpenAI-compatible base URL, supports Responses API JSON Schema output, and lists `deepseek-flash` as the latest Flash model. As checked on 28 September 2026, peak cache-miss input/output prices are $0.30/$1.20 per million tokens; off-peak pricing and cache-hit input pricing are lower. MailShield defaults to the conservative peak cache-miss estimate because a report's aggregate input count does not distinguish every billed category. Confirm current pricing before a demonstration:

- [DeepSeek Responses API](https://api-docs.deepseek.com/api/create-response/)
- [DeepSeek models and pricing](https://api-docs.deepseek.com/quick_start/pricing/)

OpenAI remains available as an alternative:

```dotenv
AI_PROVIDER="openai"
OPENAI_API_KEY="your-server-side-key"
OPENAI_MODEL="gpt-6-luna"
OPENAI_INPUT_USD_PER_MILLION="0.10"
OPENAI_OUTPUT_USD_PER_MILLION="0.50"
```

The model is configured rather than hardcoded. For the OpenAI example, the following references were checked on 28 September 2026:

- [GPT-6 Luna model documentation](https://developers.openai.com/api/docs/models/gpt-6-luna)
- [Structured Outputs documentation](https://developers.openai.com/api/docs/guides/structured-outputs)
- [OpenAI API pricing](https://platform.openai.com/pricing)

At DeepSeek Flash peak cache-miss rates, an illustrative 4,000 input tokens and 800 output tokens is approximately $0.00216. Actual input size, output size, caching, time of day, processing mode, regional pricing, and future price changes affect cost. MailShield stores provider-reported token usage when available; its displayed cost is only an estimate.

The zero-cost alternative is deterministic-only inspection with AI disabled. A future provider adapter could target a locally hosted open-weight model, but no local-model integration is included or claimed in Phase 3.

To stop all AI calls immediately, remove or blank the selected provider's API key, restart the server, and optionally disable analysis in the workspace. The rest of the site, deterministic checks, Gmail import, and EML parsing continue working.

## Privacy and consent

AI analysis is disabled per user by default. The user must enable the workspace setting before any private message can be sent to the configured AI provider.

For each automatically analyzed message, MailShield may send:

- sender, reply-to, subject, and up to 24,000 characters of server-normalized plain text;
- extracted URLs and selected unverified headers;
- attachment filename, MIME type, and size metadata;
- deterministic findings.

It does not send account tokens, sessions, database IDs, unrelated messages, raw HTML, the original EML file, or attachment bodies. The API request uses `store: false`. After consent is enabled, newly imported Gmail and EML messages are analyzed automatically. Users can reanalyze one message, delete a stored report, delete an uploaded EML record, disable future analysis, or delete all stored data.

Emails and their dependent reports use the existing 30-day retention timestamp. Expired email is hidden immediately. Physical cleanup runs automatically: `vercel.json` schedules a daily `GET /api/cleanup` (Vercel Cron sends `Authorization: Bearer $CRON_SECRET`), and the 15-minute `/api/gmail/maintenance` job also runs it. A manual `POST /api/cleanup` with `CLEANUP_SECRET` still works.

## Analysis pipeline

1. Authorize the user and load only their unexpired stored email.
2. Normalize the email and cap the body sent to the provider.
3. Extract URL hosts, IP addresses, authentication evidence, and attachment metadata.
4. Run versioned deterministic checks.
5. Send only the selected normalized evidence to the configured model after consent and budget checks.
6. Require strict structured output and retry invalid/provider failures at most once.
7. Combine the AI score and deterministic contribution with one versioned formula.
8. Store a new immutable report version, evidence, findings, usage, and any medium/high notification in one transaction.
9. Mark the email `COMPLETED`, `NEEDS_REVIEW`, or `FAILED`.

Statuses include `NOT_ANALYZED`, `QUEUED`, `ANALYZING`, `COMPLETED`, `FAILED`, and `NEEDS_REVIEW`. A database status transition prevents duplicate concurrent analysis. A completed email is analyzed once unless the user explicitly chooses reanalysis, which creates a new report version rather than overwriting history.

Automatic analysis processes pending messages with bounded concurrency after imports, uploads, consent changes, and workspace visits. The per-user daily limit defaults to 50 and is configurable from 1–50. There are no paid overages; work runs within the triggering Vercel request lifecycle rather than a permanent worker.

## Deterministic checks

Version `checks-1.1.0` (Phase 7b; rules and weights in [`docs/risk-engine.md`](docs/risk-engine.md#changes-in-risk-150-with-checks-110-and-basic-110)) implements:

- missing or malformed sender;
- display-name email versus actual sender mismatch;
- sender and reply-to domain mismatch;
- urgency, credential, payment, gift-card, invoice, wire-transfer, and bank-detail language, in English, Arabic, and mixed Arabic-English;
- payment-account redirection, payroll diversion, gift-card and card-data requests, and money requests under pressure or secrecy (business email compromise);
- sender and Reply-To domains imitating the recipient's domain or the displayed brand, and reply subjects without thread headers;
- OAuth consent links requesting mailbox access for an outside application, and links that download archives or programs;
- URL hostname extraction, numeric-IP URLs, maintained local shortener list, punycode, and common look-alike patterns;
- visible-link destination mismatch when HTML anchor metadata is available;
- unusual, double, executable, and script attachment extensions, disk images, and HTML attachments;
- SPF, DKIM, and DMARC values parsed from Authentication-Results.

Authentication headers are shown as unverified message-header evidence. MailShield does not independently validate DNS or the header chain. URLs are never visited. Attachment bodies are never opened, executed, retained, or malware-scanned; since the Playbook data-capture phase their SHA-256/MD5 digests are computed in memory (see below).

## Structured report and scoring

Reports distinguish observed evidence, deterministic findings, AI interpretation, suspicious locations, possible attack method, recommended actions, limitations, and user corrections. Technical details retain model, prompt, checks, scoring versions, timestamp, truncation, and token usage.

The provisional severity thresholds remain:

- Low: 0–39
- Medium: 40–69
- High: 70–100

Scoring version `hybrid-1.0.0` assigns deterministic findings 4/9/16 points for low/medium/high, capped at 40. The displayed score is `round(AI score × 0.75 + deterministic contribution)`, capped to 0–100. This is an estimated risk indicator, not a verified probability. A low score never certifies safety.

“Mark as not a threat” creates a reversible user correction. It does not overwrite the original report and does not imply model retraining.

## EML upload

- Accepts `.eml` only, maximum 5 MB.
- Validates message structure instead of trusting the filename or browser MIME type.
- Limits MIME nesting and aggregate headers.
- Parses common multipart email, prefers text, and converts HTML-only messages to plain text.
- Extracts headers, URLs/link text, and attachment metadata.
- Hashes the original bytes with SHA-256 to deduplicate per user.
- Stores the original uploaded file only encrypted (see "Playbook Phase 1: data capture") until the email's 30-day retention timestamp, then deletes it.
- Never renders raw HTML, loads remote images, executes embedded content, or makes extracted URLs clickable.

MSG is not supported in Phase 3.

## Evaluation workflow

`evaluation/sample-dataset.json` is an original synthetic CC0 sample. It records item ID, content, sender fields, expected class, source, license, split, and sanitization notes. Private or copyrighted email must not be added without documented permission. Prompt examples and the held-out `test` split are separate.

Run the free deterministic baseline:

```powershell
npm run evaluate
```

Run a small live-model evaluation only when explicitly intended:

```powershell
$env:LIVE_EVAL="true"
npm run evaluate
```

This requires the selected provider's API key/model settings and spends API credits. Evaluation cases, runs, results, model/prompt/scoring/dataset versions, duration, failures, and optional human-review fields are stored separately from private user reports.

Compare two stored runs:

```powershell
npm run evaluate -- --compare RUN_ID_1 RUN_ID_2
```

The workflow reports a confusion matrix, precision, recall, F1, false-positive rate, false-negative count, category results, average time, and invalid/failed analyses. Precision measures how often flagged examples are truly threats; recall measures how many expected threats were found; F1 balances precision and recall. False positives are legitimate examples incorrectly flagged, while false negatives are expected threats missed.

The bundled sample is intentionally tiny and cannot support a production-grade accuracy claim. Evaluation should grow with representative, legally usable, human-reviewed data. OpenAI also recommends task-specific, continuously iterated evaluations rather than subjective “looks good” testing: [evaluation best practices](https://developers.openai.com/api/docs/guides/evaluation-best-practices).

## Verification

```powershell
npm run typecheck
npm test
npm run evaluate
npm run build
npm run format:check
```

Automated tests mock or bypass the AI provider and never spend API credits. Live analysis is tested only when a key and explicit live configuration are present.

## Roadmap and phase boundaries

| Phase               | Scope                                                                                                                                                                                                    | Status                                                                                        |
| ------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| Phases 1–4          | Fictional demo, private accounts, PostgreSQL, manual and monitored Gmail sync, EML upload, deterministic checks, consent-gated AI analysis, versioned reports, notifications, usage controls, evaluation | Completed                                                                                     |
| Playbook Phases 1–4 | Data capture, workflow orchestration, AI Playbook Agent, external security integrations                                                                                                                  | Completed                                                                                     |
| Phase 5             | Risk Engine                                                                                                                                                                                              | Completed (PR #5)                                                                             |
| Phase 6             | Investigation interface                                                                                                                                                                                  | Completed (PR #6)                                                                             |
| Phase 6.1           | Privacy-first two-tier analysis (metadata-only Basic Analysis, user-started Deep Check)                                                                                                                  | Completed (PR #7)                                                                             |
| Phase 6.2           | Automatic Gmail monitoring                                                                                                                                                                               | Completed (PR #8)                                                                             |
| Phase 6.3           | Gmail security labels and two-tier interface                                                                                                                                                             | Completed (PR #9)                                                                             |
| Phase 6.4           | Performance and cost optimization ([report](docs/performance-phase6.4.md))                                                                                                                               | **Completed** (PR #10). Accepted with the 20–35 s latency target not achieved; see the report |
| Phase 7             | Not started                                                                                                                                                                                              | Not started                                                                                   |

Deployment prerequisites still open: the real Google OAuth permission test and the live Google Cloud integration test.

Deliberately absent: Gmail extension/sidebar, Outlook integration, Resend alerts, attachment-content malware scanning, and model fine-tuning.
