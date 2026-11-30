# Two-tier analysis (Phase 6.1)

MailShield analyzes email in two tiers.

| Tier               | When                                                  | Reads                                                                            | Sends out                                                                                                                  | AI                   |
| ------------------ | ----------------------------------------------------- | -------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- | -------------------- |
| **Basic Analysis** | Automatically, for every new Gmail message and upload | Sender, Reply-To, Return-Path, To/Cc, subject, dates, and selected headers       | With lookup consent only: the sender IP (AbuseIPDB, IPinfo), sender and Reply-To domains (VirusTotal), and SPF DNS queries | No                   |
| **Deep Check**     | Only when the user starts it for one email            | Body, links, attachments (hashes and, with consent, files), and the full headers | As before Phase 6.1, under the existing consent controls                                                                   | Yes, with AI consent |

Basic Analysis never escalates to a Deep Check, whatever its score. Its result is preliminary (HIGH_RISK, SUSPICIOUS, LOW_RISK, or INCONCLUSIVE) and never says an email is safe.

## Where metadata-only is enforced

| Layer                    | Mechanism                                                                                                                                                                                                                          | Code                                                         |
| ------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------ |
| Gmail access             | Automatic code uses only the metadata client: `format=metadata`, an allowed-header list, and a field mask without snippet, parts, or body. The response is sanitized again. Label writes may only add or remove MailShield labels. | `lib/gmail/metadata-core.ts`, `lib/gmail/metadata-client.ts` |
| Content access           | Full and raw Gmail reads exist only in the content client, which requires a Deep Check of the same email.                                                                                                                          | `lib/gmail/content-client.ts`                                |
| Deep Check authorization | A `DeepCheckAuthorization` record (owner, email, consent, 24-hour expiry, revocable) is created only by a signed-in, same-origin request. Every content read, content fetch, AI call, and Playbook stage re-checks it.             | `lib/deep-check/authorization.ts`                            |
| Execution tier           | Automatic work runs as `BASIC`: content reads, content fetches, AI calls, and creating a Deep Check throw.                                                                                                                         | `lib/tier-context.ts`                                        |
| Storage                  | New bodies and links are stored only encrypted (`EmailContent`, AES-256-GCM, bound to owner and email). Automatic sync writes no content. Broad queries omit the legacy content columns.                                           | `lib/email-content.ts`, `lib/email-content-core.ts`          |
| Code structure           | ESLint forbids automatic modules from importing content or AI modules. A test walks the whole import graph of every automatic entry point.                                                                                         | `eslint.config.mjs`, `tests/tier-boundary.test.ts`           |
| End-to-end proof         | A fake Gmail server over-answers with a canary in the snippet, parts, body, and an extra header. The automatic push path makes no content request and no AI call, creates no Deep Check, and stores the canary nowhere.            | `tests/db/phase61-metadata-only.db.test.ts`                  |

Google-enforced restrictions are not assumed. MailShield currently holds one Gmail token (`gmail.readonly`, plus `gmail.modify` after the label upgrade), which Google allows to read full content; every restriction above is enforced by MailShield. Whether Google can add a second, enforced layer is what `docs/oauth-permission-test.md` determines.

## Exposure review (Phase 6.1)

| Area                      | Finding                                                                                                                      | Status                                                                                                 |
| ------------------------- | ---------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| Gmail sync                | Three automatic paths fetched `format=full` and stored the body in plain text.                                               | Fixed: metadata only; no body, links, or attachments stored.                                           |
| AI submission             | Push, recovery, page load, import, upload, and consent change sent bodies to the AI provider automatically.                  | Fixed: the Behavioral AI runs only in a Deep Check; bulk analysis is metadata-only.                    |
| Home page                 | Every page load started automatic AI analysis.                                                                               | Fixed: removed.                                                                                        |
| Raw messages              | Gmail raw fetch was reachable from any caller.                                                                               | Fixed: Deep Check only.                                                                                |
| Stored agent output       | Stage output kept the agent's turn text (up to 1,500 characters per turn) and tool arguments, which can quote email content. | Fixed: only turn numbers, tool names, and outcomes are stored. The browser view already excluded them. |
| Similar-message search    | Searched other emails' plain-text links with `ILIKE`.                                                                        | Fixed: compares keyed hashes of link hostnames; no other email's content is read.                      |
| EML uploads               | Body stored in plain text next to the encrypted original.                                                                    | Fixed: body stored only encrypted.                                                                     |
| Logs                      | `console.error` calls log only codes and IDs.                                                                                | No change needed.                                                                                      |
| Threat-intelligence cache | Keys are SHA-256 hashes; values are service verdicts and counts.                                                             | No change needed.                                                                                      |
| API responses             | The workspace serializes metadata only; run details are sanitized (Phase 6); risk results go to the owner only.              | No change needed.                                                                                      |
| Notifications             | The AI notification includes the subject and part of the AI overview. It is now created only by a Deep Check.                | Accepted: owner-only, created only after a user-started check.                                         |
| Content-derived evidence  | `AnalysisEvidence`, `PlaybookEvidence`, and `RiskAssessment` can hold short quotes.                                          | Accepted: created only by a Deep Check, owner-only, deleted with the email.                            |
| Agent verdict rationale   | Short explanation shown in the report.                                                                                       | Accepted: part of the Deep Check report.                                                               |

## Deep Check authorization rules (final review)

- **Bound to one user, one email, and one request.** The record stores the owner, the email, the consent flags, and a scope: `FULL` (Run Deep Check: Behavioral AI and Playbook), `BEHAVIORAL_ONLY` (Analyze button), or `PLAYBOOK_ONLY` (Start investigation).
- **Single use.** It runs the Behavioral AI at most once (`behavioralUsedAt`) and starts at most one Playbook run (unique `PlaybookRun.deepCheckAuthorizationId`). Asking again while that run is active returns the same run; after it ends, a new user request is needed (`DEEP_CHECK_AUTHORIZATION_USED`).
- **Never automatic.** Automatic work (`BASIC` tier) cannot create one (`DEEP_CHECK_REQUIRES_USER`), and no automatic module can import the Deep Check code (import-graph test).
- **Expiry (24 hours) and revocation take effect immediately.** The record is re-read from the database before every Gmail content fetch, every content read, every raw-message read, the Behavioral AI call, every agent model call, and every Playbook stage, including stages resumed by the maintenance worker. The run then stops with `DEEP_CHECK_AUTHORIZATION_REQUIRED`. Content already fetched stays encrypted under the normal retention and can still be shown to its owner, but it is not analyzed or sent anywhere again.

## Reported versus verified authentication

Basic Analysis stores both, separately, in `authentication`:

| Method | Reported (receiving server's `Authentication-Results`) | Independently verified in Basic Analysis                                      |
| ------ | ------------------------------------------------------ | ----------------------------------------------------------------------------- |
| SPF    | Yes                                                    | Yes, with lookup consent: re-evaluated from the connecting IP and Return-Path |
| DKIM   | Yes                                                    | **No.** DKIM signs the body, which Basic Analysis never reads.                |
| DMARC  | Yes                                                    | **No.** DMARC depends on DKIM.                                                |

`reportedBy` is `mx.google.com` only when the topmost header was written by Google's receiving server; otherwise it is "unverified header". In scoring, reported results use the low `REPORTED` weights and verified SPF the `VERIFIED` ones. Full DKIM and DMARC verification happens only in a Deep Check, where the Playbook verifies the original message.

## Keeping Basic and Deep Check results apart

| Where              | Basic Analysis                                                  | Deep Check                                                                                 |
| ------------------ | --------------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| Storage            | `BasicAssessment` (`tier: BASIC_METADATA`, `preliminary: true`) | `AnalysisReport`, `PlaybookRun`, `EmailContent`                                            |
| Risk assessment    | `coverage: METADATA_ONLY`                                       | `coverage: CONTENT_ANALYZED`                                                               |
| API responses      | Basic result and risk carry the fields above                    | Run view (Phase 6), risk with `CONTENT_ANALYZED`                                           |
| Gmail labels (6.3) | MailShield / Low Risk, Suspicious, High Risk, Inconclusive      | Same severity labels plus **MailShield / Deep Checked**; Malicious only after a Deep Check |

## Canary coverage

| Area                        | Test                                                                                                          |
| --------------------------- | ------------------------------------------------------------------------------------------------------------- |
| Database records and caches | Every text and JSON column of every table is scanned (cache included)                                         |
| Application logs            | All `console` output is captured during automatic work                                                        |
| API responses               | Maintenance route response; data behind the risk and run endpoints                                            |
| Outbound requests           | Global `fetch` (AI providers, threat intelligence) is recorded; Gmail requests are checked by the fake server |
| Background jobs             | The maintenance route runs end to end                                                                         |
| Automatic sync and recovery | Push sync, and expired-history recovery (404)                                                                 |
| Home page                   | Import graph of `app/page.tsx` cannot reach content or AI modules                                             |
| Legacy plain-text rows      | Seeded with the canary; automatic work derives nothing from them                                              |
| Indirect helpers            | Static scan of every module reachable from automatic code                                                     |

The home page is checked statically because rendering it needs a signed-in session.

## Deployment prerequisite: Google permission test

**Unresolved.** Google-enforced content isolation has not been verified. Until the team runs `docs/oauth-permission-test.md` with a real test account and the results are reviewed, MailShield must be described as enforcing metadata-only access **in its own code**, not through Google permissions. The test is a prerequisite for any deployment of Phase 6.1 and later.

## Existing plain-text bodies (migration and retention)

Emails imported before Phase 6.1 still hold their body in plain text in `StoredEmail.plainTextBody`. The Phase 6.1 migration is additive only: it does not change, move, or delete any existing row.

- **Without any action:** these rows are no longer read by automatic analysis, and they are deleted by the existing 30-day retention. Every legacy row is gone at most 30 days after its import.
- **Excluded from automatic processing:** Basic Analysis selects only metadata columns, broad queries omit the content columns, and the Risk Engine uses content only inside a Deep Check. A test seeds a legacy row with a canary and confirms automatic work derives nothing from it.
- **Optional, needs your approval:** `scripts/encrypt-legacy-content.ts` moves each legacy body into the encrypted table and clears the plain-text columns, one email per transaction. Run without flags it is a dry run that prints only counts and expiry dates. It changes data only with `--apply --confirm=ENCRYPT_LEGACY_CONTENT`. It was not run against any production database.
- **Optional, needs your approval:** deleting legacy content early (for example with the existing "delete stored emails" control) is also possible but removes the user's reports with it.

## Who can see what

| Party                                                  | Basic Analysis                                 | Deep Check                                                                                                  |
| ------------------------------------------------------ | ---------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| Developers with production secrets and database access | Metadata in plain text; tokens decryptable     | Content decryptable with `TOKEN_ENCRYPTION_KEY` (limited by access control and audit, not by cryptography)  |
| Database administrators without the key                | Metadata in plain text                         | Ciphertext only (legacy rows stay plain text until they expire or are migrated)                             |
| AI providers                                           | Nothing                                        | Body (up to 24,000 characters), links, headers, attachment names, and agent tool results                    |
| Threat-intelligence services                           | With consent: one IP or one domain per lookup  | With consent: hashes, IPs, URL hashes; full URLs (urlscan.io, per-check consent); files (sandbox, inactive) |
| DNS resolver (system or DNS-over-HTTPS if configured)  | Sender domain names (SPF), with lookup consent | Sender domain names (SPF, DKIM, DMARC)                                                                      |

## What changed for existing features

- The email page's Analyze and Reanalyze buttons, and the investigation panel's Start button, now create a Deep Check authorization for that email first.
- A Playbook run started before Phase 6.1 has no authorization. If it is still active, the worker stops it with `DEEP_CHECK_AUTHORIZATION_REQUIRED` instead of reading content; start a new Deep Check.
- Resuming a failed run works while its authorization is valid (24 hours); after that, start a new Deep Check.
- Enabling Gmail monitoring no longer requires AI consent, because automatic analysis makes no AI calls.
- The Risk Engine is `risk-1.2.0`: it adds a `domain` reputation family (cap 0.6) used by Basic Analysis. A flagged domain is never treated as confirmed malicious. Results without domain evidence are unchanged.

## Gmail security labels (Phase 6.3)

Code: `lib/gmail/label-core.ts` (pure mapping and plan) and `lib/gmail/labels.ts` (Gmail calls, locking, statuses).

| Decision                                              | Severity label                                  | Deep Checked |
| ----------------------------------------------------- | ----------------------------------------------- | ------------ |
| Basic HIGH_RISK / SUSPICIOUS / LOW_RISK               | High Risk / Suspicious / Low Risk (preliminary) | no           |
| Basic INCONCLUSIVE                                    | Inconclusive                                    | no           |
| Deep Check MALICIOUS with qualifying evidence (below) | Malicious                                       | yes          |
| Deep Check MALICIOUS without qualifying evidence      | High Risk                                       | yes          |
| Deep Check SUSPICIOUS / INCONCLUSIVE                  | Suspicious / Inconclusive                       | yes          |
| Deep Check BENIGN or SPAM_BULK                        | Low Risk (never "safe")                         | yes          |
| User marked "not a threat"                            | none                                            | kept         |

- **Consent and permission:** labels apply only when `GmailConnection.labelsEnabled` is true, the connection has the `gmail.modify` scope, and it is connected. Without consent nothing is labelled (`DISABLED`); without the scope the status is `PERMISSION_REQUIRED`. Google's modify scope also allows reading mail; restricting it to labels is enforced by MailShield's code (`modifyMailShieldLabels` rejects any non-MailShield label ID), not by Google.
- **No content:** label syncing reads the current label IDs with `format=minimal` and a `labelIds` field mask and calls `messages.modify`. It never requests metadata headers, snippets, bodies, or attachments, and it runs inside the Basic tier, where content readers refuse to run.
- **Malicious policy (`qualifiesForMaliciousLabel`):** evidence qualifies when it is `CONFIRMED_MALICIOUS` and independently verified, by a live external service (tier `EXTERNAL`) or a reliable local verification mechanism (`VERIFIED`, `LOCAL_ANALYSIS`). The source being local is not a reason to exclude it. It never qualifies when mocked or simulated: the Risk service marks as simulated any evidence flagged simulated, from a `mock.*` source, or from a run that used simulated tools. Header-reported results (`REPORTED`) and heuristic rule matches (`RULE`) never qualify. Today only external reputation results reach `CONFIRMED_MALICIOUS`; local mechanisms currently stop at `SUSPICIOUS`, so the policy is ready for them without changing the engine.
- **Stale results and concurrency:** every sync recomputes the desired labels from the latest stored Basic Analysis and completed Deep Check inside a per-email lock (5 minutes, longer than the worst-case Gmail work; Gmail requests time out after 30 s). Every writer of a newer assessment bumps `StoredEmail.gmailLabelGeneration` (`LABEL_PENDING_UPDATE`). Immediately before the Gmail write, the sync re-checks the lock, the generation, the connection status, label consent, and the modify scope; if the generation changed it recomputes (up to 3 passes, then leaves the email `PENDING` for the next sync). The `APPLIED` status is written only if the generation is unchanged, so a sync of an older decision can never mark a newer one as applied. A Deep Check always takes precedence, so a late Basic retry cannot downgrade it. The applied keys and basis are stored in `StoredEmail.gmailLabelKeys` and `gmailLabelBasis` and always reflect what was last written to Gmail.
- **Opt-out and disconnect:** turning labels off, disconnecting, or losing the modify permission stops label syncs at the next check, including the check right before each Gmail write; queued updates (pending, failed, retries, maintenance) then make no Gmail call. The only write that can still complete is a single `messages.modify` request already sent to Google at that moment. Disconnecting also ends label consent (`labelsEnabled = false`) and clears the cached label IDs, so reconnecting asks again. Removal ("Remove MailShield labels") takes the same per-email lock and stops if labels are turned back on.
- **Idempotency:** the plan adds only missing and removes only outdated MailShield labels; repeating a sync makes no Gmail call. Duplicate notifications and retries converge on the same labels.
- **Failures:** labels are created on first use (falling back to no colour if Gmail rejects the palette, and re-created if the user deleted them). 401 or `invalid_grant` → `RECONNECT_REQUIRED`; 403 → `PERMISSION_REQUIRED`; a deleted message → `MESSAGE_GONE`; 429, 5xx, and other errors are marked `FAILED` and retried on the next push or maintenance run, up to `LABEL_MAX_RETRIES` attempts; a new assessment resets the count.
- **Unrelated labels:** user labels and system labels (INBOX, UNREAD, …) are never added or removed. `modifyMailShieldLabels` throws `LABEL_NOT_MAILSHIELD` for any ID outside the plan's allowed set: the six MailShield label IDs and labels named like earlier MailShield versions ("MailShield - Medium Risk", "MailShield - High Risk"), which are removed when replaced.

### Consent enforcement (backend)

Every consent is enforced on the server; the settings page only changes the stored value.

| Consent                    | Stored in                                                          | Enforced in                                                                                                                                            |
| -------------------------- | ------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Automatic Gmail monitoring | `GmailConnection.monitoringEnabled`                                | Pub/Sub push handler, mailbox sync, maintenance (only monitored connections)                                                                           |
| Sender reputation lookups  | `User.threatIntelLookupsEnabled`                                   | Basic Analysis (read per analysis); Playbook live backend, re-read before every stage (a withdrawal applies from the next stage)                       |
| Gmail security labels      | `GmailConnection.labelsEnabled` + scope                            | Every label sync, re-checked before each Gmail write; pending-label queue; removal                                                                     |
| AI processing              | `User.analysisEnabled`                                             | Behavioral AI (`analyze.ts`, Deep Check service); agent engine choice; re-read before every Playbook stage (a withdrawal fails the run, no model call) |
| Sensitive external scans   | Deep Check authorization (`allowUrlSubmission`, `allowFileUpload`) | Live backend and agent toolbox, per run; ANY.RUN stays inactive                                                                                        |
