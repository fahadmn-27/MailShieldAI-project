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

## Existing plain-text bodies (migration and retention)

Emails imported before Phase 6.1 still hold their body in plain text in `StoredEmail.plainTextBody`. The Phase 6.1 migration is additive only: it does not change, move, or delete any existing row.

- **Without any action:** these rows are no longer read by automatic analysis, and they are deleted by the existing 30-day retention. Every legacy row is gone at most 30 days after its import.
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
