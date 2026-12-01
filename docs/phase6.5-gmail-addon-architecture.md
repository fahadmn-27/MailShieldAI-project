# Phase 6.5 proposal: Gmail Add-on and least-privilege architecture

Status: **architecture review and plan for approval. Nothing is implemented.** Date: 2026-12-01.

**Sources.** Every Google fact below was read on 2026-12-01 from Google's official pages. They are listed in section 14 and cited as [S1]…[S14]. Each one is marked as:

- **Documented**: stated by Google;
- **Inferred**: follows from documented facts;
- **Unverified**: not documented; needs the proof of concept in section 13.

## 1. Summary

The proposal is feasible. The narrow add-on scope is the lowest-risk way to give Deep Check access to a Gmail message, but **four facts change the plan**:

1. **`gmail.metadata` is a restricted scope**, the same tier as `gmail.readonly` and `gmail.modify` [S2]. Keeping automatic metadata monitoring therefore keeps the restricted-scope verification and the **annual third-party CASA security assessment** for any public release [S10]. Removing `gmail.readonly` and `gmail.modify` narrows access, but it does **not** remove that burden.
2. **`gmail.addons.current.message.action` is non-sensitive** [S2]: "Grants access to the open message's content upon user interaction" [S1]. On its own it would need only basic OAuth verification.
3. **Raw MIME access under that scope is not documented.**
   - Google documents calling `users.messages.get` with a per-message token [S4]. Its example uses `format=metadata`, and the REST reference does not list the add-on scopes for `messages.get` or `attachments.get` [S7].
   - Headers, independent DKIM/SPF/DMARC verification and attachment analysis all need the raw message.
   - Whether `format=raw` (or Apps Script's `getRawContent()`) works with `gmail.addons.current.message.action` is the **central proof-of-concept question**.
4. **Add-on executions are limited to 30 seconds** [S6, S8]. The measured Deep Check takes 81–94 s to a verdict, so it must run **asynchronously**:
   - the add-on fetches the message and starts the investigation within the user's click;
   - the result appears when the user refreshes the card or opens the MailShield report.

**Current state (our code).** The website today requests `gmail.readonly`, plus `gmail.modify` for labels, with `include_granted_scopes: true` (`lib/gmail/oauth.ts`). `gmail.metadata` is never requested: metadata-only access is enforced by MailShield's code alone. Moving to `gmail.metadata` is therefore a scope **migration** that needs explicit revocation of existing grants (section 9).

**Recommendation:**

- Approve **Phase 6.5** with an HTTP-runtime add-on hosted by the existing Next.js backend.
- Start with a $0 proof of concept that answers the unverified questions (section 13) before any implementation.
- Decide separately whether to keep automatic monitoring with `gmail.metadata` (restricted, annual CASA) or move Basic Analysis into the add-on (section 2).

## 2. Scopes and verification

| Scope                                   | Google classification [S2]                                               | Used for                                                            | Keep?                                              |
| --------------------------------------- | ------------------------------------------------------------------------ | ------------------------------------------------------------------- | -------------------------------------------------- |
| `openid email profile`                  | non-sensitive                                                            | Website sign-in (`auth.ts`)                                         | Yes                                                |
| `gmail.metadata`                        | **restricted**                                                           | Automatic monitoring and Basic Analysis                             | Your decision (options below)                      |
| `gmail.readonly`                        | restricted                                                               | Today: web connection and website Gmail Deep Check                  | **Remove**                                         |
| `gmail.modify`                          | restricted                                                               | Today: MailShield labels                                            | **Remove** (labels removed)                        |
| `gmail.addons.execute`                  | not on the Gmail scope page; used in Google's HTTP add-on manifests [S4] | Required to run a Gmail add-on                                      | Yes (add-on)                                       |
| `gmail.addons.current.message.action`   | **non-sensitive**                                                        | Deep Check of the open message after a click                        | Yes (add-on)                                       |
| `gmail.addons.current.message.metadata` | sensitive                                                                | Open message's metadata without content                             | Only if the add-on shows metadata before any click |
| `gmail.addons.current.message.readonly` | sensitive                                                                | Open message _and the whole thread_                                 | No (broader than needed)                           |
| `userinfo.email`                        | non-sensitive                                                            | Puts the user ID token in add-on requests, for account linking [S4] | Yes (add-on)                                       |
| `script.external_request`               | —                                                                        | Apps Script only (UrlFetch) [S1]                                    | Only for the Apps Script variant                   |

**Documented facts:**

- With `gmail.metadata`, the Gmail API refuses `format=full` and `format=raw` [S7, Format]. This documents content isolation for a metadata-only token; the planned Gmail permission test can confirm it.
- `users.watch`, `users.stop`, `history.list`, `getProfile`, `messages.list` and `labels.list` all accept `gmail.metadata` [S7]. Monitoring therefore works without `gmail.readonly`.
- Applying labels to messages (`messages.modify`, `batchModify`) requires `gmail.modify` (or `mail.google.com`) [S7]. The non-sensitive `gmail.labels` scope can create labels but cannot apply them. **Removing `gmail.modify` removes Gmail labels entirely.**

**Verification by option** [S9, S10, S11, S12]:

| Option                                       | Website scopes                                                                                                 | Add-on scopes                                         | Public release needs                                                                                                                    |
| -------------------------------------------- | -------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| **A. Proposal as written**                   | sign-in + `gmail.metadata`                                                                                     | execute + current.message.action + userinfo.email     | Restricted-scope verification ("can potentially take several weeks") and a **CASA assessment every 12 months**, plus Marketplace review |
| **B. Add-on only** (no automatic monitoring) | sign-in only                                                                                                   | as A, with Basic Analysis run on demand in the add-on | Basic OAuth verification (brand, 2–3 business days) plus Marketplace review ("several days"); **no CASA**                               |
| **C. Staged (recommended)**                  | Phase 6.5 ships B; monitoring with `gmail.metadata` returns once verification and CASA are approved and funded | as A                                                  | B now; A later                                                                                                                          |

**Exceptions:** apps in **Testing** with listed test users, internal-only apps and personal-use apps need no verification [S10], so the proof of concept and staging can run unverified.

## 3. Apps Script versus HTTP runtime

| Aspect                          | Apps Script add-on                                                                                                                        | HTTP add-on (recommended)                                                                                                      |
| ------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| Where the code runs             | Google's Apps Script, a separate project and language                                                                                     | Our Next.js backend: one codebase, TypeScript, existing tests and boundaries                                                   |
| Current-message access          | `GmailApp.setCurrentMessageAccessToken(e.gmail.accessToken)` and `getMessageById` [S1, S13]                                               | `messages.get` with `Authorization: Bearer <userOAuthToken>` and `X-Goog-Gmail-Access-Token: <gmail.accessToken>` [S4]         |
| Raw MIME                        | `getRawContent()`; its reference lists only `mail.google.com` generically [S13] → **Unverified**                                          | `format=raw` → **Unverified**                                                                                                  |
| Moving the email to our backend | The script must POST it with UrlFetch (50 MB limit [S8]); our Vercel functions cap request bodies far lower, so large messages would fail | Our server fetches it from Gmail directly; the content never passes through Apps Script                                        |
| Authenticating to our backend   | `ScriptApp.getIdentityToken()` or a secret in the script                                                                                  | Google signs every request with `systemIdToken` (verify audience = endpoint URL and email = the add-on's service account) [S4] |
| User identity                   | `Session`/userinfo inside the script                                                                                                      | `userIdToken` (JWT with `sub` and email) when `userinfo.email` is granted [S4]                                                 |
| Time limit                      | 30 s per execution, documented [S6, S8]                                                                                                   | Not stated for HTTP; **assume 30 s** and measure in the proof of concept                                                       |
| Hosting and cost                | Free, no hosting                                                                                                                          | Our existing HTTPS backend (Google must reach it, so it needs staging or production)                                           |
| Granular consent                | Standard                                                                                                                                  | Must support granular permissions: read `authorizedScopes` and return `requesting_google_scopes` when a scope is missing [S4]  |

**Recommendation: HTTP runtime.**

- It reuses the four engines, the database, encryption, authorization and tests unchanged.
- The message goes straight from Gmail to our server.
- Request authenticity is cryptographic.
- Apps Script is still the cheapest way to answer the _scope_ questions in the proof of concept, because it needs no hosting.

## 4. What Deep Check needs from the message, and what the narrow scope gives

| Deep Check need (current engines)                                                 | Source today      | Add-on with `current.message.action`                                                                          | Status                            | Proof-of-concept case |
| --------------------------------------------------------------------------------- | ----------------- | ------------------------------------------------------------------------------------------------------------- | --------------------------------- | --------------------- |
| Message and thread ID                                                             | Gmail API         | `gmail.messageId`, `gmail.threadId` in the event [S5]                                                         | **Documented**                    | P1                    |
| Basic fields (from, to, subject, date)                                            | metadata          | `messages.get format=metadata` with the message token (documented with `current.message.metadata` [S4])       | Inferred for `.action`            | P2                    |
| Plain and HTML body, links                                                        | `format=full`     | `format=full`                                                                                                 | **Unverified**                    | P3                    |
| **Raw RFC 822 message** (all headers, Received chain, DKIM-Signature, body bytes) | `format=raw`      | `format=raw` / `getRawContent()`                                                                              | **Unverified (critical)**         | P4, P5                |
| Attachments: names, sizes, bytes, SHA-256 hashes, static scan                     | `attachments.get` | Not listed for add-on scopes on the REST page [S7]; the bytes are inside the raw message if P4 passes         | **Unverified**                    | P6                    |
| Independent SPF, DKIM, DMARC verification                                         | raw bytes + DNS   | Works if raw is available: DKIM needs the exact signed bytes; SPF needs the connecting IP from Received       | Depends on P4                     | P7                    |
| Other messages in the thread                                                      | not used          | Not granted by `.action` (only `.readonly` grants thread content [S1])                                        | **Documented**                    | —                     |
| Access without a click (on open)                                                  | —                 | `.action` grants content "upon user interaction" [S1]; metadata on open needs `.message.metadata` (sensitive) | Documented; exact behaviour in P8 | P8                    |
| Token reuse later (asynchronous fetch)                                            | refresh token     | Documented only as "temporary" and "short-lived" [S1]; no lifetime stated                                     | **Unverified**                    | P9                    |
| Large messages (up to Gmail's size limit)                                         | API               | Raw size limits under add-on tokens are not stated                                                            | **Unverified**                    | P10                   |
| Gmail mobile apps                                                                 | —                 | Not checked in this review                                                                                    | **Unverified**                    | P11                   |

**If raw MIME is not available** under `.action` (P4 and P5 fail), there are three options:

1. **Full payload only.** Deep Check runs on the body, links and parsed headers. It **cannot** independently re-verify DKIM, and attachment analysis depends on P6. The report must state these gaps, as it already does for missing evidence.
2. **Use `gmail.addons.current.message.readonly` (sensitive).** This needs the proof of concept to show it allows raw access. It also grants access to the whole thread, which is broader than needed.
3. **"Download original" plus EML upload.** The user downloads the message from Gmail and uploads the `.eml` on the website. This is already supported and gives full fidelity, with no Gmail scope at all.

**No capability is assumed until the proof of concept confirms it.**

## 5. Tokens and backend authentication

**Every add-on request:**

1. **Verify `systemIdToken`**: the Bearer token in `Authorization` must have audience = our exact endpoint URL, `email_verified`, and email = the add-on's service account from the Marketplace SDK [S4]. Reject anything else with 401 and no detail.
2. **Verify `userIdToken`** (audience = the add-on's client ID) to get the Google `sub` and email [S4]. Never trust IDs supplied in the request body.
3. **Check `authorizedScopes`**; if a needed scope is missing, return `requesting_google_scopes` [S4].

**Tokens:**

- `userOAuthToken` and `gmail.accessToken` are used **only in memory, within the request** that fetches the message.
- They are never stored, logged, sent to an AI provider or put in an error message. Header redaction is extended to the new header name.
- The message is fetched **synchronously within the click** (section 7); no token is reused later.

**Abuse limits:**

- Rate limit per user and per message.
- An idempotency key (`sub` + `messageId` + consent ID) prevents duplicate investigations, reusing the existing active-run lock.
- The existing per-user limit on active runs is reused.

**Storage:** the fetched content is stored exactly like today's Deep Check content: encrypted `EmailContent` with its expiry, bound to one `DeepCheckAuthorization`.

## 6. Explicit consent before any transfer

Google's Limited Use rules allow transfers only "to provide or improve your appropriate use case or user-facing features… **and only with the user's consent**". Training AI models on the data is prohibited, and the policy now requires prompt-injection protection [S14]. The add-on flow:

1. **Open the add-on.** The card shows only a description and the "Deep Check this email" button. No message data is read unless P8 shows the metadata scope is needed.
2. **Consent card.** It states exactly what happens:
   - the email (headers, body, links, attachments) is sent to MailShield;
   - analysed by the Behavioral AI (DeepSeek) and the AI Playbook Agent;
   - checked against security services only if the user's existing consents allow it (URL submission and file upload stay **off** by default);
   - stored encrypted until the expiry date.
   - Checkboxes mirror the existing consent options.
3. **"Send and analyze".** Only this click creates the `DeepCheckAuthorization` (with origin `GMAIL_ADDON`, consent text version, choices and time) and fetches the message.
4. **Cancel and Not now** send nothing.

This keeps the Phase 6.1 rule: content is read only after an explicit, per-email user authorization.

**Website text:** "To Deep Check a Gmail message, install the MailShield Gmail Add-on and open the email in Gmail. You can still Deep Check any email by uploading its .eml file here."

**Compliance items before launch:**

- The privacy policy states the Limited Use statement [S14].
- DeepSeek's API terms must confirm that API inputs are not used for training. Otherwise the Behavioral AI and the agent cannot receive Gmail-add-on data under Limited Use. This review has **not** verified DeepSeek's terms.
- Prompt-injection protection is documented (the structural untrusted-data wrapper and the detector).

## 7. Asynchronous Deep Check within the 30-second limit

| Step                                                                                                                                                         | Where                                                                                                                   | Time budget                     |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------- | ------------------------------- |
| 1. Consent click: verify tokens, fetch the message (raw or full), store it encrypted, create the authorization and investigation, start it in the background | Add-on endpoint                                                                                                         | Target < 10 s (measured in P12) |
| 2. Return the card "Deep Check started; usually about 1.5 minutes", with **Refresh** and **Open full report** buttons                                        | Add-on endpoint                                                                                                         | Immediate                       |
| 3. Behavioral AI, Indicator Engine, Playbook and Risk Engine                                                                                                 | Existing orchestrator and background driver (as for website Deep Checks; `maxDuration` 300 s, leases, resumable stages) | 81–94 s measured                |
| 4. Refresh: the card shows status, early verdict (`VERDICT_AVAILABLE`), then the unified result                                                              | Add-on endpoint, a read-only status call                                                                                | < 2 s                           |

- **No push or polling:** add-ons cannot refresh themselves, so the user taps Refresh or opens the report link.
- **No Gmail token needed after step 1:** the backend never needs Gmail access again for that investigation.

## 8. Account linking

**Identity:**

- The add-on's `userIdToken` carries the Google account's `sub` and email [S4].
- MailShield users sign in with Google (`Account.providerAccountId` = Google `sub`).
- Google `sub` values are stable per account across OAuth clients. That is **Inferred**; P13 confirms it.

**Link flow:**

1. The first add-on use by a `sub` with no link shows "Connect to MailShield".
2. It opens `/link/gmail-addon?nonce=…` in the browser. The nonce is single-use, expires in 10 minutes, is signed, and is bound to the `sub` and email.
3. The user signs in to MailShield and confirms: "Allow the Gmail Add-on for <email> to send emails you choose to this account".
4. MailShield stores `AddonLink(userId, googleSub, email, createdAt, revokedAt)`.
5. The link only succeeds if the signed-in account's Google `sub` equals the nonce's `sub`, which prevents linking someone else's mailbox.

**Unlinking:** from MailShield settings, or automatically on account deletion. An unlinked add-on can send nothing.

## 9. Removing broad scopes and stored credentials

1. **Stop requesting broad scopes.**
   - The connection flow requests only `gmail.metadata` (Option A) or no Gmail scope (Option B).
   - Set `include_granted_scopes: false`, so earlier grants are not merged back in.
   - Remove the upgrade route (`/api/gmail/upgrade`) and `GMAIL_MODIFY_SCOPE`.
   - Consider a **separate OAuth client** for Gmail monitoring, so Gmail grants never share a client with website sign-in.
2. **Clean up labels first, while `gmail.modify` still exists:**
   - Before revoking, offer "Remove MailShield labels from my Gmail" during a migration window.
   - Otherwise leave the labels and explain that the user can delete them in Gmail.
   - User labels are never touched (existing guarantee).
3. **Revoke existing grants.** For every `GmailConnection`:
   - stop the watch (`users.stop`);
   - revoke the stored refresh token at Google's revocation endpoint;
   - delete the encrypted tokens;
   - set the status to `RECONNECT_REQUIRED`.

   With Option A, users reconnect and grant `gmail.metadata` only. With Option B, the connection is closed.

4. **Verify:** each new token's scopes are checked (token info) to contain only the approved scope. The connection is refused if a broader scope appears. P14 tests this.
5. **Tell users:** the change is explained by notification and email, with a link to myaccount.google.com/connections to confirm the old access is gone.
6. **Data retention:**
   - existing Gmail Deep Check content keeps its expiry and deletion behaviour;
   - stored label IDs are cleared;
   - historical analyses and evaluation artifacts are unchanged.

**Shared client:** the sign-in client and the Gmail client are the same today (`GOOGLE_CLIENT_ID`). Revoking the Gmail token can revoke that client's whole grant, so the user may see the Google consent screen again at the next sign-in; that is expected. P14 measures it.

## 10. Impact on the system

| Area                                                                              | Option A (keep monitoring)                                                                                                                                                                         | Option B / C phase 1 (add-on only)                                       |
| --------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| Gmail monitoring (`lib/gmail/monitor*`, Pub/Sub, Scheduler)                       | Kept; token scope becomes `gmail.metadata`                                                                                                                                                         | Disabled behind a flag; code kept until the decision                     |
| Basic Analysis                                                                    | Unchanged (automatic, metadata only)                                                                                                                                                               | On demand in the add-on; Basic Analysis still runs on uploaded EML files |
| Gmail labels (`lib/gmail/labels.ts`, `label-core.ts`, settings toggle)            | Removed                                                                                                                                                                                            | Removed                                                                  |
| Website Gmail Deep Check (`content-client.ts`, Gmail branch of `/api/deep-check`) | Removed; replaced by the add-on path                                                                                                                                                               | Removed                                                                  |
| Gmail import and sync                                                             | Metadata only (works with `gmail.metadata` [S7])                                                                                                                                                   | Disabled                                                                 |
| EML upload Deep Check                                                             | Unchanged                                                                                                                                                                                          | Unchanged                                                                |
| Four engines and evaluation harness                                               | Unchanged                                                                                                                                                                                          | Unchanged                                                                |
| New endpoints                                                                     | `app/api/addon/gmail/{open,consent,start,status}` (Google-signed requests only)                                                                                                                    | Same                                                                     |
| Database (additive first)                                                         | `AddonLink`; `DeepCheckAuthorization.origin` and consent fields; `StoredEmail.source` gains `GMAIL_ADDON`; label columns deprecated, dropped one release later                                     | Same                                                                     |
| Privacy controls                                                                  | Existing consents reused in the add-on consent card; new "linked Gmail Add-on" section with Unlink                                                                                                 | Same                                                                     |
| ESLint boundary                                                                   | The add-on start endpoint is a Deep Check entry point (allowed to import Deep Check modules only after consent); the automatic path stays blocked from content modules                             | Same                                                                     |
| UI                                                                                | Settings: remove labels; explain the add-on; show linked add-on accounts. Email page: Deep Check of Gmail messages points to the add-on. Text updated in the README and the two-tier documentation | Same, plus "automatic monitoring is not available"                       |

## 11. Verification, Marketplace, testing, costs and limits

**Testing without publication.**

- Install the HTTP add-on for the developer's test accounts with a test deployment, and keep the OAuth app in **Testing** with listed test users (no verification needed [S10]).
- Private publication is limited to one Workspace domain and skips Google's review. The public or private choice **cannot be changed** after it is saved [S11].

**Public release:**

- Marketplace app review ("several days"; common rejections are incomplete OAuth verification and inaccurate listings [S12]);
- brand verification (2–3 business days);
- the scope-dependent verification from section 2.

Listing requirements include a privacy policy on our domain, a homepage, support links, screenshots and a demo video of the scopes in use [S11, S12].

**Costs:**

| Item                                                                   | Cost                                                                                              |
| ---------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| Google Cloud project, Marketplace SDK, OAuth verification, Apps Script | No Google fees stated                                                                             |
| Hosting                                                                | The existing backend (staging for the proof of concept); no new service                           |
| CASA assessment (only with restricted scopes, Option A)                | Paid to an approved assessor; Google does not publish fees, so get quotes. Recurs every 12 months |
| AI per Deep Check                                                      | Unchanged ($0.011–0.021 per investigation plus the Behavioral AI)                                 |

**Limits:**

- Add-ons cannot scan mail automatically or push results; they act on the open message only after a click.
- 30-second executions.
- No thread access with `.action`.
- Mobile support and size limits are unverified.
- Users must install the add-on (individually, or by a Workspace administrator).

## 12. Impact on Phase 7 and the tests

**Unchanged:**

- The four engines, the datasets, all evaluation results and the Option A live-evaluation plan. It runs on synthetic EML input and does not use Gmail.
- All Phase 7 artifacts are preserved.

**Updated:**

- The Gmail permission-test runbook keeps its value for `gmail.metadata` (cases 1, 4, 6, 7). It gains the add-on cases from section 13.

**Removed with their code:**

- `tests/db/phase63-labels.db.test.ts`;
- the label parts of the browser test;
- the website Gmail Deep Check tests.

The recorded screenshots and benchmark files stay as historical artifacts.

**New tests:**

- **Add-on request verification:** `systemIdToken` (wrong audience, wrong issuer, expired, unsigned), `userIdToken` and missing scopes.
- **Tokens:** never stored or logged (a canary test).
- **Consent:** without the consent click, no message fetch and no AI call.
- **Asynchronous flow:** under 30 s to the "started" card; status refresh; idempotency.
- **Account linking:** nonce reuse, `sub` mismatch, expiry, unlink.
- **Scope migration:** revocation, refusal of tokens with broad scopes, label clean-up.
- **Security matrix:** the new routes.
- **Website:** website Deep Check refuses Gmail messages and points to the add-on; EML upload is unchanged.
- **Monitoring (Option A only):** the regression tests are re-run with `gmail.metadata` only.

**Regression:** typecheck, lint, unit, database, browser (three engines), security matrix, playbook evaluation, build, and the free-engine evaluation on the development set. The frozen final set is not re-run.

## 13. Proof of concept (approval needed; $0; test resources only)

**Setup:**

- A new test Google account and a new test Cloud project, with the OAuth consent screen in Testing.
- **POC-1 (Apps Script, no hosting)** answers the scope questions.
- **POC-2 (HTTP runtime)** needs a public HTTPS test endpoint: a Cloud Run free-tier function in the test project or the staging deployment, each needing your approval.
- Test emails are synthetic only. No production data or resources.

| Case | Question                                                                                                                | Pass criterion                                                          |
| ---- | ----------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| P1   | Event object contents                                                                                                   | `messageId`, `threadId`, `accessToken` present; no content in the event |
| P2   | `format=metadata` with `.action` token after a click                                                                    | Headers returned                                                        |
| P3   | `format=full` with `.action`                                                                                            | Body and parts returned                                                 |
| P4   | **`format=raw` with `.action`** (HTTP)                                                                                  | Base64url RFC 822 returned, byte-identical to Gmail's "Show original"   |
| P5   | **`getRawContent()` with `.action`** (Apps Script)                                                                      | Same as P4                                                              |
| P6   | `attachments.get` with `.action`; attachments inside the raw message                                                    | Bytes returned (or present in raw); SHA-256 matches                     |
| P7   | Independent DKIM, SPF and DMARC verification on the fetched raw message                                                 | Same results as on the uploaded EML of the same message                 |
| P8   | What is available on open, before any click, with `.action` only                                                        | Records whether content or metadata needs a click                       |
| P9   | Message token lifetime and reuse                                                                                        | Records when it expires; confirms our design needs no reuse             |
| P10  | Large message (about 20 MB with attachments)                                                                            | Records limits and timing                                               |
| P11  | Gmail on Android and iOS                                                                                                | Records whether the card and actions work                               |
| P12  | Endpoint time with fetch and start                                                                                      | Under 10 s at the 95th percentile; card shows before 30 s               |
| P13  | `userIdToken.sub` equals the `sub` from website sign-in                                                                 | Equal for the same account                                              |
| P14  | Revocation and re-grant: old `readonly` and `modify` grants gone; new token holds only `gmail.metadata`; sign-in impact | Token info shows only approved scopes                                   |
| P15  | Request forgery: requests without a valid `systemIdToken`                                                               | All rejected                                                            |

Each case records the request, the HTTP status, Google's error reason and yes/no presence flags, but never message content or tokens, like the existing probe.

## 14. Sources (official, read 2026-12-01)

- [S1] Workspace add-on scopes: <https://developers.google.com/workspace/add-ons/concepts/workspace-scopes>
- [S2] Gmail API scopes and their classification: <https://developers.google.com/workspace/gmail/api/auth/scopes>
- [S3] Extending the Gmail message UI: <https://developers.google.com/workspace/add-ons/gmail/extending-message-ui>
- [S4] HTTP (alternate) runtimes, tokens, request validation: <https://developers.google.com/workspace/add-ons/guides/alternate-runtimes>
- [S5] Event objects: <https://developers.google.com/workspace/add-ons/concepts/event-objects>
- [S6] Card actions (30-second callback limit): <https://developers.google.com/workspace/add-ons/concepts/actions>
- [S7] Gmail API reference: [users.messages.get](https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.messages/get), [Format](https://developers.google.com/workspace/gmail/api/reference/rest/v1/Format), [attachments.get](https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.messages.attachments/get), [messages.modify](https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.messages/modify), [users.watch](https://developers.google.com/workspace/gmail/api/reference/rest/v1/users/watch), [history.list](https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.history/list)
- [S8] Apps Script quotas ("Google Workspace add-on runtime: 30 sec / execution"): <https://developers.google.com/apps-script/guides/services/quotas>
- [S9] Sensitive scope verification: <https://developers.google.com/identity/protocols/oauth2/production-readiness/sensitive-scope-verification>
- [S10] Restricted scope verification and CASA: <https://developers.google.com/identity/protocols/oauth2/production-readiness/restricted-scope-verification>
- [S11] Publishing add-ons: <https://developers.google.com/workspace/add-ons/how-tos/publish-add-on-overview>
- [S12] Marketplace app review: <https://developers.google.com/workspace/marketplace/about-app-review>
- [S13] Apps Script GmailApp and GmailMessage: <https://developers.google.com/apps-script/reference/gmail/gmail-app>, <https://developers.google.com/apps-script/reference/gmail/gmail-message>
- [S14] Google Workspace API user data and developer policy (approved uses, Limited Use, security): <https://developers.google.com/workspace/workspace-api-user-data-developer-policy>

**Not verified in this review:**

- DeepSeek's API data-use terms;
- CASA assessor fees;
- Gmail mobile add-on behaviour;
- the HTTP-runtime time limit;
- raw, full and attachment access with `.action` (the proof of concept).

## 15. Proposed Phase 6.5 sequence (after approval)

0. **Proof of concept** (section 13). Stop and review the results, especially P4, P5 and P6, before any implementation.
1. **Additive schema** (`AddonLink`, authorization origin and consent fields, the `GMAIL_ADDON` source) and the add-on endpoints behind a flag. Request verification and tests.
2. **Consent card, asynchronous start, status refresh, account linking.**
3. **Website changes:** Gmail Deep Check points to the add-on; labels are removed behind a flag; text and settings are updated.
4. **Scope migration:** new connection scope and a separate client, label clean-up window, revocation, user notice (Option A), or monitoring disabled (Option B).
5. **Full regression and security review;** a staging test with the test account.
6. **Verification submissions** for the chosen option, then a Marketplace listing (private or public: your decision).

**Delivery rules:**

- Work on a new branch from `main`, after your decision on PR #12, so Phase 7's history and artifacts stay intact.
- Destructive migrations (dropping label columns) happen only one release after the code that stops using them.
- Documentation of superseded features is marked as superseded, not deleted.

## 16. Decisions needed

1. Approve Phase 6.5 and the HTTP runtime.
2. Monitoring: Option A (keep `gmail.metadata`, restricted, annual CASA), B (add-on only) or C (staged; recommended).
3. Approve the proof of concept: a test Google account and test Cloud project created by you, POC-1 in Apps Script, and an HTTPS test endpoint for POC-2 (Cloud Run free tier in the test project, or staging).
4. If raw MIME is not available under `.action`, choose the fallback in section 4: degraded Deep Check, the sensitive `.readonly` scope, or the EML-download path.
5. Confirm DeepSeek's API data-use terms (no training on inputs) before any Gmail add-on data reaches the AI engines.
