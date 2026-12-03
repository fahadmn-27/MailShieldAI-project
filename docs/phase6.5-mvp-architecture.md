# MailShield AI — MVP architecture summary (Phase 6.5)

_For supervisor review, 3 December 2026. Branch `feature/phase6.5-gmail-addon`._

## What changed and why

The earlier design read the whole mailbox (Gmail `readonly` + `modify` scopes) to monitor
new mail and apply labels. Those are Google **restricted** scopes: public use requires an
annual third-party security assessment (CASA) and they give MailShield far more access
than one check needs. The MVP replaces that with a **Gmail Add-on** that sees only the
email the user has open, and only after the user clicks.

|                       | Before (dormant, preserved)          | MVP (active)                                                             |
| --------------------- | ------------------------------------ | ------------------------------------------------------------------------ |
| Gmail access          | Whole mailbox (`readonly`, `modify`) | The opened email only (`gmail.addons.current.message.action`), per click |
| Google classification | Restricted (CASA every 12 months)    | Non-sensitive add-on scope                                               |
| Trigger               | Automatic monitoring                 | User clicks **Send and analyze**                                         |
| Labels in Gmail       | Yes                                  | No (verdict shown in the add-on card and website)                        |

The mailbox integration is kept in the code but disabled: it runs only if two explicit
flags are set (`GMAIL_MONITORING_ENABLED`, `GMAIL_RESTRICTED_SCOPES_VERIFIED`), and the
restricted scopes cannot even be requested otherwise. Tests enforce this.

## Flow

```
Gmail (user opens an email)
  │ 1. Add-on card: "Nothing from this email has been read" + what will happen
  │ 2. User clicks "Send and analyze"   (explicit, per-email consent)
  ▼
MailShield backend  /api/addon/gmail/{open,start,status}
  • verifies Google's signed request token (our endpoint, Google's add-on service account)
  • identifies the user from Google's signed user ID token; must be linked to a
    MailShield account (one-time link, same Google account, explicit confirmation)
  • fetches that one message once (raw MIME preferred), with the per-message token;
    tokens are used in memory only, never stored or logged
  • stores it encrypted (AES-GCM), 30-day retention; returns a card within Google's 30 s
  ▼ background (after the response)
Deep Check — the three engines, unchanged
  • Indicator Engine (rules: authentication, look-alike domains, links, attachments,
    prompt-injection incl. Arabic)
  • Behavioral AI and AI Playbook Agent — only with an AI provider approved for Gmail data
    (otherwise the rule-based playbook runs and the user is told)
  • Unified Risk Engine → verdict, level, severity, completeness
  ▼
User clicks "Show result" in Gmail, or opens the full report on the website
```

## AI provider policy

Google's Limited Use policy forbids using Gmail data to train models. AI providers
therefore receive add-on content only if listed in `ADDON_AI_PROVIDERS_APPROVED`
(empty by default, enforced at three points and tested).

- **DeepSeek** (current provider) trains on API inputs by default, has no
  API no-training agreement and stores data in the PRC, so it is used only for synthetic data.
- **Recommended for Gmail data: Anthropic Claude.** Its commercial terms prohibit training
  on customer content, and content is not retained by default. MailShield already has a
  tested Claude adapter for both AI engines (inactive until approved).
- Uploaded .eml files (user's own files, outside Google's policy) keep the existing behaviour.

## Security and privacy controls (tested)

- Forged, unsigned, expired, wrong-audience or wrong-account Google tokens → 401
  (unit tests and the HTTP security matrix: 31 routes, 0 findings).
- Linking cannot attach another person's Gmail: tamper-proof 10-minute nonce + same Google
  account ID + confirmation.
- Opening the add-on performs no Gmail call; one fetch per consent click; repeat clicks reuse
  the stored copy.
- Simultaneous clicks on the same email (double-click, or a burst of 10 in tests) create one
  stored email, one Deep Check authorization and one investigation; every other click gets
  the status card, never an error. A transaction-scoped PostgreSQL advisory lock
  (`pg_advisory_xact_lock`) on (user, Gmail message) covers only the database writes;
  the Gmail fetch and parsing run before it and the investigation after it. Tested on a
  direct connection and through PgBouncer in transaction pooling mode (Neon's pooled
  connection uses the same model). A start that fails before its investigation exists
  releases its authorization at once; a start that was stopped (no investigation after
  2 minutes) can be retried; a failure inside the transaction leaves nothing stored.
- **Known limitation (accepted for the MVP):** simultaneous clicks that all arrive before
  the first one has stored the email each read the message from Gmail once (read-only,
  each with that click's own one-time token). Only one copy is stored.
- No OAuth token appears in the database or logs (asserted by test).
- With no approved provider, no request reaches any AI host (asserted by test).
- If Gmail cannot provide the original message, a reduced Deep Check runs and the
  card, report and stored note say exactly what is missing.

## Local Deep Check tools (no AI)

A Deep Check of an add-on email (Full Mode) or an uploaded EML uses only the encrypted
original stored by MailShield. Add-on emails never use the legacy Gmail connection; without
a stored original the investigation reports `RAW_NOT_STORED` and runs reduced.

**Sender authentication (SPF, DKIM, DMARC), the only outbound traffic.** The stored
original is re-checked by the local `mailauth` library through one shared, guarded check
(`checkEmailAuthentication`), used by the local Deep Check, the AI Deep Check and Basic
Analysis SPF. This is a **retrospective** check against current DNS at analysis time; it is
labeled separately (`timing: RETROSPECTIVE`, `verified_auth_result`, source `dns`) from the
result the receiving server reported **at delivery** (`timing: AT_DELIVERY`,
`receiver_auth_result`, OBSERVED, unverified). Records can change after delivery.

Data that leaves MailShield: DNS queries only (names and record types). Never the message,
headers, bodies, attachments, tokens or the sender's local part.

- `A` for `example.com`: resolver health check, before the check and again after it if any
  record was reported missing.
- SPF: `TXT` for the Return-Path domain, plus the `include`/`a`/`mx`/`exists`/`ptr`
  lookups its policy needs (mailauth enforces RFC 7208: at most 10 lookups, 2 void).
  SPF is evaluated for `postmaster@<domain>`; the real local part is never used. If the
  policy uses `%{l}` or `%{s}` macros, SPF is reported UNKNOWN
  (`SPF_POLICY_USES_LOCAL_PART`). Other macros can place the connecting server's IP, its
  HELO name, the domain and the check time in query names sent to the sender domain's DNS.
- DKIM: `TXT` for `<selector>._domainkey.<signing domain>` of each signature.
- DMARC: `TXT` for `_dmarc.<From domain>` (and its organizational domain if needed).
- ARC and BIMI are disabled (BIMI is mailauth's only HTTP path).
- At most 30 guarded queries per check; beyond that the affected method is UNKNOWN
  (`DNS_QUERY_LIMIT`).

Inherent in any DNS re-check: the sender's DNS operator can see that its records were
looked up, when, and from which resolver (Vercel's, not the user's). A per-message DKIM
selector could reveal that this message was checked. It runs only inside an explicitly
authorized Deep Check.

Resolver: a fresh system resolver per check (on Vercel, Vercel's resolver). Setting
`EMAIL_AUTH_DNS=doh` uses `EMAIL_AUTH_DOH_URL` (default Cloudflare) instead; staging does not
set it. Timeouts: 5 s per query, 20 s overall. At the deadline, outstanding system-resolver
queries are cancelled (`Resolver.cancel()`), DoH requests are aborted by their own 5 s
timeout, late answers are discarded and no further query is sent.

Failure handling. Only "name does not exist" (`ENOTFOUND`) and "no record of that type"
(`ENODATA`) count as a real absence (VERIFIED_ABSENCE). Any other DNS error (server failure,
timeout, refused, query limit, DoH HTTP error) makes the affected method UNKNOWN, whatever
mailauth concluded. DMARC other than PASS is UNKNOWN when SPF or DKIM is unknown. A resolver
that fails the health check (before, or after reporting absences) makes the whole check
unavailable. Limitation: a resolver that answers `example.com` but falsely denies one
specific record cannot be detected.

Incomplete results never count as a completed check. If any method is UNKNOWN, the local
`verify_authentication` action is NOT_PERFORMED (a security gap) and the UNKNOWN methods are
recorded as UNKNOWN evidence; in the AI path they are UNKNOWN evidence. Either way they lower
completeness and prevent a BENIGN verdict. The risk scoring formula is unchanged.

**SMTP context (connecting IP) and its trust boundary.** Header text alone never
establishes it. The anchor is a cryptographically verified ARC set sealed by the receiving
server itself: the newest ARC instance, sealed and signed by `google.com`, with authserv-id
`mx.google.com`, verified by mailauth against Google's published key (one DNS `TXT` lookup
of `<selector>._domainkey.google.com`). From that sealed `ARC-Authentication-Results` come the
connecting IP and the envelope domain (`smtp.mailfrom`). Then:
- the message must have exactly one valid `Return-Path`, for the same domain; a missing,
  null (`<>`), malformed or duplicated one makes SPF UNKNOWN (`NO_VALID_RETURN_PATH`);
- the receiver's Received entry hop (`smtpContext`, read top-down, never below the entry
  hop, IP from the receiver's TCP-info comment) must name the same IP, and the receiver's
  `Received-SPF` must not contradict it.
Anything else is untrusted and SPF is UNKNOWN, with the reason recorded. The rule is the same
for every source and reads only the stored original's own bytes: a Gmail Add-on message
normally carries Google's seal; an arbitrary uploaded EML file has no trusted context unless
it carries a valid one, so its SPF is UNKNOWN. DKIM is verified independently in every case.
DMARC PASS is kept only when backed by a definitive, aligned SPF or DKIM pass.
Basic Analysis (metadata only, no original message) never runs for add-on emails, and makes
no SPF query for uploads (SPF UNKNOWN, `UNTRUSTED_SMTP_CONTEXT`).

**Attachments.** The existing local static scan (type detection, macros, archives,
hashes) runs on each stored attachment, with its size, archive-expansion and resource
limits. Attachments are never executed or uploaded. Unavailable attachments are counted
and reported as `INPUT_UNAVAILABLE`.

**Diagnostics.** The add-on logs only the names of requested scopes that are on an exact
allowlist of the three approved deployment scopes (any other value is only counted), and
the Gmail request format with its HTTP status; never tokens, addresses, message IDs,
headers, bodies, attachment contents or authorization payloads (asserted by test).

## Demonstration

`npm run demo:mvp` runs six synthetic emails (three phishing, three legitimate) through
the add-on path on a disposable database with no AI and no network. All three phishing
emails are flagged (two Malicious/High, one Suspicious/Medium) and the three legitimate
ones are Inconclusive/Low. Results are in `docs/phase6.5-demo-results.md`, clearly
labelled as local and without AI.
The live add-on in Gmail runs on a dedicated test account with synthetic emails only.

## Deferred (after 3 December)

Paid live AI evaluation, public corpus evaluation, Marketplace publication, restricted-scope
verification, monitoring activation, performance work.

Non-critical findings (backlog, not blocking the MVP):
- Basic Analysis SPF for the dormant connected-mailbox source still takes the IP from
  header text (no original message, so no seal can be verified). Revisit before any
  monitoring re-activation.
- Only Google is a trusted ARC sealer. Uploaded mail received by other providers
  (e.g. Microsoft 365) always gets SPF UNKNOWN.
- Retrospective DKIM can become UNKNOWN or FAIL after the signer rotates its key; the same
  applies to Google's ARC key (then SPF is UNKNOWN).
- A resolver that answers the health check but falsely denies one specific record cannot be
  detected.
- mailauth's DMARC lookup walks up the domain tree (e.g. `_dmarc.com`): public names only.
- The AI path's IP-reputation tooling still lists all public IPs in the Received chain as
  context (unchanged; reputation services are off).
