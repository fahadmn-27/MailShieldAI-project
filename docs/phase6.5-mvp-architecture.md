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
- No OAuth token appears in the database or logs (asserted by test).
- With no approved provider, no request reaches any AI host (asserted by test).
- If Gmail cannot provide the original message, a reduced Deep Check runs and the
  card, report and stored note say exactly what is missing.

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
