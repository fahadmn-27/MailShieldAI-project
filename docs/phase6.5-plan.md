# Phase 6.5 plan: Gmail Add-on and least privilege (Option C)

Status: **approved in principle, subject to the proof of concept.** Nothing below is implemented yet. Decisions recorded 2026-12-01:

- Option C;
- an HTTP add-on hosted by our backend;
- fallback to a reduced Deep Check with disclosed gaps plus optional EML upload, never broader scopes;
- paid AI evaluation paused;
- no real Gmail content sent to DeepSeek until the privacy review is approved.

## 1. Branch strategy

- **`feature/phase6.5-gmail-addon`** is created from `e5e7485`, the tip of `feature/phase7-testing` (PR #12). It contains all completed Phase 7 work, datasets, evaluation results, benchmarks and the Phase 6.5 architecture review.
- **PR #12 stays unmerged and unchanged.** Phase 6.5 commits go only to the new branch.
- When you are ready, the branch is offered as a **draft PR targeting `feature/phase7-testing`** (a stacked PR), so its diff shows only Phase 6.5 changes.
  - If PR #12 is later merged into `main`, the Phase 6.5 PR is retargeted to `main` without rewriting history.
  - If PR #12 changes first, the Phase 6.5 branch is rebased onto it, never force-pushed over shared work without your approval.
- Historical artifacts (datasets, `evaluation/results/*`, benchmarks, screenshots) are never modified; superseded documentation is marked superseded, not deleted.

## 2. Active versus dormant integration

| Capability                                                                                     | Active in Phase 6.5             | Dormant (kept for future activation)                                                  |
| ---------------------------------------------------------------------------------------------- | ------------------------------- | ------------------------------------------------------------------------------------- |
| Website sign-in (`openid email profile`)                                                       | Yes                             | —                                                                                     |
| Gmail Add-on (`gmail.addons.execute`, `gmail.addons.current.message.action`, `userinfo.email`) | Yes, after the proof of concept | —                                                                                     |
| Manual EML upload, Basic Analysis on EML, Deep Check on EML                                    | Yes, unchanged                  | —                                                                                     |
| Automatic monitoring (`gmail.metadata`, Pub/Sub, Scheduler, sync)                              | No                              | Code kept, disabled                                                                   |
| Gmail labels (`gmail.modify`)                                                                  | No                              | Removed from the active integration; code kept dormant until a later removal decision |
| Website Gmail Deep Check (`gmail.readonly`)                                                    | No                              | Replaced by the add-on                                                                |

**How "disabled" is enforced** (implementation, with tests):

1. **One scope source.** A single module lists the scopes the active integration may request:
   - Website: `openid email profile`.
   - Add-on (in its deployment file): `gmail.addons.execute`, `gmail.addons.current.message.action`, `userinfo.email`.
   - Requesting `gmail.metadata`, `gmail.readonly`, `gmail.modify` or `mail.google.com` throws unless **both** `GMAIL_MONITORING_ENABLED=true` and `GMAIL_RESTRICTED_SCOPES_VERIFIED=true` are set. Neither is set anywhere.
2. **Routes off.** `/api/gmail/connect`, `/callback`, `/upgrade`, `/sync`, `/import`, `/monitor`, `/pubsub` and `/maintenance` return a fixed "disabled" response before any token, database or Google call. The Pub/Sub and Scheduler endpoints reject even signed requests while disabled.
3. **Workers off.** Background monitoring, watch renewal, label workers and the sync paths return immediately when disabled. A test runs them with fake Gmail and asserts zero Gmail calls.
4. **Tokens.** No code path in the active integration reads or refreshes a stored Gmail refresh token. Existing tokens are revoked once during migration (section 4).
5. **Tests:**
   - a scope test fails if any active code path builds an OAuth URL with a restricted scope;
   - the security matrix includes the disabled routes;
   - a test fails if `include_granted_scopes: true` is used with Gmail scopes.

## 3. Add-on Deep Check and AI providers

- **Origin and consent.** Add-on content gets origin `GMAIL_ADDON` and its own consent record (text version, choices, time). It is fetched once, in the consent click, and the tokens are used only in memory.
- **AI providers.** A per-origin provider allowlist gates the AI engines for `GMAIL_ADDON` content. It stays **empty** until a provider passes the privacy review (`docs/phase6.5-deepseek-privacy-review.md`). Until then, add-on Deep Checks run the Indicator Engine, the Playbook's deterministic and permitted lookup tools, and the Risk Engine, and the report discloses that AI analysis was unavailable.
- **Reduced Deep Check if raw MIME is unavailable.** It covers what the scope allows. The report lists each gap (for example "DKIM not independently verified", "attachments not analysed") and offers "Upload the original .eml for a full analysis".

## 4. Migration from today's grants (after the proof of concept and your approval)

1. **Label clean-up window.** "Remove MailShield labels from Gmail" is offered while the old `gmail.modify` grant still exists; otherwise users are told how to delete the labels themselves.
2. **Revoke and clean up.** Stop each watch, revoke each stored Gmail refresh token, delete the encrypted tokens and mark connections disconnected.
3. **Notify users.** A notification links to Google's connections page so users can confirm the removal.
4. **Keep the code dormant.** The monitoring code and schema are kept (dormant) for a future Option A activation after restricted verification and the CASA assessment.

## 5. Evaluation

- **Paid AI evaluation (Option A) is paused** until the architecture is confirmed.
- The engines, datasets and Phase 7 results are unchanged. The free-engine evaluation stays available as a regression check on the development data only; the frozen final set is not re-run.

## 6. Sequence

0. **Proof of concept:** `docs/phase6.5-poc-setup.md`, performed by you. Results are reviewed before any implementation.
1. **Scope gate and dormant monitoring** (section 2), with tests.
2. **Add-on endpoints:**
   - Google request verification, user identity and account linking;
   - consent card, a single fetch, encrypted storage;
   - asynchronous start and a status card.
3. **AI provider gate and reduced Deep Check reporting.**
4. **Website:** Gmail Deep Check points to the add-on; labels hidden; settings and text updated; EML upload unchanged.
5. **Migration tooling** (section 4), run only with your approval.
6. **Full regression,** a security review, and staging tests with the test account.
