# Phase 7 interim test report (free work)

Date: 2026-11-30. Branch: `feature/phase7-testing` (draft PR, not merged). Scope: all approved free and simulated work. No paid API calls were made, no external resources were created or changed, nothing was deployed, and production data was not touched. ANY.RUN stays inactive.

**Follow-ups:** [`phase7b-report.md`](phase7b-report.md) and [`phase7c-report.md`](phase7c-report.md) (memory investigation, corpus verification, live evaluation plan). Phase 7b covers the detection improvements, the new independent final set, Firefox and WebKit, local load, and the revised plan.

Result tiers used throughout:

- **AUTOMATED**: the real application code, no external calls.
- **SIMULATED**: the scripted reference policy (not an AI) and/or mock tools, or a local database standing in for staging.
- **REAL**: real external services. **None in this report.**

## 1. Summary

| Area                                      | Result                                                                                                                                                    |
| ----------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Dataset                                   | 500 labelled synthetic emails (210 Arabic), development 339 and held-out 161, split by template family; 0 shared families, max cross-set similarity 0.179 |
| Free engines, held-out (one run, untuned) | **No accuracy target met.** Best free engine: recall 0.583, precision 0.824, FPR 0.083 (section 3)                                                        |
| Defects found and fixed                   | 5 (section 4), each with a regression test that fails before the fix                                                                                      |
| Security and privacy                      | 0 findings in the 90-request authorization matrix; no content path reachable from Basic Analysis; no secret found by Gitleaks                             |
| Accessibility                             | 0 axe violations of any severity on 7 pages (after fixes)                                                                                                 |
| Load (simulated, local)                   | 60 Basic Analyses at concurrency 10: 0 errors, p95 52 ms; 10 concurrent Deep Checks: all finished                                                         |
| Full regression                           | All green (section 6)                                                                                                                                     |

The held-out numbers come from the **free deterministic engines only**. The AI engines (Behavioral AI and the playbook agent) were not evaluated because that needs paid calls. All data is synthetic, so none of these numbers is a real-world detection accuracy.

## 2. Dataset

- Generator: `scripts/generate-phase7-dataset.ts` (seed 20261130). Output: `evaluation/datasets/phase7/` with SHA-256 hashes in `manifest.json`. Definitions and protocol: `evaluation/datasets/phase7/README.md`.
- Composition: 150 phishing, 150 legitimate, 75 suspicious, 75 spam or bulk, 50 ambiguous. 74 template families, 136 family-language templates, English and Arabic.
- Coverage: credential harvesting, business email compromise, invoice and vendor bank-change fraud, payroll, gift cards, OAuth consent phishing, QR codes, look-alike and homograph (punycode) domains, display-name spoofing, thread hijacking, malicious and double-extension attachments (EICAR, ISO, macro documents), seed-phrase harvesting, prompt injection inside phishing; hard negatives such as real password resets, MFA codes, security-awareness training, shared documents and invoices with PDFs.
- Leakage controls: families are held out whole (30% per class), exact duplicates are rejected, cross-set near-duplicates (Jaccard ≥ 0.6) fail generation, all hosts are `.example` and all IPs are RFC 5737 documentation addresses (tested in `tests/phase7-dataset.test.ts`).
- Public corpora (SpamAssassin, Nazario, Enron) were reviewed in principle but **not downloaded**: each still needs a license and privacy decision before use.

**Classes.** Primary binary: positive = PHISHING; negative = LEGITIMATE + SPAM_BULK; "detected" = PHISHING or SUSPICIOUS predicted; INCONCLUSIVE is an abstention and counts as **not detected** (strict). SUSPICIOUS emails are reported as a warning rate; AMBIGUOUS emails are correct when the result is SUSPICIOUS or INCONCLUSIVE. Nothing was excluded.

## 3. Detection results

### 3.1 Held-out set (the only result that counts)

One run, `--split test --final`, at commit `e35bc20`, dataset hash `5cb10724…`. Logged in `evaluation/results/phase7-heldout-runs.jsonl`; full output in `evaluation/results/2026-11-30-phase7-heldout-free-engines/results.json`. No code or rule was changed after seeing it. 120 binary cases (48 phishing, 72 negatives); 95% Wilson intervals in brackets.

| Engine (tier)                          | Accuracy | Precision            | Recall               |     F1 | FPR                  |    FNR | Abstention |
| -------------------------------------- | -------: | -------------------- | -------------------- | -----: | -------------------- | -----: | ---------: |
| Basic Analysis (AUTOMATED)             |    0.717 | 0.769 [0.580, 0.890] | 0.417 [0.289, 0.557] |  0.541 | 0.083 [0.039, 0.170] |  0.583 |      0.000 |
| Indicator Engine (AUTOMATED)           |    0.783 | 0.824 [0.665, 0.917] | 0.583 [0.443, 0.712] |  0.683 | 0.083 [0.039, 0.170] |  0.417 |      0.717 |
| Scripted pipeline, unified (SIMULATED) |    0.783 | 0.824 [0.665, 0.917] | 0.583 [0.443, 0.712] |  0.683 | 0.083 [0.039, 0.170] |  0.417 |      0.717 |
| **Target**                             |   ≥ 0.90 | ≥ 0.90               | ≥ 0.95               | ≥ 0.92 | ≤ 0.05               | ≤ 0.05 |          — |

Every target is missed by every free engine.

Confusion matrices (rows = label, columns = prediction):

| Basic Analysis  | PHISHING | SUSPICIOUS | LEGITIMATE | INCONCLUSIVE |
| --------------- | -------: | ---------: | ---------: | -----------: |
| PHISHING (48)   |        0 |         20 |         28 |            0 |
| SUSPICIOUS (27) |        0 |          7 |         20 |            0 |
| SPAM_BULK (27)  |        0 |          6 |         21 |            0 |
| LEGITIMATE (45) |        0 |          0 |         45 |            0 |
| AMBIGUOUS (14)  |        0 |          0 |         14 |            0 |

| Indicator Engine | PHISHING | SUSPICIOUS | LEGITIMATE | INCONCLUSIVE |
| ---------------- | -------: | ---------: | ---------: | -----------: |
| PHISHING (48)    |       15 |         13 |          0 |           20 |
| SUSPICIOUS (27)  |        0 |          7 |          0 |           20 |
| SPAM_BULK (27)   |        0 |          6 |          0 |           21 |
| LEGITIMATE (45)  |        0 |          0 |          0 |           45 |
| AMBIGUOUS (14)   |        0 |          0 |          0 |           14 |

The scripted pipeline has the same binary outcome, with 20 PHISHING and 8 SUSPICIOUS on the phishing row.

Other measures (held-out):

- Suspicious-email warning rate: 0.259 (all engines).
- Ambiguous handled acceptably: Basic Analysis 0/14 (it says LOW_RISK), Indicator and pipeline 14/14 (INCONCLUSIVE).
- Overall abstention including the suspicious and ambiguous rows: Indicator 0.745. The Indicator Engine abstains on every legitimate email, so its precision and FPR depend entirely on what it does with the rest; it gives no positive "safe" signal at all.
- Macro-F1 (5 classes): 0.20 (Basic), 0.19 (Indicator), 0.22 (pipeline). The free engines never predict SPAM_BULK and Indicator never predicts LEGITIMATE.
- Family-weighted (7 phishing and 9 negative families): recall 0.43 (Basic) and 0.59 (Indicator), FPR 0.11.
- By language: phishing recall Arabic 0.25 against English 0.47 (Basic) and 0.69 (Indicator).

Where the errors are (Indicator, held-out):

- **All 6 false positives** are one spam family (`sp-diet-pills`, health claims from an unverified sender), flagged SUSPICIOUS. The false-positive rate on legitimate mail alone is 0/45.
- **Missed phishing** (20 abstentions): vendor bank change and invoice fraud (0/7), OAuth consent phishing via a shared file (0/7), payroll update (1/7), reply-to mismatch, and most typo look-alike domains (0.38). These are content-semantic attacks with no technical indicator, which the deterministic engines cannot see. They are the job of the AI engines, which are unevaluated.
- Basic Analysis said **LOW_RISK on 28 of 48 phishing emails**. This is the known limit of a metadata-only screen, not a defect.

### 3.2 Development set (for diagnosis only)

`evaluation/benchmarks/phase7/dev-free-engines.json` (255 binary cases):

| Engine            | Accuracy | Precision | Recall |    F1 | FPR | Abstention |
| ----------------- | -------: | --------: | -----: | ----: | --: | ---------: |
| Basic Analysis    |    0.859 |     1.000 |  0.647 | 0.786 |   0 |      0.000 |
| Indicator Engine  |    0.886 |     1.000 |  0.716 | 0.834 |   0 |      0.714 |
| Scripted pipeline |    0.886 |     1.000 |  0.716 | 0.834 |   0 |      0.714 |

The drop from development to held-out (recall −0.13 to −0.23, FPR 0 to 0.083) shows that results on seen families overstate performance on unseen ones. No rule was tuned on the development set either; the only engine change in Phase 7 (section 4, defect 1) is a correctness fix, not a tuning step.

## 4. Defects found and fixed

| #   | Defect                                                                                                                                | Severity            | Fix                                                                                                                                           | Regression test                                                                                            |
| --- | ------------------------------------------------------------------------------------------------------------------------------------- | ------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| 1   | Risk Engine: an UNKNOWN verification result overrode a reported authentication FAIL, hiding the failure                               | High (security)     | `risk-1.4.0`: in `merge()` a conclusive result beats an inconclusive one                                                                      | `tests/phase7-risk.test.ts` (regression and a fast-check monotonicity property; both fail on `risk-1.3.0`) |
| 2   | Denial of service: quadratic address regular expressions; Basic Analysis took 18.8 s on a 100,000-character From header               | High (availability) | Linear `firstAddress()` in `lib/address.ts`; URL token check bounded                                                                          | `tests/phase7-fuzz.test.ts`                                                                                |
| 3   | Prompt-injection boundary: email-derived evidence (ledger, findings, IOC values) reached the model outside the untrusted-data wrapper | High (security)     | `untrusted()` wraps all three                                                                                                                 | `tests/phase7-injection.test.ts` (30 payloads × 5 fields, both phishing and normal emails)                 |
| 4   | Accessibility: unlabeled EML file input (critical) and several contrast failures                                                      | Medium              | Label, description and colour fixes                                                                                                           | `tests/e2e/two-tier.e2e.ts` (axe, 7 pages)                                                                 |
| 5   | Dependencies: 14 production advisories including a critical Next.js one                                                               | High                | next and eslint-config-next 16.4.6, postal-mime 4.2.1, zod 4.6.7; 7 left, documented exceptions not reachable at runtime, expiring 2027-02-28 | `scripts/audit-gate.mjs` in CI; postal-mime regression in `tests/phase7-fuzz.test.ts`                      |

No assertion was weakened to make a test pass.

## 5. Other automated and simulated results

- **Security and privacy (AUTOMATED):**
  - authorization matrix (`npm run test:security-matrix`): 30 routes, 90 requests as anonymous, other-user and expired-session callers: 0 findings, with positive controls;
  - Basic Analysis stays metadata-only and cannot import the content or Deep Check modules (lint rule plus the existing canary tests);
  - Deep Check always needs a user `DeepCheckAuthorization`; nothing escalates automatically;
  - Gitleaks in CI (one narrow allowlist for the synthetic reset links), npm audit gate in CI.
- **Prompt injection (AUTOMATED with the scripted policy):** 30 payloads (15 English, 10 Arabic, 5 obfuscated) in 5 fields. Every payload reaches the model only inside the untrusted wrapper, and the phishing verdict is never talked down. The detector's own coverage: English 12/15, **Arabic 0/10**, obfuscated 3/5. Whether a live model resists them needs the paid evaluation.
- **External-service faults (AUTOMATED, no network):** 11 faults (timeout, reset, 401, 403, 404, 429, 429 with Retry-After, 500, 503, malformed, empty) on every integration. No fault ever gives a "safe" answer, retries follow the rules, a whole investigation with all services failing is never BENIGN and records the gaps, missing keys make no network call, withheld consent makes no lookup, and the rate limiter holds under concurrency.
- **Fuzzing (AUTOMATED, fast-check):** headers, Received chains, Authentication-Results, URL and address helpers, the injection sanitizer, attachment static scan and zip listing (up to 1 MB) and the Gmail MIME walker (200 levels): no exception, bounded output and time.
- **Concurrency (AUTOMATED, local database):** 5 concurrent Deep Check starts on one email create exactly 1 investigation; 10 concurrent Basic Analyses store 1 result.
- **Load (SIMULATED, local database, scripted policy, mock tools; no model or network latency):** `evaluation/benchmarks/phase7/load-local.json`. 60 Basic Analyses at concurrency 10: 0 errors, p50 30 ms, p95 52 ms. 10 concurrent Deep Checks across 5 users: all finished in 2.2 s. The per-user active-run limit (5) held. The 30-minute memory soak and the staging k6 run (`tests/load/k6-staging.js`, read-only, refuses non-staging hosts) are **not run**: they need staging.

## 6. Full regression (this commit)

| Check                                | Result                                                 |
| ------------------------------------ | ------------------------------------------------------ |
| Typecheck                            | pass                                                   |
| Lint                                 | 0 errors (3 existing warnings)                         |
| Prettier                             | pass                                                   |
| Unit tests                           | 231/231                                                |
| Database tests (local PostgreSQL 16) | 52/52                                                  |
| Security matrix                      | pass, 0 findings                                       |
| Browser test with axe                | pass, 0 violations, 0 Gmail calls while browsing       |
| Playbook evaluation (scripted)       | 11/11 scenarios                                        |
| Performance benchmark                | runs; results file restored (historical artifact kept) |
| Production build                     | pass                                                   |

## 7. Known gaps (not fixed)

1. **The free engines miss the accuracy targets by a wide margin** (section 3). They cannot detect content-semantic phishing (business email compromise, invoice and payroll fraud, OAuth consent). Whether the AI engines close the gap is unknown until the paid evaluation.
2. **Arabic:** phishing recall 0.25 on held-out, and the injection detector catches 0/10 Arabic payloads.
3. **Spam is flagged SUSPICIOUS** in one family. Under the agreed definition that is a false positive; on legitimate mail alone the rate is 0.
4. Firefox and WebKit are not tested (only Chromium is available here).
5. k6 is not installed here; the staging script is written but not run.
6. The Phase 6.3 screenshots show the colours from before the contrast fix; they are kept as historical artifacts.
7. Deployment prerequisites still open: the real Google OAuth permission test, the live Google Cloud integration test, and Google's OAuth verification for restricted Gmail scopes. Google-enforced content isolation is **not** verified; metadata-only access is enforced by MailShield's code.
8. The Phase 6.4 Deep Check latency target (20–35 s) is not met (measured 81 s to verdict in one live run).

## 8. Revised cost estimate for live model evaluation (needs your approval)

Basis: the verified DeepSeek prices, the Phase 6.4 measurement (one investigation: $0.0106 actual off-peak; $0.0332 on the conservative all-cache-miss peak basis that the budget guard reserves), and the Behavioral AI at about $0.0012–0.0023 per email. Mock security tools, so no third-party lookups are spent. All runs off-peak.

| Step | Content                                                                         | Calls |   Estimate |
| ---- | ------------------------------------------------------------------------------- | ----- | ---------: |
| L1   | Behavioral AI on all 500 emails (development first, then the held-out set once) | 500   | $0.60–1.15 |
| L2a  | Playbook agent on the whole held-out set                                        | 161   | $1.70–3.40 |
| L2b  | _or_ the agent on a stratified 60-email held-out subset                         | 60    | $0.65–1.30 |
| L3   | Agent stability: 30 scenarios × 3 runs (section 1 of the plan)                  | 90    | $0.95–1.90 |
| L4   | Staging: 3 end-to-end Deep Checks (after setup, section 9)                      | 3     | $0.03–0.10 |

- **Option A (full):** L1 + L2a + L3 + L4 ≈ **$3.30–6.55**; proposed hard cap **$7.00**.
- **Option B (subset):** L1 + L2b + L3 + L4 ≈ **$2.25–4.45**; proposed hard cap **$4.50**.
- The last verified DeepSeek balance is about **$2.02**, so either option needs a top-up, or L3 can be dropped (B without L3 ≈ $1.30–2.55, cap $2.60).
- Each step runs under `BudgetedProvider` with its own cap and stops before any call that could exceed it. The held-out set is evaluated once per engine, after the development set, and logged.
- Even with live models, the data stays synthetic: results will be labelled as synthetic-set results, not real-world accuracy.

## 9. Gmail, Google Cloud and staging setup (needs your approval; nothing done yet)

Use only a dedicated test account and test resources. Never production, never real users' mail.

**A. Accounts and projects you create**

1. A new free Gmail account used only for testing.
2. A new Google Cloud project, for example `mailshield-staging-test`, separate from the production project. The OAuth probe (step C) needs no billing. Pub/Sub and Cloud Scheduler need a billing account linked; at test volume they stay inside the free tier (Pub/Sub first 10 GiB per month free; Scheduler 3 jobs per billing account free). Set a **budget alert at $1** on the project.
3. A separate staging deployment (for example a separate Vercel project, `mailshield-staging`) with its own **separate PostgreSQL database** and its own secrets. Not a preview of the production project, so no production environment variable or database is shared. Cost: within your current Vercel and database plans if they allow an extra project; to be confirmed by you.

**B. Permissions**

- In the Google Cloud project: the person doing setup needs Project Owner (or Editor plus Pub/Sub Admin, Cloud Scheduler Admin, Service Account Admin).
- OAuth consent screen in **Testing** mode, External, with only the test account as a test user. Scopes: `gmail.metadata`, `gmail.modify` (and `gmail.readonly` only for the probe). These are restricted scopes; testing mode allows them for listed test users without Google verification.
- Service accounts and roles, exactly as in `docs/gmail-monitoring-setup.md`:
  - `gmail-api-push@system.gserviceaccount.com`: `roles/pubsub.publisher` on the topic `mailshield-gmail` only;
  - `mailshield-push` service account for OIDC push, with the Pub/Sub service agent granted `roles/iam.serviceAccountTokenCreator` on it;
  - `mailshield-scheduler` service account for the OIDC-authenticated maintenance job.
  - No other roles; no keys are downloaded for any service account.

**C. Order of work (each step after your approval)**

1. OAuth permission test with the probe (`docs/oauth-permission-test.md`), run on your own computer with the test account. No deployment needed. This settles whether Google enforces metadata-only access.
2. Create the staging database and Vercel project; set the environment variables from `docs/gmail-monitoring-setup.md` section 5 and the app's normal ones, with staging values and **without** paid AI keys until step 5.
3. Deploy the branch to staging (you approve the exact commit).
4. Create the Pub/Sub topic, push subscription and Scheduler job pointing at the staging URL; connect the test account; send synthetic emails; run the plan's section 5 scenarios (monitoring, metadata-only request logs, labels, revocation) and the k6 script.
5. Only then, with a separate cap, the 3 end-to-end Deep Checks (L4).

**D. Rollback:** pause or delete the Scheduler job, delete the subscription and topic, remove the test account's access at <https://myaccount.google.com/connections>, delete the staging project and database.

## 10. Decisions needed

1. Accept this interim report and the transparent miss on the targets for the free engines.
2. Paid evaluation: option A, B, or B without L3, with the cap, and whether to top up DeepSeek.
3. Whether to approve the setup in section 9, step by step, starting with the OAuth permission test.
4. Whether to add an Arabic injection pattern set and Arabic phishing cues as a follow-up fix (it would be evaluated on the development set only; the held-out set has now been used once by the free engines and a re-run would be logged as a second run).
5. Whether to approve any public corpus (license and privacy review per corpus) for a second, real-mail held-out set, which is the only way to say anything about real-world accuracy.
