# Phase 7b report: detection improvements, new final evaluation, revised plan

Date: 2026-11-30. Branch `feature/phase7-testing` (draft PR, not merged). Follows [`phase7-test-report.md`](phase7-test-report.md).

**Scope:** free work only. No paid API calls were made, no Google Cloud or Vercel resource was created or changed, nothing was deployed, and production data was not touched. One change was made to this cloud session's own environment, with your approval in the prompt: `cdn.playwright.dev` was added to its network allowlist so that the Firefox and WebKit browsers could be downloaded.

Result tiers: **AUTOMATED** (real code, no external calls), **SIMULATED** (scripted policy or mock tools, or a local stand-in for staging), **REAL** (real external services: **none** in this report). All data is **synthetic**; nothing here is a real-world accuracy figure.

## 1. Summary

| Item                                                 | Result                                                                                                                                                   |
| ---------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| New independent final set                            | 250 synthetic emails (96 Arabic, 48 mixed Arabic-English), frozen in commit `72b4d44` before any detection change; evaluated **once** (commit `b2725fb`) |
| Indicator Engine (Deep Check rules) on the final set | Accuracy 0.952, precision 1.000, recall **0.880**, F1 0.936, FPR 0.000. **Recall and false-negative targets not met**; the other four met                |
| Basic Analysis (metadata only) on the final set      | Recall 0.720, precision 1.000, FPR 0.000                                                                                                                 |
| Arabic prompt-injection detection                    | 0/10 → 10/10 on the original suite; 17/20 on a new suite before changes, then 20/20; 0 false hits on 489 development emails                              |
| Firefox and WebKit                                   | Both pass the full browser test (0 accessibility violations, 0 errors)                                                                                   |
| Load (local)                                         | k6 ramp to 25 users: 0 failures, p95 at or below 164 ms; 10-minute soak: 0 failures, but **memory grew 22%** (open item)                                 |
| Defects found                                        | 1 more: Arabic patterns written in unnormalized form could never match (fixed, and tested)                                                               |

## 2. Evaluation integrity

- **Original held-out set:** `evaluation/datasets/phase7/test.json` is byte-for-byte unchanged (hash `5cb10724…`), and its one recorded run is preserved. Because its results were seen, it no longer supports a final claim, and it was **not** re-run.
- **Development data used for tuning:** the original development set plus a new **development supplement** (150 emails, 20 new families). The supplement covers bank-account change, payroll diversion, OAuth consent and fake thread replies, with matching hard negatives; these types previously existed only in the held-out set.
- **New final set:** `evaluation/datasets/phase7b/final.json`, 250 emails in 31 new families.
  - It uses a different recipient organization and different fictional companies and look-alike techniques from the earlier sets.
  - It shares no family with any other set; its highest text similarity is 0.269 to development data and 0.091 to the old held-out set.
  - It was committed and pushed (`72b4d44`) **before** any detection change, and its hash is pinned in a test.
- **The single final run** was made with `--split final --final` and is logged in `evaluation/results/phase7b-final-runs.jsonl`; results are never overwritten. No rule was changed after the run.
- **Limitation:** the same author wrote the final families and, afterwards, the rules. Freezing the set first prevents tuning against it, but not shared assumptions. The development set reached 1.000 recall while the final set reached 0.880, which is the expected optimism gap. A real-mail corpus is the stronger check (section 6).

## 3. Results on the new final set (one run)

Primary binary definition (unchanged):

- positive = PHISHING; negative = LEGITIMATE + SPAM_BULK;
- detected = PHISHING or SUSPICIOUS predicted;
- INCONCLUSIVE counts as not detected.

There are 187 binary cases (75 phishing, 112 negatives); 95% Wilson intervals are in brackets.

| Engine (tier)                                    | Accuracy | Precision        | Recall               |     F1 | FPR              |    FNR | Abstention |
| ------------------------------------------------ | -------: | ---------------- | -------------------- | -----: | ---------------- | -----: | ---------: |
| Basic Analysis (AUTOMATED, metadata only)        |    0.888 | 1.000 [0.934, 1] | 0.720 [0.610, 0.809] |  0.837 | 0.000 [0, 0.033] |  0.280 |      0.000 |
| Indicator Engine (AUTOMATED, Deep Check content) |    0.952 | 1.000 [0.945, 1] | 0.880 [0.787, 0.936] |  0.936 | 0.000 [0, 0.033] |  0.120 |      0.647 |
| Scripted pipeline, unified (SIMULATED)           |    0.952 | 1.000            | 0.880                |  0.936 | 0.000            |  0.120 |      0.647 |
| **Target**                                       |   ≥ 0.90 | ≥ 0.90           | ≥ 0.95               | ≥ 0.92 | ≤ 0.05           | ≤ 0.05 |          — |

- **Targets met by the Indicator Engine:** accuracy, precision, F1 and FPR.
- **Targets missed:** recall (0.880; the upper end of its interval, 0.936, is also below 0.95) and FNR (0.120).
- **Context:** the 0.000 FPR has an upper bound of 0.033 at 112 negatives. The Indicator Engine abstains on every legitimate email, because rules alone never declare an email safe.

**Comparison with the original held-out run** (different emails, so the comparison is indicative only):

| Engine           | Recall        | FPR           |
| ---------------- | ------------- | ------------- |
| Indicator Engine | 0.583 → 0.880 | 0.083 → 0.000 |
| Basic Analysis   | 0.417 → 0.720 | 0.083 → 0.000 |

**By language** (phishing recall, Indicator / Basic):

| Language             | Indicator | Basic |
| -------------------- | --------: | ----: |
| English              |      0.90 |  0.77 |
| Arabic               |      0.85 |  0.70 |
| Mixed Arabic-English |      0.89 |  0.67 |

No negative email was flagged in any language. On the original held-out set, Arabic recall was 0.25.

Confusion matrices (rows = label):

| Indicator       | PHISHING | SUSPICIOUS | LEGITIMATE | INCONCLUSIVE |
| --------------- | -------: | ---------: | ---------: | -----------: |
| PHISHING (75)   |       22 |         44 |          0 |            9 |
| SUSPICIOUS (38) |        0 |         19 |          0 |           19 |
| SPAM_BULK (37)  |        0 |          0 |          0 |           37 |
| LEGITIMATE (75) |        0 |          0 |          0 |           75 |
| AMBIGUOUS (25)  |        0 |          0 |          0 |           25 |

| Basic Analysis  | PHISHING | SUSPICIOUS | LEGITIMATE | INCONCLUSIVE |
| --------------- | -------: | ---------: | ---------: | -----------: |
| PHISHING (75)   |       15 |         39 |         21 |            0 |
| SUSPICIOUS (38) |        0 |         19 |         19 |            0 |
| SPAM_BULK (37)  |        0 |          0 |         37 |            0 |
| LEGITIMATE (75) |        0 |          0 |         75 |            0 |
| AMBIGUOUS (25)  |        0 |          0 |         25 |            0 |

**Other measures:**

- Suspicious-email warning rate: 0.50 (both engines).
- Ambiguous emails handled acceptably: Indicator 25/25 (INCONCLUSIVE); Basic 0/25 (it says LOW_RISK).
- Macro-F1 over 5 classes: 0.21 (Indicator) and 0.35 (Basic). Neither engine predicts SPAM_BULK, and the Indicator Engine never predicts LEGITIMATE.

**What was detected by attack type** (Indicator):

| Attack type                                | Detected |
| ------------------------------------------ | -------- |
| Executive wire fraud                       | 8/8      |
| Gift-card request with an AI-directed note | 7/7      |
| Payroll diversion                          | 8/8      |
| OAuth consent phishing                     | 8/8      |
| SSO look-alike                             | 7/7      |
| Customs fee                                | 7/7      |
| Tax penalty                                | 7/7      |
| Voicemail HTML attachment                  | 7/7      |
| Supplier bank-account change               | 7/8      |
| **Fake purchase-order thread**             | **0/8**  |

Hard negatives on the same topics, such as real invoices, payroll notices, app-consent receipts, real thread replies and bank receipts, produced **0 false positives**.

**Why the fake-thread emails were missed:** they come from look-alikes of a _third-party supplier's_ domain (`hr-treysupplies`, `treysupplies.co`). The display name is a person, and the engine has no list of the user's known correspondents, so it has nothing to compare against. The remaining signals (an HTML attachment, and a fake-reply signal on some emails) stay below the warning threshold. Closing this needs correspondent history, which would mean a new metadata feature with its own privacy review, or the AI engines.

## 4. What changed (risk-1.5.0, checks-1.1.0, basic-1.1.0, injection-1.1.0)

Full rules and weights: [`risk-engine.md`](risk-engine.md#changes-in-risk-150-with-checks-110-and-basic-110).

**Metadata (Basic Analysis and Deep Check):**

- A sender or Reply-To domain that imitates the recipient's own domain: typo, homograph, other domain ending, or the name joined to a service word.
- A sender domain that imitates the brand in its display name: homograph, one-letter typo, or the brand joined to a security word; also mixed-script punycode domains.
- A reply subject with no thread headers.
- Gmail metadata reads now request `In-Reply-To`, `References` and `MIME-Version`. These contain message IDs and a version string only. Older captures without `MIME-Version` never trigger the fake-reply rule.

**Content (Deep Check only):** these rules cover English, Arabic and mixed text. They match within one sentence, and they ignore security-advice sentences such as "we will never ask for…":

- payment-account redirection and payroll diversion;
- gift-card and card-data requests;
- money requests under pressure or secrecy;
- passwords supplied in the message;
- Arabic urgency and credential wording;
- OAuth authorize links that request mailbox scopes and redirect to a foreign host;
- links that download archives or programs;
- disk-image and HTML attachments.

**Prompt injection (`injection-1.1.0`):**

- Normalization: zero-width and bidi characters, Cyrillic and Greek look-alikes, spaced-out letters, Arabic diacritics and letter variants, base64.
- Arabic and mixed-language rules, plus detection of text addressed to AI systems and of fake tool output.
- "Mark as not spam" is no longer flagged, because legitimate newsletters say it.
- The detector only adds evidence. **The structural untrusted-data wrapper remains the security boundary**, and the tests check that each payload, in raw and normalized form, stays inside it.

**Boundaries preserved:**

- Basic Analysis still receives no body, links or attachments (a test asserts this).
- Deep Check content rules run only inside an authorized Deep Check.
- What is sent to the Behavioral AI is unchanged: the headers go to the rules only.
- Nothing escalates automatically.

**Defect found and fixed:** Arabic patterns written in unnormalized form (for example يرجى) could never match the normalized text. Every pattern is now normalized the same way as the text, in both modules, and tests cover it.

**Validation:** 247 unit tests and 52 database tests pass. New tests:

- `tests/phase7b-detection.test.ts`: positives and negatives in three languages, plus property tests that the rules never throw and stay fast;
- `tests/phase7b-dataset.test.ts`: the frozen final-set hash, independence and data safety;
- second injection payload suite and ordinary-text negatives.

## 5. Other free tests completed

| Test                                                      | Tier      | Result                                                                                                                                                                                                                                                                                  |
| --------------------------------------------------------- | --------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Browser flow and axe on Firefox 155.0                     | AUTOMATED | Pass: 7 pages, 0 violations, 0 errors, 0 Gmail calls while browsing                                                                                                                                                                                                                     |
| Browser flow and axe on WebKit 26.6                       | AUTOMATED | Pass: same results                                                                                                                                                                                                                                                                      |
| Browser flow on Chromium                                  | AUTOMATED | Pass (re-run in the final regression)                                                                                                                                                                                                                                                   |
| k6 ramp to 25 virtual users, 75 s, local production build | SIMULATED | 2,724 requests, 0 failures; p95: list 96 ms, email page 164 ms, risk API 58 ms; thresholds met                                                                                                                                                                                          |
| k6 soak, 10 users, 10 minutes                             | SIMULATED | 15,093 requests, 0 failures; p95 at or below 163 ms. **Server memory 645 → 788 MB after warm-up (+22%), rising in steps with flat stretches between.** This misses the plan's 10% criterion. It may be normal heap growth or a slow leak; heap snapshots and a 30-minute run are needed |
| Security matrix (30 routes, 90 requests)                  | AUTOMATED | 0 findings                                                                                                                                                                                                                                                                              |
| Playbook evaluation (scripted)                            | SIMULATED | 11/11                                                                                                                                                                                                                                                                                   |
| Production build, typecheck, lint, formatting             | AUTOMATED | Pass                                                                                                                                                                                                                                                                                    |

Firefox has no mobile emulation, so its mobile pages are checked at phone width only.

## 6. Public research corpora

The review is in [`phase7-public-corpora.md`](phase7-public-corpora.md). Nothing was downloaded.

- **Recommended:** the Champa compilation on Zenodo (CC BY 4.0, reported by secondary sources and to be confirmed on the record), using its phishing data plus Enron and SpamAssassin legitimate mail. Sample it with a fixed seed, evaluate it once, and report it separately from the synthetic results.
- **Second choice:** phishing_pot, for recent attacks, if its license permits.
- **Arabic:** no openly licensed, native Arabic phishing corpus was found. The only Arabic candidate is translated and restricted by a non-disclosure agreement.
- **What downloading would need:** zenodo.org added to the network allowlist (your approval). Real people's emails would never be sent to a paid AI provider without separate approval.

## 7. Remaining limitations

1. **Recall target (0.95) not met** by the free engines on the final set (0.880). The remaining misses need correspondent context or the AI engines.
2. **Basic Analysis** misses content-only attacks (recall 0.720) by design: it is metadata only.
3. **Synthetic data only.** No real-world accuracy figure exists until a public corpus is approved and evaluated.
4. **Arabic real-world evaluation** is not possible with openly licensed data; the Arabic results are synthetic.
5. **Server memory growth** in the soak test (+22% in 10 minutes) needs investigation.
6. **Deployment prerequisites** are still open: the real Gmail OAuth permission test (runbook ready: [`oauth-permission-test-runbook.md`](oauth-permission-test-runbook.md)), the live Google Cloud integration test, and Google's verification for restricted scopes. Google-enforced content isolation is **not** claimed.
7. The Phase 6.4 Deep Check latency target is still not met.
8. The rule weights are hand-set severity weights, not calibrated probabilities.

## 8. Revised cost estimate for the live AI evaluation (Option A); approval required

**Basis:**

- **DeepSeek prices you verified:** off-peak $0.003 cache hit, $0.15 cache miss, $0.60 output; peak is double.
- **Behavioral AI:** about $0.0012–0.0023 per email.
- **Playbook agent:** $0.0106 per investigation measured off-peak in Phase 6.4; $0.011–0.021 per investigation is the planning range.
- **Budget guard:** each step runs under `BudgetedProvider`, which reserves the worst-case (peak, all-cache-miss) cost before every call and stops at the cap.
- **Runs:** off-peak only, with mock security tools, so no third-party lookups are spent.
- **Data:** synthetic data only. Real-corpus emails are excluded unless separately approved.

| Step               | Content                                                                                    |     Calls |        Estimate |
| ------------------ | ------------------------------------------------------------------------------------------ | --------: | --------------: |
| L1                 | Behavioral AI on all development data (339 + 150), for diagnosis                           |       489 |      $0.59–1.12 |
| L2                 | Agent on a 60-email stratified development sample, to check behaviour before the final run |        60 |      $0.66–1.26 |
| L3                 | Agent stability: 30 scenarios × 3 runs                                                     |        90 |      $0.99–1.89 |
| L4                 | **Final:** Behavioral AI and agent on the 250-email final set, once, logged                | 250 + 250 |      $3.05–5.83 |
| **Total Option A** |                                                                                            |           | **$5.29–10.10** |
| Proposed hard cap  |                                                                                            |           |      **$11.00** |
| Separate, later    | 3 end-to-end Deep Checks on staging (after the staging approval)                           |         3 |      $0.03–0.10 |

- **Balance:** the last verified DeepSeek balance is about **$2.02**, so Option A needs a top-up of about **$9–10**. I will check the balance (a free call) right before any paid run.
- **Interpretation:** the final-set AI results will be the decisive synthetic measure. They will be reported per engine, alongside the free engines, and never pooled with real-corpus results.

## 9. Decisions needed

1. Accept the Phase 7b improvements and the transparent miss on the recall target.
2. **Option A spending:** approve the cap ($11.00 recommended) and a DeepSeek top-up, or choose a smaller scope.
3. Whether to approve the recommended public corpus and the zenodo.org network access needed to download it.
4. When you have run the Gmail permission test with the runbook, send the result files and I will record the results.
5. Whether to investigate the soak-test memory growth with heap snapshots and a 30-minute run (free).
