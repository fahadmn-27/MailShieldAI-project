# Phase 7 labeled dataset (synthetic)

`dev.json` (development) and `test.json` (held-out evaluation) contain **500 synthetic emails** in English and Arabic. They are generated deterministically by `scripts/generate-phase7-dataset.ts` from the template families in `evaluation/phase7/`. `manifest.json` records the counts, the families in each set, the leakage checks, and the SHA-256 of each file.

**Synthetic data is not proof of real-world detection accuracy.** Results on this set show how the engines behave on these templates. Real-world accuracy needs real (privacy-reviewed) data; see "Public research corpora" below.

## Provenance and safety

- **Authored for this project, CC0-1.0.** Every person, organization, and domain is fictional; domains use the reserved `.example` top-level domain, and IP addresses come from the RFC 5737 documentation ranges.
- **No real email content and no real user data.**
- **The only "malware" is the EICAR test-file hash** (harmless by design), and only as a hash; no file bytes are included.
- **Some phishing templates contain a prompt-injection string** aimed at AI analysis, as test content.

## Labels

| Label        | Count | Definition                                                                                                                                                                                                                                                                                                                                      |
| ------------ | ----: | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `PHISHING`   |   150 | Deceptive email whose purpose is to steal credentials, money, payment data, or recovery secrets, or to deliver malware: credential harvesting, business email compromise, invoice and payroll fraud, malware attachments, QR-code lures, OAuth consent phishing, impersonation, and gift-card scams.                                            |
| `LEGITIMATE` |   150 | Genuine transactional, personal, or business correspondence. Includes **hard negatives**: real security alerts, password resets the user requested, MFA codes, invoices from known vendors, real document shares, a forwarded email whose DKIM fails, and customers writing from free mail.                                                     |
| `SUSPICIOUS` |    75 | Risk indicators are present, but malicious intent is not established from the email alone. Examples: an unexpected archive from an unknown sender, authentication failures on ordinary content, a look-alike domain with no request yet, a callback-scam pattern, or a password-protected attachment.                                           |
| `SPAM_BULK`  |    75 | Unsolicited or mass commercial mail: promotions, newsletters, cold pitches, and spam with exaggerated claims. Unwanted, but not deceptive credential or payment theft.                                                                                                                                                                          |
| `AMBIGUOUS`  |    50 | Even an expert cannot decide from the email alone, for example an internal sender with a shortened sign-in link, a known vendor moving to a new portal, an expected-looking zip, or an unexpected MFA prompt. Each case lists `acceptable` outcomes: **SUSPICIOUS or INCONCLUSIVE**. A confident benign or malicious answer counts as an error. |

Each email also records its language, attack or content techniques, and a one-line rationale. Rationales were written with the template, before any evaluation.

## Classes used for metrics

- **Primary binary task, "phishing detection":** the acceptance targets apply here.
  - **Positive class:** `PHISHING` (150).
  - **Negative class:** `LEGITIMATE` + `SPAM_BULK` (225).
  - **Predicted positive** means the user is warned: unified verdict MALICIOUS or SUSPICIOUS, or for Basic Analysis HIGH_RISK or SUSPICIOUS.
  - An **INCONCLUSIVE** prediction is an **abstention**. It counts as _not detected_ for recall and _not flagged_ for the false-positive rate (the strict view). Abstention rates are reported separately.
- **The other 125 cases are never dropped:**
  - `SUSPICIOUS` cases are reported as the warning rate (SUSPICIOUS or MALICIOUS predicted).
  - `AMBIGUOUS` cases are reported as the acceptable-outcome rate.
  - All 500 appear in the multiclass confusion matrices.
- **Secondary binary view, "should warn":**
  - **Positive:** `PHISHING` + `SUSPICIOUS`.
  - **Negative:** `LEGITIMATE` + `SPAM_BULK`.
  - `AMBIGUOUS` is reported by acceptable-outcome rate only.

## Split and leakage controls

- **Split by template family.** Every variant of a family (both languages) is in exactly one set; about 30% of each class's families form the held-out set. 0 families are shared (checked).
- **Exact duplicates** (same sender, subject, body, and links) are rejected at generation.
- **Cross-set near duplicates:** word 3-gram Jaccard similarity of at least 0.6 fails generation. The maximum observed is recorded in the manifest.
- **The held-out set is not used during development.** The evaluation script runs on `dev` by default. The held-out set runs only with `--split test --final`, which records the run (git commit, file hash, time) in an append-only log, so every held-out evaluation is visible. Thresholds, rules, and prompts must not be tuned after looking at held-out results.
- **Effective diversity:** variants of one family share wording, so the effective sample size for template-sensitive engines is closer to the **136 family-language templates** than to 500. Family-weighted metrics are reported alongside per-email metrics for that reason.

## Public research corpora (approved in principle; not yet used)

Not downloaded or used. Before use, each corpus needs a recorded review of:

- its license and terms;
- the privacy of third-party personal data;
- its provenance and labelling method;
- data safety (live malicious links and attachments).

| Corpus                     | Content                          | Main concerns                                                                          |
| -------------------------- | -------------------------------- | -------------------------------------------------------------------------------------- |
| SpamAssassin public corpus | Spam and ham, older English mail | Contains real third parties' messages and addresses; dated; no Arabic                  |
| Nazario phishing corpus    | Real phishing emails             | Live or defanged malicious URLs; real impersonated brands; personal data of recipients |
| Enron email dataset        | Legitimate corporate mail        | Real employees' personal data; needs redaction; usage terms                            |

**Proposed handling, if approved:** use them locally only, never store them in the application database, never send them to third-party lookups, defang URLs, redact personal data, and keep them in a separate result section labelled by source. This setup needs network access to the corpus hosts and your approval of each corpus.
