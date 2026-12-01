# Risk Engine (`risk-1.5.0`)

The Risk Engine correlates MailShield's three independent analysis engines into one explainable risk assessment. It is deterministic: the same inputs always give the same score, verdict, and explanation. It uses no model calls.

## Existing scoring (unchanged)

`lib/analysis/scoring.ts` (`hybrid-1.0.0`) computes `round(AI score × 0.75 + deterministic points)`, where findings add 4/9/16 points (LOW/MEDIUM/HIGH, capped at 40). Bands are LOW 0–39, MEDIUM 40–69, HIGH 70–100. It stays as is: stored reports, Gmail labels, and notifications keep using it. The Risk Engine stores its result separately (`RiskAssessment`) and never edits engine results.

Known limits of that formula, which the Risk Engine avoids:

- The AI analyst sees the deterministic findings, so adding both counts the same evidence twice.
- It has no notion of confirmed evidence: a confident "legitimate" AI score can outweigh a malicious file.
- It cannot tell missing checks from clean results.

## Inputs

Each engine is normalized into a **stance**, a **confidence**, and **evidence**. Nothing is altered at the source.

| Engine            | Source                                                                                                | Stance mapping                                                                                                                                                    |
| ----------------- | ----------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Behavioral AI     | latest `AnalysisReport` (classification, AI score, confidence, observed evidence, user corrections)   | PHISHING, IMPERSONATION, SCAM, MALWARE_RELATED → MALICIOUS; SUSPICIOUS → SUSPICIOUS; SPAM → SPAM; LEGITIMATE → BENIGN; UNCERTAIN → UNCERTAIN; no report → NOT_RUN |
| Indicator-based   | the report's `DeterministicFinding` rows, or the same checks recomputed locally when no report exists | HIGH/MEDIUM findings → SUSPICIOUS; LOW only or none → NO_FINDINGS. Rules alone never assert BENIGN                                                                |
| AI Playbook Agent | latest finished `PlaybookRun` (verdict, evidence, coverage)                                           | MALICIOUS_PHISHING → MALICIOUS; SPAM_BULK → SPAM; BENIGN → BENIGN; INCONCLUSIVE/UNDETERMINED → UNCERTAIN; failed, cancelled, or none → NOT_RUN                    |

## Evidence classes

Every piece of evidence is put into exactly one class:

| Class               | Meaning                                                                   | Examples                                                                                                                             |
| ------------------- | ------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| CONFIRMED_MALICIOUS | An external service flagged a real (not simulated) indicator as malicious | VirusTotal malicious file or URL, urlscan malicious, sandbox malicious                                                               |
| SUSPICIOUS          | A risk indicator, not a confirmation                                      | rule flags, verified or reported auth FAIL, look-alike URL, static HIGH finding, prompt injection, AbuseIPDB MALICIOUS or SUSPICIOUS |
| BENIGN_SIGNAL       | A positive verified result                                                | verified SPF/DKIM/DMARC PASS, CLEAN reputation                                                                                       |
| NEUTRAL             | A recorded observation with no risk weight                                | IP observed, NO_REPORTED_ABUSE, LOW_RISK, VERIFIED_ABSENCE, hashes                                                                   |
| UNKNOWN             | A check ran but produced no usable answer                                 | unseen hash, low-confidence abuse score, pending scan                                                                                |
| MISSING_CHECK       | A required check did not run                                              | playbook security gaps, an engine that did not run                                                                                   |

Simulated (mock) evidence is never CONFIRMED_MALICIOUS. It is scored at most as SUSPICIOUS and flagged as simulated.

## De-duplication

Each item maps to a **canonical key** (for example `identity:reply_to_mismatch`, `auth:dmarc`, `url:<host>:lookalike`, `file:<sha256>:reputation`). The same fact reported by several engines is **one** item. It keeps the strongest tier and lists every engine that corroborated it. Corroboration raises confidence, not score.

Tier precedence for the same key: an external service beats a verified local check, which beats a reported header or rule. A verified SPF/DKIM/DMARC PASS therefore overrides a header that claims FAIL, and that override is reported as a resolved conflict.

Behavioral evidence is free text. It is listed as context but not scored item by item, because that engine saw the deterministic findings.

## Score (0–100)

The score is a **risk severity index**: it ranks how serious the evidence is. It is not a probability that the email is phishing and is not calibrated as one (every result carries this statement in `scoreMeaning`). The weights below are severity weights chosen by hand, not measured likelihoods. Items are combined with a saturating product (the noisy-OR form), not an average and not a vote, so that more independent evidence raises severity while it can never pass 100:

1. Each SUSPICIOUS or CONFIRMED item has a weight between 0 and 1 (see the table in `lib/risk/rules.ts`; for example a look-alike URL is 0.55 and a reply-to mismatch is 0.25).
2. Items are grouped into **families**: identity, content, authentication, URL, IP, domain, attachment. Within a family, weights combine as `1 − Π(1 − w)`, then the result is **capped** (for example authentication at 0.6), so correlated signals such as SPF, DKIM, and DMARC failing together cannot inflate the score.
3. The Behavioral AI adds one term, `aiScore/100 × confidence factor` (HIGH 0.9, MEDIUM 0.7, LOW 0.5), capped at 0.6. A LEGITIMATE classification adds nothing; it never subtracts.
4. `score = 100 × (1 − Π over families (1 − family) × (1 − behavioral term))`.
5. **Precedence floor:** any CONFIRMED_MALICIOUS item raises the score to at least 90, or 95 when two different families are confirmed. Benign signals never lower the score and never offset confirmed evidence.

## Risk level, verdict, confidence, completeness

These are four separate outputs.

**Risk level** comes from the score: LOW below 40, MEDIUM 40–69, HIGH 70–89, CRITICAL when confirmed malicious evidence exists.

**Verdict** (first rule that applies):

1. CONFIRMED_MALICIOUS present → **MALICIOUS**. This holds even when only one engine ran: engines that did not run lower completeness and confidence, but never override confirmed evidence.
2. score ≥ 70 → **MALICIOUS**
3. score ≥ 40 → **SUSPICIOUS**
4. an engine says SPAM, there are no suspicious items, and score < 40 → **SPAM_BULK**
5. **BENIGN** only if all of these hold:
   - the score is below 20
   - there are no suspicious items
   - completeness is COMPLETE (all three engines ran, no missing checks, no UNKNOWN results)
   - at least one verified benign signal exists
   - there is no unresolved conflict
   - no engine says MALICIOUS or SUSPICIOUS
6. otherwise → **INCONCLUSIVE** (no threat found, but safety is not established)

**Confidence** is a heuristic **evidence-strength rating** (0–0.95, level HIGH ≥ 0.75, MEDIUM ≥ 0.5, LOW below). It says how well the evidence supports the verdict. It is not a calibrated probability that the verdict is correct, and it never reaches 1 (100%). Each result labels it `kind: HEURISTIC_EVIDENCE_STRENGTH`. It starts at 0.4, then

- adds 0.3 × the agreement credit of the three engines, divided by three (an engine that did not run cannot agree). The engines are not fully independent: the Behavioral AI is shown the Indicator findings, and the Playbook re-runs the same rules. So when the Indicator engine agrees, the Behavioral AI earns half credit, and the Playbook earns half credit unless it contributed evidence of its own (for example a DNS or reputation result)
- adds 0.3 × completeness
- adds 0.15 when confirmed evidence exists
- subtracts 0.15 per unresolved conflict

It is capped at 0.60 for an INCONCLUSIVE verdict, at 0.45 when completeness is MINIMAL, and at 0.95 always.

Every factor is listed in the result.

**Completeness** (0–100): it starts at 100, then

- subtracts 20 if the Behavioral AI did not run
- subtracts 10 if the Indicator engine did not run
- subtracts 30 if the Playbook did not finish
- subtracts 8 per missing security check (at most 40)
- subtracts 5 per UNKNOWN result (at most 20)

The level is COMPLETE when nothing is missing, PARTIAL at 50 or more, and MINIMAL below 50.

## Conflicts

A conflict is any of:

- one engine on the risky side (MALICIOUS, SUSPICIOUS) and another BENIGN
- a verified result contradicting a reported one
- a CLEAN reputation for something a local rule flagged

Each conflict is listed with the engines involved and how it was resolved:

- **Resolved by evidence precedence**, for example a confirmed malicious file beats a LEGITIMATE AI classification, or a verified PASS beats a reported FAIL.
- **Resolved toward the higher risk**, for example a CLEAN URL reputation does not cancel a look-alike domain.
- **Unresolved**: an engine says BENIGN, another raises suspicion, and no confirmed or verified evidence settles it. This lowers confidence, blocks a BENIGN verdict, and recommends human review.

A user's "not a threat" correction is shown but does not change the score.

## Changes in `risk-1.2.0`

A `domain` family (cap 0.6) holds sender and Reply-To domain reputation, used by metadata-only Basic Analysis (`domainrep:<domain>` evidence). A MALICIOUS domain verdict weighs 0.55 and a SUSPICIOUS one 0.35. Like IP reputation, a flagged domain is never CONFIRMED_MALICIOUS, because a domain can be spoofed or shared. Assessments without domain evidence are unchanged.

## Changes in `risk-1.3.0`

The AI Playbook Agent's stance is taken from a run whose validated verdict was published when its verdict stage completed (`PlaybookRun.verdictAt`, Phase 6.4), even while the post-incident documentation stage is still running or after it failed. Every evidence and verdict stage is complete at that point, and the verdict is the same backend-guarded value the finished run records. Runs that fail before their verdict stage are still `NOT_RUN`. Assessments of finished runs are unchanged.

## Changes in `risk-1.4.0`

**Defect fix (found in Phase 7).** When the same fact was reported by several sources, the higher tier always won, even when the higher-tier result had **no usable answer**. An independent SPF, DKIM, or DMARC verification that returned UNKNOWN (for example after a DNS failure or timeout) therefore replaced the receiving server's reported FAIL. The reported failure was dropped from the score, and a phishing email could fall from SUSPICIOUS to INCONCLUSIVE.

Now a conclusive result (any class other than UNKNOWN or MISSING_CHECK) always beats one with no usable result, whatever their tiers. Among conclusive results the previous rules apply unchanged: a **verified PASS still overrides a reported FAIL**, and the highest tier, then the strongest class, wins.

The defect was found by the Phase 7 development-set evaluation (scripted pipeline with knowledge-free mock tools). It is covered by a regression test and a property-based test ("adding evidence with no usable result never lowers the score or removes a warning") in `tests/phase7-risk.test.ts`; both fail on `risk-1.3.0` and pass on `risk-1.4.0`. Assessments without such conflicting duplicates are unchanged.

## Changes in `risk-1.5.0` (with `checks-1.1.0` and `basic-1.1.0`)

Phase 7b adds rules for attacks that the earlier rules could not see. Every new weight is a hand-chosen severity weight, like the existing ones, and was set on the development data only (`evaluation/datasets/phase7/dev.json` plus `evaluation/datasets/phase7b/dev-supplement.json`). Assessments without these findings are unchanged.

| Canonical key                 | Family     | Weight | Rule (`lib/analysis/signals.ts`, `lib/analysis/deterministic.ts`)                                                                                                                                                                  | Available to                       |
| ----------------------------- | ---------- | -----: | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------- |
| `identity:sender_lookalike`   | identity   |   0.45 | Sender or Reply-To domain imitates a recipient's domain (typo, homograph, other ending, service-word combination) or the brand in the display name (homograph, one-letter typo, brand plus a security word); mixed-script punycode | Basic and Deep Check               |
| `identity:fake_reply`         | identity   |   0.15 | Reply subject without In-Reply-To or References, judged only when the capture includes thread headers                                                                                                                              | Basic and Deep Check               |
| `content:payment_redirection` | content    |   0.45 | One sentence names a bank account or IBAN, a change, and a payment (English, Arabic, mixed); security-advice sentences are ignored                                                                                                 | Deep Check (subject also in Basic) |
| `content:payroll_diversion`   | content    |   0.45 | The same for salary or payroll accounts                                                                                                                                                                                            | Deep Check (subject also in Basic) |
| `content:gift_card_request`   | content    |   0.45 | Gift cards with a request or codes                                                                                                                                                                                                 | Deep Check                         |
| `content:card_data_request`   | content    |    0.4 | Asks to confirm or enter card details (advice ignored)                                                                                                                                                                             | Deep Check                         |
| `content:bec_request`         | content    |    0.4 | A money request in a sentence, and urgency, secrecy, or unavailability in the message                                                                                                                                              | Deep Check                         |
| `content:password_in_message` | content    |   0.15 | The message supplies a password (often for a protected archive)                                                                                                                                                                    | Deep Check                         |
| `url:<host>:oauth_consent`    | url        |   0.55 | An OAuth authorize link requesting mailbox, file, or offline scopes whose redirect leaves the provider                                                                                                                             | Deep Check                         |
| `url:<host>:file_download`    | url        |    0.3 | A link to an archive, disk image, or program                                                                                                                                                                                       | Deep Check                         |
| `file:<id>:disk_image`        | attachment |   0.45 | ISO, IMG, VHD, VHDX attachment                                                                                                                                                                                                     | Deep Check                         |
| `file:<id>:html_file`         | attachment |    0.3 | HTML, HTM, SHTML, XHTML, SVG attachment                                                                                                                                                                                            | Deep Check                         |

Arabic urgency and credential wording now maps to the existing `content:urgency_credentials` (0.2). Arabic text and patterns are normalized identically (diacritics, tatweel, alef, yaa, taa marbuta, hamza seats).

**Metadata boundary.** Basic Analysis still receives no body, links, or attachments. It uses the sender, Reply-To, recipients (To, Cc), subject, and thread headers. Gmail metadata reads now also request `In-Reply-To`, `References`, and `MIME-Version`, which contain message IDs and a version string only. A capture without `MIME-Version` (older metadata captures) is treated as not knowing the thread headers, so the fake-reply rule never fires on it.
