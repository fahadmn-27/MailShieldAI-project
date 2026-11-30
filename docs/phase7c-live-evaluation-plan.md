# Phase 7c: live AI evaluation plan (Option A), for approval

Status: **plan only. No paid call has been made.** The $11.00 cap is acknowledged but not approved for spending.

Option A evaluates the four parts of the actual system on synthetic data:

1. the Behavioral AI;
2. the Indicator Engine;
3. the AI Playbook Agent;
4. the Unified Risk Engine, which combines the other three into the final verdict.

The Indicator Engine and the Risk Engine are free and local; the two AI engines call DeepSeek.

## 1. What is evaluated, and on what

All four steps use **synthetic CC0 data only**; no real email is sent to any AI provider. The agent always uses **mock security tools** (section 4).

| Step | Purpose                                                         |                     Emails | Behavioral AI       | Agent | Indicator + Risk Engine |
| ---- | --------------------------------------------------------------- | -------------------------: | ------------------- | ----- | ----------------------- |
| L1   | Diagnose the Behavioral AI on development data                  |            489 (339 + 150) | 489                 | —     | 489 (free)              |
| L2   | Check agent behaviour on development data before the final run  |             60, stratified | 60 (reused from L1) | 60    | 60 (free)               |
| L3   | Verdict stability                                               | 30 scenarios × 3 runs = 90 | —                   | 90    | 90 (free)               |
| L4   | **Final, once, logged:** all four parts on the frozen final set |                        250 | 250                 | 250   | 250 (free)              |

**L2 sample (fixed seed, recorded in the run file).** From the development data, 24 phishing, 18 legitimate, 6 suspicious, 6 spam and 6 ambiguous emails, balanced across English, Arabic and mixed text. The 60 Behavioral AI results come from L1, so L2 adds no Behavioral calls.

**L3 scenarios.** The 11 existing playbook scenarios plus 19 development emails (7 phishing, 6 legitimate, 2 suspicious, 2 spam, 2 ambiguous), each run three times. L3 measures whether repeated runs give the same verdict; the target is at least 90%.

**L4** is the only run that supports the final synthetic accuracy claim:

- It runs once, with `--final`, and is logged append-only.
- Its results are reported per engine and for the unified verdict, using the agreed definitions (positive = PHISHING; negative = LEGITIMATE + SPAM_BULK; INCONCLUSIVE counts as not detected).
- They are reported alongside the free-engine run on the same set.
- The original held-out set is not used.

**Recommended control point: stop for your review after L1–L3, before L4.** That way the final set's live run happens only after you have seen how the engines behave on development data.

## 2. Expected API calls

| Engine                                 |          Calls per email | Basis                        |  L1 |  L2 |    L3 |    L4 | Total (expected) |                                                              Upper bound |
| -------------------------------------- | -----------------------: | ---------------------------- | --: | --: | ----: | ----: | ---------------: | -----------------------------------------------------------------------: |
| Behavioral AI                          | 1 (one retry on failure) | `lib/analysis/provider.ts`   | 489 |   0 |     0 |   250 |          **739** |                                               1,478 (every call retried) |
| Playbook agent                         |                 about 14 | Phase 6.4 live run: 14 calls |   0 | 840 | 1,260 | 3,500 |        **5,600** | 8,000 (20 calls per investigation; the per-investigation cap stops more) |
| Indicator Engine, Risk Engine          |                0 (local) | —                            |   — |   — |     — |     — |                0 |                                                                        0 |
| VirusTotal, urlscan, AbuseIPDB, IPinfo |                        0 | mock tools (section 4)       |   0 |   0 |     0 |     0 |                0 |                                                                        0 |
| DeepSeek balance check                 |        1 per step (free) | —                            |   1 |   1 |     1 |     1 |                4 |                                                                        4 |

## 3. Cost per engine

**Prices you verified (USD per million tokens):**

| Window                                                | Cache hit | Cache miss | Output |
| ----------------------------------------------------- | --------: | ---------: | -----: |
| Off-peak                                              |     0.003 |       0.15 |   0.60 |
| Peak (01:00–04:00 and 06:00–10:00 UTC, Monday–Friday) |     0.006 |       0.30 |   1.20 |

**Agent:** measured in Phase 6.4 at 60,357 input tokens (40,576 cached) and 12,536 output tokens per investigation. That is **$0.0106 off-peak** and **$0.0212 at peak**.

**Behavioral AI:** estimated at about 2,000 input and 1,500 output tokens per email (prompt, email and rule findings in; a JSON report and low-effort reasoning out). That is **about $0.0012 off-peak** and **$0.0024 at peak**. The Behavioral AI has not yet been run live in Phases 6–7. The first 10 L1 calls act as a smoke test, and the estimate is updated from their reported usage before L1 continues.

| Step      |  Behavioral AI |          Agent | Step total (off-peak – peak) |   Step cap |
| --------- | -------------: | -------------: | ---------------------------: | ---------: |
| L1        |     $0.59–1.17 |              — |                   $0.59–1.17 |      $1.30 |
| L2        |              — |     $0.64–1.27 |                   $0.64–1.27 |      $1.40 |
| L3        |              — |     $0.95–1.91 |                   $0.95–1.91 |      $2.10 |
| L4        |     $0.30–0.60 |     $2.65–5.30 |                   $2.95–5.90 |      $6.20 |
| **Total** | **$0.89–1.77** | **$4.24–8.48** |              **$5.13–10.25** | **$11.00** |

- **Expected spend:** about **$5.1–5.6**, because every step runs off-peak. The upper figures assume peak prices, and the caps leave room for agents that need more calls than measured.
- **Top-up:** the last verified DeepSeek balance is about $2.02, so a top-up of about **$9–10** is needed for the full cap. The balance is checked (free) before each step, and a step does not start unless the balance covers its cap.

## 4. External service quotas

The agent uses the **mock** security backend for every step, so the four external services get **0 calls** and **no quota** is needed. The reasons:

- **The data is synthetic.** Every domain is `.example` and every IP is a documentation address, so live reputation lookups would only return "unknown". They would spend free-tier quota (VirusTotal's public API allows 4 requests per minute and 500 per day) without adding information.
- **urlscan submissions would publish URLs.** They stay disabled (no submission consent), as they are by default.
- **ANY.RUN stays inactive.**

A live-tool run is only meaningful on real data, and real email content is excluded by your instruction. If you later want a live-integration check, it should be a separate, small, consented test on staging.

## 5. Duration

| Step      |                               Calls | Concurrency | Estimate                                        |
| --------- | ----------------------------------: | ----------: | ----------------------------------------------- |
| L1        |                      489 Behavioral |           4 | about 40–60 min (15–25 s per call)              |
| L2        |                   60 investigations |           4 | about 25 min (94 s per investigation, measured) |
| L3        |                   90 investigations |           4 | about 35 min                                    |
| L4        | 250 Behavioral + 250 investigations |           4 | about 1.6–2 h                                   |
| **Total** |                                     |             | **about 3.5–4 hours** of off-peak time          |

- **Splitting the work:** the runs fit inside one weekday off-peak window (10:00–01:00 UTC) or a weekend, and can be split across days. Each step is resumable from its partial-results file.
- **Concurrency:** 4 parallel requests keeps load modest. DeepSeek does not publish a fixed rate limit, so a 429 or 5xx response gets exponential backoff, and three consecutive failures stop the step.

## 6. Budget enforcement (layered; any one layer stops spending)

1. **Off by default.** A paid run needs `--live`, an explicit `--cap-usd`, and `MAILSHIELD_PAID_EVAL=approved` set for that run only. Without them the harness runs in dry-run mode with the scripted policy and makes no network call.
2. **Balance check before each step** (free): the step is refused if the balance is below its cap.
3. **Off-peak only:** no call is started inside a peak window. The step pauses at the boundary and resumes afterwards.
4. **One shared ledger** for both AI engines: the existing `BudgetedProvider` wraps the agent, and a matching wrapper is added for the Behavioral AI.
   - Before every call, the ledger reserves the call's **worst case**: peak prices, every input token a cache miss, and the maximum output (6,000 tokens for the Behavioral AI, 4,000 per agent call). The largest agent reserve measured was $0.0078.
   - A call is refused if spent + in-flight reserves + this reserve would exceed the step cap or the $11.00 total.
   - After the call, the reserve is replaced by the cost of the usage DeepSeek reports.
5. **Per-unit caps:** at most $0.06 and 20 model calls per investigation, at most 2 attempts per Behavioral call, and output-token limits on every request.
6. **Stop conditions:** the cap is reached, three consecutive provider errors occur, or the balance is lower than expected. Every call is logged (tokens, cost, time) in the run folder. Partial results are kept, never overwritten, and resumable.
7. **Reporting:** cost is reported from DeepSeek's reported usage at the official prices, both as actual and at peak.

**Harness work (free, before any paid run):** the current scripts cover single investigations (`scripts/live-benchmark-phase64.ts`) and the free engines (`scripts/evaluate-phase7.ts`). Running all four parts over a dataset needs a combined harness that does the following:

- builds the L2 and L3 samples;
- runs the Behavioral AI, the Indicator Engine, the agent and the Risk Engine per email;
- applies the shared ledger, the off-peak gate and the stop conditions;
- logs the final run append-only.

I will build it and test it end to end in dry-run mode, with the scripted policy and no network, so the paid run only switches the providers.

## 7. Approval requested

1. The $11.00 total cap with the per-step caps above, and a DeepSeek top-up of about $9–10.
2. Whether to stop for your review after L1–L3, before the final run L4 (recommended).
3. Mock security tools for all steps (recommended), so external services get 0 calls.
