# Phase 6.4: performance and cost optimization

**No paid API calls were made.** All new measurements come from local runs on mocked and recorded data. Results are labelled as one of:

- **Measured locally:** production agent code, the scripted reference policy, and mock tools. Tokens are estimated from request size and latency is simulated.
- **Recorded live:** unchanged files in `evaluation/results/`.
- **Simulated:** values produced by the latency and token model described below.
- **Estimated live:** a projection. It has not been measured; that needs a live benchmark, which requires your approval.

Reproduce with `npm run benchmark:performance`. Raw data is in [`evaluation/benchmarks/phase6.4/results.json`](../evaluation/benchmarks/phase6.4/results.json).

## 1. Profile of the recorded baseline (recorded live)

The recorded DeepSeek investigation (`2026-11-30-live-agent-deepseek`) took 116.5 s and 40 model calls. It used 195,921 input and 16,067 output tokens (211,988 in total), for an estimated $0.0781.

| Stage               | Input tokens | Output tokens | Tools the agent called first                                   |
| ------------------- | -----------: | ------------: | -------------------------------------------------------------- |
| report_intake       |        8,091 |         1,293 | metadata, original message, user interaction                   |
| initial_triage      |       15,976 |         1,152 | metadata **again**, body, user interaction, indicator rules ×2 |
| header_analysis     |       16,612 |         2,232 | headers, Received chain, receiver results, then DNS + IP       |
| url_analysis        |       17,164 |         1,252 | list URLs, then inspect, then reputation                       |
| attachment_analysis |       46,130 |         2,722 | list, hashes, then static scan, hash reputation, sandbox       |
| verdict             |       48,210 |         3,898 | all findings, similar messages                                 |
| post_incident       |       43,738 |         3,518 | IOC recorder; one report **rejected** (over 2,000 chars)       |

The bottlenecks found:

1. **Model round trips.** Each stage is a fresh conversation of about 5–6 model turns, and every turn re-sends the whole conversation, so input tokens grow with the square of the number of turns. The first turn of every stage only listed local data (inventory tools) before the agent could decide anything.
2. **Repeated prose.** `get_investigation_findings` returns every earlier action's summary (up to 800 characters each, 26 actions). It is the main reason the last three stages used about 45k input tokens each (70% of the total).
3. **Verbose output and rejected calls.** Long summaries and a rejected 2,000+ character report cost tokens and an extra turn.
4. **Serial execution.** Tool calls in one turn ran one after another. The Deep Check ran the Behavioral AI to completion before starting the Playbook. The verdict was shown only after the documentation stage finished.

## 2. What changed

Every agent optimization is a switch in `lib/playbook/agent/tuning.ts`. `PLAYBOOK_AGENT_TUNING=baseline` restores the previous behaviour, and the benchmark runs both modes on the same code.

| #   | Change                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | Requirement |
| --- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------- |
| 1   | **Pre-collected local inventory.** Before the first model call of a stage, the backend runs that stage's local, read-only inventory tools (listing, parsing, local rules and scans) in parallel. These are recorded in the audit trail as `SYSTEM` calls and `TOOL_CALLED` events with `prefetchedBy: SYSTEM`. External lookups, reading the body, URL and sandbox submissions, every recorded action, every decision, and the verdict remain the agent's choices (`NEVER_PREFETCH`, tested).                                                            | 2, 3, 10    |
| 2   | **Concurrent tool calls.** Independent data-tool calls in one turn run concurrently (at most 4 at a time). Their effects, audit records, and results are applied in the agent's order, and records are still validated after the data they depend on. The existing per-service rate limiter still applies to every call.                                                                                                                                                                                                                                 | 2           |
| 3   | **Batching guidance.** Prompt `playbook-agent-1.1.0` keeps every rule of 1.0.4 word for word (tested). It adds: use pre-collected results, put independent calls in one turn, record and complete as soon as results allow, keep text short, and "never skip a check to save a turn".                                                                                                                                                                                                                                                                    | 3, 6        |
| 4   | **Compact, structured context.** The brief uses compact JSON. Earlier stages appear as structured results (decision, verdict, per-action outcome and assessment, mandatory gaps, a 240-character summary) plus an evidence ledger (`key`, observation, source, short value). Null fields are dropped from tool results. Earlier action summaries in `get_investigation_findings` are shortened to 160 characters for the model. **Email content inside the untrusted-data wrapper is never shortened**, and the wrapper and its warning are always kept. | 4, 11       |
| 5   | **Stored evidence unchanged.** Evidence, actions, gaps, tool calls, events, and stage outputs are stored exactly as before. Compaction affects only what the model sees.                                                                                                                                                                                                                                                                                                                                                                                 | 5           |
| 6   | **No redundant calls.** An agent call identical to a pre-collected one returns the stored result (`REUSED_PRECOLLECTED`) without running again. `write_report` gets backend-generated facts (verdict, flagged evidence, coverage gaps, proposed actions), so the model writes only a short narrative.                                                                                                                                                                                                                                                    | 6           |
| 7   | **Caching.** The existing reputation cache (IP and domain 24 h, URL 6 h, file hash 7 days, not found 1 h) is unchanged and measured below. Provider prompt-cache hits are now recorded (`cachedInputTokens`). They are priced lower only if `DEEPSEEK_CACHED_INPUT_USD_PER_MILLION` is set; otherwise estimates stay at the conservative cache-miss price.                                                                                                                                                                                               | 7           |
| 8   | **Early verdict.** When the verdict stage completes, the backend-guarded verdict is published (`PlaybookRun.verdictAt`, event `VERDICT_AVAILABLE`), and the risk assessment and Gmail label are updated immediately. The email page shows **"Verdict ready · report in progress"** while documentation finishes. A documentation failure afterwards keeps the verdict. A run that fails before its verdict stage stays `INCOMPLETE`. Risk Engine `risk-1.3.0` accepts a published verdict.                                                               | 8           |
| 9   | **Deep Check concurrency.** The Playbook run starts and is driven before the Behavioral AI runs, so the two independent engines run at the same time under the same authorization.                                                                                                                                                                                                                                                                                                                                                                       | 2           |
| 10  | **Authorization check before tools.** The Deep Check authorization is re-checked before each turn's tool calls, as well as before each model call.                                                                                                                                                                                                                                                                                                                                                                                                       | 11          |

Unchanged: all seven stages in strict order, the three engines, the unified Risk Engine, every guardrail (no evidence from the model, PERFORMED only after a successful tool call, CLEAN only with clean external evidence, BENIGN blocked by gaps or UNKNOWN evidence), consent checks (re-read before every stage), prompt-injection handling, and metadata-only Basic Analysis.

## 3. Results on identical scenarios (measured locally, simulated latency)

These are means over the 11 evaluation scenarios. Both modes ran the same scripted reference policy on the same mock tools. The policy follows each prompt: separate turns under 1.0.4, batched turns under 1.1.0.

| Metric                                  | Baseline | Optimized |        Change |
| --------------------------------------- | -------: | --------: | ------------: |
| Total investigation duration            |   45.2 s |    26.5 s |      **−41%** |
| Time to validated verdict               |   39.0 s |    23.7 s |      **−39%** |
| Model calls                             |     24.7 |       9.7 |      **−61%** |
| Input tokens (estimated)                |   76,664 |    32,834 |      **−57%** |
| Output tokens (estimated)               |    4,037 |     3,435 |          −15% |
| Estimated cost (peak cache-miss rates)  |  $0.0278 |   $0.0140 |      **−50%** |
| Input that repeats a cached prefix      |      78% |       48% | (fewer turns) |
| External tool calls                     |      2.9 |       2.9 |     identical |
| Local tool calls (incl. pre-collected)  |     16.7 |      17.7 |  +1 (headers) |
| Rejected or invalid agent actions       |        0 |         0 |               |
| Accuracy                                |    11/11 |     11/11 |               |
| Actions recorded                        |    26/26 |     26/26 |               |
| Evidence items                          |     12.6 |      12.6 |     identical |
| Mandatory coverage gaps (all scenarios) |        8 |         8 |     identical |

**Verdict consistency:** for all 11 scenarios the baseline and optimized runs produce the same verdict, the same evidence keys, the same mandatory gaps, and the same external calls per service. A unit test enforces this on every run.

Per stage (mean simulated duration and model calls):

| Stage               | Baseline | Optimized | Calls (baseline → optimized)     |
| ------------------- | -------: | --------: | -------------------------------- |
| report_intake       |    5.1 s |     2.5 s | 3 → 1                            |
| initial_triage      |    5.3 s |     3.8 s | 3 → 2 (the agent reads the body) |
| header_analysis     |    8.4 s |     5.5 s | 4 → 2                            |
| url_analysis        |    6.9 s |     4.6 s | 3.5 → 1.5                        |
| attachment_analysis |    6.0 s |     3.6 s | 3.2 → 1.2                        |
| verdict             |    7.3 s |     3.7 s | 4 → 1                            |
| post_incident       |    6.1 s |     2.7 s | 4 → 1 (after the verdict)        |

### Cache effectiveness (measured locally: real live backend and cache, fake HTTP)

| Same investigation (`multiple_indicators`)       | HTTP requests to reputation services |
| ------------------------------------------------ | -----------------------------------: |
| First investigation                              |                                    4 |
| Repeated within freshness                        |                                **0** |
| Repeated after 25 h (IP and URL entries expired) |                                    3 |

Freshness is respected: expired entries are fetched again, while the file-hash result (7-day TTL) is still reused.

### Basic Analysis

The metadata-only engine takes **0.05 ms** (measured locally). The estimated end-to-end time is **≈1.1 s** with reputation lookups and **≈0.4 s** without. The lookups already ran in parallel before this phase. This assumes a 300 ms Gmail metadata read, the slowest lookup at 700 ms, and 60 ms for database writes. Target: 1–5 s.

## 4. Estimated live performance (not measured)

Two methods are used, and the range between them is the honest estimate.

- **Ratio:** the recorded run multiplied by the locally measured optimized/baseline ratios. It takes no credit for shorter text.
- **Bottom-up:** assumes the live model batches as instructed, like the reference policy. It adds about 1.5 extra turns for rejections, at the recorded 400 output tokens and about 2.6 s per call, and about 4 s of parallel tool time.

| Metric                    | Recorded live baseline | Estimated optimized (bottom-up – ratio) | Target          |
| ------------------------- | ---------------------: | --------------------------------------: | --------------- |
| Total duration            |                116.5 s |                                 33–68 s | 20–35 s         |
| Time to validated verdict |   116.5 s (end of run) |                                 30–61 s | (verdict first) |
| Model calls               |                     40 |                                   11–16 | 4–8             |
| Total tokens              |                211,988 |                          ≈55,000–90,000 | 40,000–60,000   |
| Estimated cost            |                $0.0781 |                            $0.020–0.033 | $0.01–0.02      |

Applying the same ratios to the 10-scenario live run (`2026-11-29-deepseek-flash`, mock tools; mean 95.5 s, 34 calls, 171,919 input and 14,725 output tokens) gives about 56 s, 13 calls, 73.6k input and 5.8k output tokens, and $0.029 per investigation.

**Targets:**

- **Basic Analysis:** met.
- **Cost, tokens and duration:** reachable at the bottom-up end of the range.
- **Model calls (4–8):** not reached. The seven stages each need at least one agent turn, and stages with external lookups need two (look up, then interpret), so the floor is about 9–10 calls without removing stages or the agent's decisions. That would conflict with requirements 9 and 10, so it was not done.
- **Deep Check time to verdict:** the Behavioral AI no longer sits on the critical path. Its latency was not recorded, so that gain is not quantified.

## 5. Assumptions

- Tokens are estimated at 3.5 characters per token from the exact JSON a Chat Completions provider would receive (system prompt, tool schemas, conversation).
- Rates are $0.30 per million input and $1.20 per million output tokens, the peak cache-miss basis of the recorded runs.
- Simulated model latency is 1.0 s per call, plus 4 ms per output token, plus 0.02 ms per input token. This reproduces the recorded 116.5 s from its recorded counts.
- Simulated tool latency (ms): DNS 400, IP 700, domain 500, URL 2,500, file hash 800.

## 6. Live benchmark (needs your approval)

One optimized live investigation of the same synthetic email as the recorded run would measure the real numbers. Its estimated cost is **$0.020–0.033**. The remaining DeepSeek budget is **$0.0261**, so the run could hit the hard cap (`BudgetedProvider` refuses calls past the limit) and end incomplete. Options:

- (a) Approve a cap of $0.04.
- (b) Run with the $0.026 cap and accept a possible early stop.
- (c) Skip the live run.

Nothing will run without your approval.

## 7. Live benchmark (recorded 2026-11-30; approved cap $0.04)

**Outcome: the run did not complete.** The budget guard refused a model call inside the verdict stage, after 14 model calls and 76.3 s. As instructed, nothing was retried. Raw output: [`evaluation/results/2026-11-30-live-agent-deepseek-optimized`](../evaluation/results/2026-11-30-live-agent-deepseek-optimized/summary.json).

Conditions:

- **Same as the recorded baseline:** identical synthetic email, live DeepSeek `deepseek-flash` agent, live VirusTotal, urlscan.io (private), AbuseIPDB, IPinfo Lite and DNS over HTTPS, a fresh (cold) lookup cache, file upload off, ANY.RUN inactive.
- **Optimized code:** prompt `playbook-agent-1.1.0`, tuning optimized.
- **Before any paid call:** the account balance ($2.03) was verified, and a cap check refused the first call (0 calls, 0 tokens, $0, no external requests).

| Metric                                             |                          Recorded baseline (full run) |                                                            Live optimized (stopped inside stage 6) |
| -------------------------------------------------- | ----------------------------------------------------: | -------------------------------------------------------------------------------------------------: |
| Duration                                           |                                               116.5 s |                                                                           76.3 s until the refusal |
| Time to validated verdict                          |                                         116.5 s (end) |                                                                                    **not reached** |
| Model calls                                        |                                                    40 |                                                                                                 14 |
| Input tokens                                       |                                               195,921 |                                          61,260 (38,272 = 62% served from DeepSeek's prompt cache) |
| Output tokens                                      |                                                16,067 |                                                                                             11,241 |
| Total tokens                                       |                                               211,988 |                                                                                             72,501 |
| Estimated cost (peak, cache hits priced as misses) |                                               $0.0781 |                                                                                            $0.0319 |
| Provider-reported cost                             |                                          not recorded | not available per call; balance $2.03 → $2.03 (2-decimal display, so under ~$0.01 actually billed) |
| External requests                                  | DNS 3, AbuseIPDB 1, IPinfo 1, VirusTotal 2, urlscan 3 |                                                                                      **identical** |
| Lookup cache                                       |                                          cold (fresh) |                                                                             cold: 5 misses, 0 hits |
| Final verdict                                      |                                    MALICIOUS_PHISHING |                                         none (no verdict published; nothing shown as Deep Checked) |
| Behavioral AI                                      |                                               not run |                               not measured: its worst case ($0.0162) did not fit the remaining cap |

**Like-for-like comparison.** The baseline's first five stages alone used 103,973 input and 8,651 output tokens. The optimized run covered those five stages plus part of the verdict stage with **41% fewer input tokens** (61,260), but **30% more output tokens** (11,241). Output averaged about 800 tokens per call, against 400 in the baseline. The live model wrote much more text than the short-text rules ask for. Possibly reasoning tokens were also counted as output; this was not verified. It also used more turns than the scripted policy: 14 calls by the verdict stage, against about 7 for the scripted policy.

**Why the guard stopped it.** The guard assumes peak cache-miss prices, prices cache hits as misses, and keeps a worst-case reserve of about $0.0085 per call. It therefore refused the next call at an estimated $0.0319 spent. DeepSeek's actual charge was much lower: the balance stayed at $2.03.

**What was lost.** The script built its per-stage report only from a finished investigation, so per-stage duration, calls, rejected actions and evidence completeness were not recorded for this stopped run. The script now records each stage as it completes; that fix was made afterwards, without another paid run. Detection quality cannot be assessed from a run without a verdict.

**Safety held.** The cap was never exceeded, no verdict was invented, and in the app the same stop would leave the email at its preliminary Basic label ("Deep Check did not finish").

**Spend.** Conservative upper bound $0.0319. The cumulative upper bound is $0.9739 + $0.0319 = $1.0058, within the approved $1.0139. The exact amount billed is on the DeepSeek usage page.

**Revised live estimate.** Completing stages 6–7 would likely need 2–4 more calls, for roughly 16–18 calls, about 85–95 s, and $0.038–0.045 at peak cache-miss pricing (lower when cache hits are billed at DeepSeek's cache rate). Against the original baseline that is still a clear reduction in calls, tokens and cost. It is **above** the bottom-up estimate in section 4: the live model's verbosity and extra turns were underestimated, and the 20–35 s and $0.01–0.02 targets are not met live.

## 8. Second live benchmark: completed (recorded 2026-11-30 17:15 UTC; approved cap $0.06)

**Outcome: completed with a validated verdict, MALICIOUS_PHISHING (HIGH).** Raw output: [`evaluation/results/2026-11-30-live-agent-deepseek-optimized-2`](../evaluation/results/2026-11-30-live-agent-deepseek-optimized-2/summary.json) (`summary.json`, `partial.json`, `transcript.md`).

Conditions:

- **Same as the baseline:** identical synthetic email; live `deepseek-flash` with DeepSeek's default thinking configuration (thinking on, high effort; unchanged so the comparison holds); live VirusTotal, urlscan.io (private), AbuseIPDB, IPinfo Lite and DNS; **a fresh (cold) lookup cache**; file upload off; ANY.RUN inactive; one run, no retry.
- **Before the run:** the balance was checked ($2.02) and a free cap check refused the first call (0 calls, $0, no external requests). The full local regression passed.

### Results against the baseline

| Metric                                                         |                                     Recorded baseline |                                              Optimized live (cold lookup cache) | Change |
| -------------------------------------------------------------- | ----------------------------------------------------: | ------------------------------------------------------------------------------: | -----: |
| Total Playbook duration                                        |                                               116.5 s |                                                                      **93.9 s** |   −19% |
| Time to validated verdict                                      |                                  116.5 s (end of run) |                                                                      **81.0 s** |   −30% |
| Model calls                                                    |                                                    40 |                                                                          **14** |   −65% |
| Input tokens                                                   |                                               195,921 |                                                                          60,357 |   −69% |
| of which DeepSeek prompt-cache hits                            |                                          not recorded |                                                                    40,576 (67%) |        |
| Output tokens                                                  |                                                16,067 |                                                                          12,536 |   −22% |
| of which reasoning (reported)                                  |                                          not recorded |                                                                     3,819 (30%) |        |
| Total tokens                                                   |                                               211,988 |                                                                      **72,893** |   −66% |
| Cost, like-for-like basis (all input at peak cache-miss price) |                                               $0.0781 |                                                                     **$0.0332** |   −58% |
| Cost from reported usage, official prices, this run (off-peak) |                                                     — |                                                                         $0.0106 |        |
| Same, if run at peak hours                                     |                                                     — |                                                                         $0.0212 |        |
| External requests                                              | DNS 3, AbuseIPDB 1, IPinfo 1, VirusTotal 2, urlscan 3 | DNS 3, AbuseIPDB 1, IPinfo 1, VirusTotal 2, urlscan **5** (more result polling) |        |
| Lookup cache                                                   |                                                  cold |                                                          cold: 5 misses, 0 hits |        |
| Rejected agent actions                                         |                                                     3 |                                                                           **0** |        |
| Actions recorded                                               |                                                 26/26 |                                                                           26/26 |        |
| Evidence                                                       |                                              21 items |                              **identical keys and observations in every stage** |        |
| Coverage gaps                                                  |                  sandbox (optional, consent required) |                                                                       identical |        |
| Final verdict                                                  |                             MALICIOUS_PHISHING (HIGH) |                                                       MALICIOUS_PHISHING (HIGH) |        |

How the improvements should be attributed:

- **Agent optimizations:** the like-for-like cost change ($0.0781 → $0.0332) and the reductions in calls and tokens. Both runs started with a cold external lookup cache, so lookup caching contributed nothing here.
- **Not the agent's doing:**
  - The lower actual price comes from **off-peak timing** (about half the price).
  - **DeepSeek's prompt cache** (67% of input at the cache-hit price) is a provider feature. The optimizations' stable prompt prefix helps it, but the baseline's cache-hit share was not recorded, so the saving is not claimed for the agent.

### Per stage

| Stage               |   Duration | Calls |  Input (cached) | Output | Agent tool choices                                                                |
| ------------------- | ---------: | ----: | --------------: | -----: | --------------------------------------------------------------------------------- |
| report_intake       |      5.0 s |     1 |   2,596 (1,408) |    968 | none needed (inventory pre-collected)                                             |
| initial_triage      |      7.1 s |     2 |   6,349 (4,480) |  1,092 | read_email_content                                                                |
| header_analysis     |     12.8 s |     3 | 13,944 (11,136) |  2,133 | verify_email_authentication + lookup_ip_reputation (one turn)                     |
| url_analysis        | **34.3 s** |     3 |  11,827 (8,576) |  1,098 | check_url_reputation (**about 31 s waiting for urlscan's private scan result**)   |
| attachment_analysis |      7.7 s |     2 |   9,245 (6,144) |  1,593 | lookup_file_hash + submit_to_sandbox (one turn; sandbox unavailable, ANY.RUN off) |
| verdict             |     13.9 s |     1 |   4,971 (1,280) |  3,089 | submit_verdict + propose_actions + all records + completion in one turn           |
| post_incident       |     13.0 s |     2 |  11,425 (7,552) |  2,563 | write_report + propose_actions                                                    |

### Full Deep Check

The Behavioral AI was measured separately after the Playbook, because its worst case fitted the cap: **9.4 s**, 1,910 input and 1,441 output tokens, classification PHISHING, $0.0012 at the off-peak official price.

The Deep Check now runs it concurrently with the Playbook, so the full Deep Check is derived as max(9.4 s, Playbook):

- time to validated verdict about **81 s**
- complete about **94 s**

The baseline's Deep Check would have been about 9.4 s + 116.5 s ≈ 126 s, because it ran the two engines one after the other. These Deep Check figures are derived from two measured parts; the engines were not measured running concurrently.

### Why output per call is high (questions 1–2, now answered with reported data)

- **Reasoning:** reasoning tokens are reported and included in `completion_tokens`. They were 3,819 of 12,536 output tokens (30%).
- **Visible output:** the rest is the tool-call arguments, which are JSON with long natural-language fields (about 2.5 characters per token). The verdict turn alone produced 3,089 tokens (a rationale plus 12 proposed actions) and the report turn 1,891.
- **Raw reasoning text never kept:** `reasoning_content` (15,426 characters in total) was replayed to DeepSeek within each stage, as its documentation requires for tool calling, and never stored. Only its length is recorded; a test enforces this.

### Remaining unnecessary turns (question 6)

Three of the 14 calls were avoidable:

- **Calls 6 and 9:** the model recorded every action in one turn and called `complete_stage` alone in the next.
- **Call 14:** in post-incident, the model split its records across two turns.

Together they add about 15k input tokens and roughly 5 s. Every other turn is structurally needed: one per stage, plus one for each stage that waits for an external lookup.

A further option, not implemented and needing your decision: accept an optional completion inside the last `record_action` turn, or normalize decisions for stages without a decision question (the model answered "YES" instead of "NOT_APPLICABLE" for intake, triage and post-incident, which is cosmetic and affects no verdict, gap or label).

### Reasoning effort (documented, not changed for this benchmark)

Reasoning was 30% of output tokens and about $0.0046 at peak prices (about 22% of the peak cost). Since latency follows output length, it is also roughly 10–15 s of the run.

- **Low effort** (`reasoning_effort: "low"`) for the mechanical stages (report_intake, post_incident documentation) is the safest candidate.
- **Disabling thinking** (`thinking: {type: "disabled"}`) would save more, but it may reduce judgment quality. It should not be applied to the header, URL, attachment, or verdict stages without a controlled comparison.
- **Stage-specific effort** fits the existing per-stage sessions.

Each needs its own live A/B run (approval required) before adoption.

### Spend

| Item                                       | Basis                                             |  Amount |
| ------------------------------------------ | ------------------------------------------------- | ------: |
| Playbook, conservative pre-call basis      | all input at peak cache-miss price                | $0.0332 |
| Behavioral AI, conservative pre-call basis | all input at peak cache-miss price                | $0.0023 |
| Combined, conservative (cap $0.06)         |                                                   | $0.0355 |
| Playbook, actual                           | official off-peak prices with reported cache hits | $0.0106 |
| Behavioral AI, actual                      | official off-peak prices                          | $0.0012 |

The DeepSeek balance showed $2.02 before and after (2-decimal display).

### Remaining latency

Of the 81 s to verdict, about 31 s is urlscan.io's private scan, which is an external service. Model time is roughly 45–50 s over 13 calls.

**Targets.** Of the targets (20–35 s, 4–8 calls, 40–60k tokens, $0.01–0.02):

- **Met:** cost at actual prices ($0.0106 off-peak; $0.0212 at peak, just above the range).
- **Close:** tokens (72.9k).
- **Not met:** calls (14) and latency (81–94 s).

The largest remaining items are the urlscan wait, the three avoidable turns, and the verdict and report output. None was removed by skipping a check.

## 9. Final status, remaining bottlenecks, and future work

### Targets: what was and was not achieved

| Target                       | Status                               | Measured                                                                                     |
| ---------------------------- | ------------------------------------ | -------------------------------------------------------------------------------------------- |
| Basic Analysis 1–5 s         | **Met (estimated)**                  | Engine 0.05 ms measured; end-to-end ≈1.1 s estimated from assumed Gmail and lookup latencies |
| Deep Check 20–35 s           | **Not achieved**                     | Playbook 93.9 s complete, 81.0 s to validated verdict (live, measured)                       |
| 4–8 model calls              | **Not achieved**                     | 14 (live). The structural floor without removing stages or agent decisions is about 9–10     |
| 40,000–60,000 tokens         | **Not achieved (close)**             | 72,893 (live)                                                                                |
| $0.01–0.02 per investigation | **Met off-peak; just above at peak** | $0.0106 off-peak, $0.0212 at peak (official prices, reported cache hits)                     |

**The original latency target was not achieved.** The live investigation is 19% faster overall and reaches its verdict 30% sooner, but it remains about 2.5–4 times the 20–35 s target.

**The full Deep Check latency is an estimate, not a direct measurement.** The Behavioral AI (9.4 s) and the Playbook (93.9 s) were measured in separate steps of the same benchmark. The roughly 94 s figure for a full Deep Check assumes they overlap as the code now runs them. No end-to-end Deep Check (web request, database, both engines concurrently) was measured live.

Section 4's earlier "estimated live" ranges are superseded by the measured results in section 8.

### Remaining latency bottlenecks (from the live per-call log)

| Bottleneck                          | Cost in the live run                                                     | Opportunity                                                                                                                                                                                                                                                                                                                                                                                                 |
| ----------------------------------- | ------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| urlscan.io private scan result wait | about 31 s of the 34.3 s URL stage, on the critical path to the verdict  | (a) submit the scan earlier and collect the result later in the investigation, so other stages run while urlscan works; (b) a shorter `URLSCAN_POLL_BUDGET_MS`, with an unfinished scan recorded as a coverage gap (never as safe); (c) reuse fresh cached results (6 h TTL) for repeat URLs. (a) changes the stage flow and needs design review; (b) trades completeness for time and needs your decision. |
| Avoidable model turns               | 3 of 14 calls (calls 6, 9, 14), about 15k input tokens and 5 s           | Accept stage completion in the same turn as the last records (already allowed; the model did not always do it). Options: a stronger prompt rule; returning a compact "all actions recorded: complete now" hint with record results; or letting the agent attach its completion to its final `record_action` batch. The agent's decision and summary stay its own in all of them.                            |
| Reasoning tokens                    | 3,819 output tokens (30%), about 10–15 s and about 22% of peak cost      | Stage-specific reasoning effort: `reasoning_effort: "low"` for report_intake and post_incident (mechanical). Keep the default high effort for header, URL, attachment and verdict analysis. Disabling thinking only after a controlled comparison shows no loss of detection quality. Each needs an approved live A/B run.                                                                                  |
| Verdict and report output           | 3,089 and 1,891 output tokens (12 proposed actions, long rationale)      | Cap proposals (for example 6) and rely on the backend-generated report facts. The advertised text limits are already tightened; actual lengths should be checked in the next live run.                                                                                                                                                                                                                      |
| Sequential stages                   | Every stage waits for the previous one by design (strict playbook order) | Not changed. Running header, URL and attachment analysis concurrently would change the playbook's ordering guarantees and needs a separate decision.                                                                                                                                                                                                                                                        |

### Fixed during the final review

The model answered "YES" for stages that have no decision question. **The backend now records `NOT_APPLICABLE` deterministically for those stages** and keeps the model's answer as `decisionAsProposed` in the stage output and the `AGENT_STAGE_COMPLETED` event for audit. The decision is used only for display and as context for later stages: the verdict guard, gap evaluation, Risk Engine, and Gmail labels never read it. A test confirms that a model answering "YES" everywhere yields the same verdict, evidence, and gaps on all 11 scenarios.

## 10. Final security, privacy, and regression review

| Boundary                           | Status and evidence                                                                                                                                                                                                                                                                                   |
| ---------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Metadata-only Basic Analysis       | Unchanged. Import boundaries (ESLint), canary tests, and the browser test (0 Gmail calls while browsing; one `format=full` read only for the user-started Deep Check). The new Deep Check state helper lives outside `lib/deep-check/`, so the automatic path still cannot import Deep Check modules. |
| Pre-collection                     | Only local, read-only inventory tools; `NEVER_PREFETCH` (external lookups, body reads, submissions) is enforced by test; no external request happens before the agent's first model call (test); audited as SYSTEM calls.                                                                             |
| Deep Check authorization           | Re-checked before every model call and now also before each turn's tool calls; revocation mid-stage tested under both tunings.                                                                                                                                                                        |
| Consent                            | Re-read before every stage (AI and lookups); label consent re-checked before every Gmail write; ANY.RUN inactive (live script refuses to run with its key).                                                                                                                                           |
| Evidence validation and guardrails | Unchanged: the model cannot create evidence; PERFORMED needs a successful call; CLEAN needs clean external evidence; BENIGN is blocked by gaps or UNKNOWN evidence. 0 rejected actions live.                                                                                                          |
| Prompt injection                   | Every rule of the baseline prompt is kept verbatim (test). Email content is never shortened by compaction, and the untrusted-data wrapper is always kept (test).                                                                                                                                      |
| Reasoning text                     | `reasoning_content` is replayed to DeepSeek within a stage as required, and never stored, logged, or shown; only its length is recorded (test with a canary).                                                                                                                                         |
| Early verdict and labels           | "Deep Checked" (badge and Gmail label) only after a validated verdict; runs in progress or stopped before the verdict keep the preliminary Basic label (DB tests).                                                                                                                                    |
| Budget                             | A worst-case reserve per call holds the cap even at the full output limit (test). The cap check is verified before every paid run. Actual costs come from reported usage at verified prices.                                                                                                          |
| Secrets and data                   | The diff adds no new network destinations, no raw SQL, and no logs beyond run IDs. Recorded benchmark files contain no keys. Only synthetic email was used.                                                                                                                                           |
| Regression                         | Unit, database, browser, 11/11 evaluation scenarios, lint, formatting, typecheck, migration drift check, build, and GitHub CI (see the PR).                                                                                                                                                           |
