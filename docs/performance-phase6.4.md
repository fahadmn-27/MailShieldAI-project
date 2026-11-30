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
