# Phase 7c report: memory investigation, corpus verification, live evaluation plan

Date: 2026-11-30. Branch `feature/phase7-testing` (draft PR, not merged). Follows [`phase7b-report.md`](phase7b-report.md).

**Scope:** free work only. No paid API calls were made. No Google Cloud, Vercel or production resource was created or changed, and nothing was deployed. One environment change was made, as you approved: `zenodo.org` was added to this session's network allowlist, for read-only checks. No dataset file was downloaded. No detection rule was changed, and no evaluation set was re-run.

## 1. Memory investigation: no leak found

**Question:** in the 10-minute soak, the server's resident memory grew 22% after warm-up. Is that normal heap expansion, caching, garbage-collection timing, or a leak?

**Method (SIMULATED: local production build, local database, one seeded user, read-only k6 traffic at 10 users):**

1. **30-minute profiled soak.** The server ran with the V8 inspector on a local port. Every 60 seconds the harness forced two full garbage collections and read `process.memoryUsage()` inside the server.
   - Live heap after a forced collection is the memory the program actually retains; a leak shows up as steady growth in that number.
   - Result file: `evaluation/benchmarks/phase7/memory-profile-30min.json`.
2. **30-minute soak without forced collection**, so V8 behaves as it does in production. Result file: `evaluation/benchmarks/phase7/k6-local-soak-30min.json`.

**Results:**

| Measure (Next.js server process) | 1 min | 8 min | 15 min | 30 min |
| -------------------------------- | ----: | ----: | -----: | -----: |
| Live heap after forced GC (MB)   | 141.9 | 149.5 |  147.9 |  148.0 |
| Heap reserved (MB)               | 147.6 | 156.0 |  154.9 |  155.5 |
| Resident memory (MB)             | 347.4 | 356.6 |  355.3 |  355.5 |
| External and array buffers (MB)  |   7.3 |   7.7 |    7.3 |    7.3 |

- **No upward trend in retained memory.**
  - **Warm-up (first minute):** live heap grows from 84 to 142 MB. This is one-time loading: compiled routes and server components, the Prisma client, the auth configuration and module caches.
  - **Minutes 1–8:** it settles at about 148 MB.
  - **Minutes 8–30:** it stays within a 147–150 MB band, and ends lower (148.0 MB) than at 8 minutes (149.5 MB). A leak would show steady growth here.
- **The 22% was uncollected garbage.** In the profiled run, the server's resident memory peaked at 621 MB at 60 seconds. It dropped to 467 MB as soon as the first forced collections ran, and then stayed at 459–482 MB for the rest of the run.
  - About 150 MB of that peak was garbage V8 had not yet collected. V8 grows the heap in steps and collects lazily while memory is plentiful, which produces exactly the stepwise rise the 10-minute run showed.
- **Without forced collection (natural V8 behaviour):** 45,741 requests, 0 failures. Resident memory for the server's process group:
  - **0–4.5 minutes:** rose in V8's usual steps (595 → 868 MB) as the heap expanded.
  - **14 minutes:** one small step (871 → 886 MB).
  - **Last 16 minutes:** flat at 886–888 MB.
  - **Against the plan's "no growth above 10%" criterion:** measured from 5 minutes, growth is **2.3%**; from 15 minutes it is **0.2%**. Measured from 3 minutes, which is still inside V8's heap expansion, it is 35%. The memory is bounded; it does not keep growing.
  - The higher level than in the profiled run (about 888 MB against about 470 MB) is garbage V8 keeps while memory is available. The profiled run shows it is reclaimable.
- **Caching:** the retained heap is bounded at about 148 MB under steady traffic, so no cache in the request path grows without limit.
- **Performance:** both runs served all requests (44,955 in the profiled run) with 0 failures. 95th-percentile latency in the profiled run was 106 ms (email list), 176 ms (email page) and 63 ms (risk API).

**Conclusion:** the growth is normal V8 heap expansion and collection timing plus one-time warm-up loading, not a leak. No code defect was found, so nothing in the application was changed.

The harness itself had a defect, now fixed: Node prints the inspector URL again after each client disconnects, so the first version kept adding the same endpoint and never finished its first sample. Endpoints are now de-duplicated.

**Limits:** this is a local, single-user, read-only test; it does not exercise Deep Check or Gmail traffic. A production platform such as Vercel runs short-lived function instances, which further limits long-run growth. A soak test on staging is part of the staging plan.

## 2. Public research corpus: license confirmed

The Champa dataset's own Zenodo record states **CC BY 4.0** (open access), as read through Zenodo's public API without downloading any file. The full review is in [`phase7-public-corpora.md`](phase7-public-corpora.md#verification-of-the-recommended-dataset-2026-11-30-read-only).

- **Labels:** several files are spam corpora, so their label "1" means spam, not phishing. Only the Nazario and Nigerian files provide phishing and fraud positives.
- **Upstream terms:** TREC's own research-use terms are not removed by the compiler's license, so TREC should be excluded.
- **Privacy:** the files contain real people's personal data, and no anonymization is stated.
- **Headers:** the files reportedly lack full headers, so a Basic Analysis result on them would understate it.
- **What a real-corpus result could cover:** the Indicator and Risk Engines only. Real content is never sent to AI providers.

A file selection, sample size and handling rules are proposed there for your approval. **Nothing has been downloaded or imported.**

## 3. Live AI evaluation (Option A)

The exact plan is in [`phase7c-live-evaluation-plan.md`](phase7c-live-evaluation-plan.md):

| Item                | Plan                                                                                                                                                                                                                                    |
| ------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Steps               | L1 Behavioral AI on 489 development emails; L2 agent on 60 development emails; L3 stability on 30 scenarios × 3 runs; L4 all four parts on the 250-email final set, once, logged                                                        |
| Expected calls      | 739 Behavioral AI calls and about 5,600 agent calls                                                                                                                                                                                     |
| Cost                | Behavioral AI $0.89–1.77, agent $4.24–8.48; total $5.13–10.25, expected about $5.1–5.6 off-peak                                                                                                                                         |
| External services   | 0 calls with mock tools, so no quota is needed                                                                                                                                                                                          |
| Duration            | About 3.5–4 hours of off-peak time at concurrency 4                                                                                                                                                                                     |
| Budget enforcement  | Off by default; balance check before each step; off-peak gate; one shared worst-case-reserving ledger for both AI engines with per-step caps and the $11.00 total; per-investigation caps; stop conditions; resumable, append-only logs |
| Before any spending | Build and dry-run the combined harness (free)                                                                                                                                                                                           |

Recommended: stop for your review after L1–L3, before the final run L4.

## 4. Gmail OAuth permission test

The runbook is at <https://github.com/fahadmn-27/MailShieldAI-project/blob/feature/phase7-testing/docs/oauth-permission-test-runbook.md> (branch `feature/phase7-testing`).

**Prerequisites:**

- **Software:** Node.js 22 LTS, npm and Git, plus a web browser.
- **Code:** run `npm ci` in the repository. No database, `.env` file or deployment is needed.
- **Google account:** a brand-new Gmail account used only for this test, with two harmless emails sent to it (one with a small attachment).
- **Google Cloud project:** a new project owned by that account, with no billing. Enable the Gmail API.
- **OAuth setup:**
  - consent screen set to External, in Testing mode, with the test account added as a test user;
  - the scopes `gmail.metadata`, `gmail.readonly` and `gmail.modify` added;
  - a Desktop app OAuth client, whose client ID and secret are set only in your terminal (`PROBE_CLIENT_ID`, `PROBE_CLIENT_SECRET`).
- **Run:** seven commands, about 45 minutes in total, at a cost of $0. Afterwards, send the JSON files from `probe-results/`; they contain no mailbox data or secrets.

## 5. Integrity

These remain unchanged, as do all earlier benchmark artifacts:

- the original Phase 7 development set and held-out set, with their hashes and recorded results;
- the Phase 7b development supplement and final set, with their hashes and recorded results;
- the logs `phase7-heldout-runs.jsonl` and `phase7b-final-runs.jsonl`.

New benchmark files use new names. No detection rule was added and no set was re-run.

## 6. Decisions needed

1. Option A spending: the $11.00 total cap with per-step caps, a DeepSeek top-up of about $9–10, and whether to stop after L1–L3.
2. If you want the real-corpus check: approval of the proposed Champa file selection, sample and handling (local, free engines only, aggregate reporting, deletion afterwards).
3. When you have run the Gmail permission test, send the result files and I will record the results.
