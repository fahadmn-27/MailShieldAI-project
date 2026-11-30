# Evaluation data provenance

Files under `evaluation/results/` are kept exactly as recorded (they are excluded from Prettier). This page says what in each run was real and what was mocked or reconstructed.

| Run                                        | Agent model                                           | Security tools                                                                 | Email                                                                     | Behavioral AI                 | Indicator rules                                                                                                                              |
| ------------------------------------------ | ----------------------------------------------------- | ------------------------------------------------------------------------------ | ------------------------------------------------------------------------- | ----------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `2026-11-29-deepseek-flash`                | **Live** DeepSeek                                     | **Mocked** (labelled mock backend, simulated results)                          | Synthetic CC0 scenarios                                                   | Not run                       | Local, inside the Playbook run                                                                                                               |
| `2026-11-29-deepseek-flash-rerun`          | **Live** DeepSeek                                     | **Mocked** (labelled mock backend, simulated results)                          | Synthetic CC0 scenarios                                                   | Not run                       | Local, inside the Playbook run                                                                                                               |
| `2026-11-30-live-integrations`             | None (scripted policy)                                | **Live** VirusTotal, urlscan.io, AbuseIPDB, IPinfo Lite, DNS; ANY.RUN inactive | Harmless test indicators (`8.8.8.8`, `example.com`, EICAR)                | Not run                       | Local, inside the Playbook run                                                                                                               |
| `2026-11-30-live-agent-deepseek`           | **Live** DeepSeek                                     | **Live** (same services; uploads disabled)                                     | Synthetic phishing email with harmless test indicators                    | Not run                       | Local, inside the Playbook run                                                                                                               |
| `2026-11-30-live-agent-deepseek-optimized` | **Live** DeepSeek (Phase 6.4 optimized, prompt 1.1.0) | **Live** (same services; uploads disabled; ANY.RUN inactive)                   | Same synthetic email (shared module `evaluation/live-synthetic-email.ts`) | Not run (did not fit the cap) | Local, inside the Playbook run. **Stopped by the $0.04 budget guard inside the verdict stage; no verdict.** Per-stage data was not captured. |

## Risk Engine tests that use recorded data

`tests/risk-engine.test.ts` ("recorded evidence from the live DeepSeek investigation …") combines inputs of different origins. Only the Playbook part is a real recorded result:

| Engine input      | Origin                                                                                                                                      |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| AI Playbook Agent | **Recorded live**: verdict and stage evidence parsed unchanged from `2026-11-30-live-agent-deepseek/summary.json`                           |
| Indicator engine  | **Reconstructed**: the three rule findings the Playbook recorded (`rule:*` evidence), re-entered as Indicator findings; not a stored report |
| Behavioral AI     | **Not run**: the live investigation did not call the Behavioral AI, so the test passes no Behavioral input                                  |

Every other Risk Engine test uses hand-written mocked engine outputs. Any Risk Engine example that shows a Behavioral AI result (for example "PHISHING 85 HIGH") uses a mocked input, not a recorded one.
