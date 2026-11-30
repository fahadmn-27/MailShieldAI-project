# Phase 6 screenshots

Captured from `/demo/investigation` in Chromium (desktop 1440 px and iPhone 13), at 2× scale. The "recorded" scenario replays the recorded live investigation (`evaluation/results/2026-11-30-live-agent-deepseek`, unchanged): live DeepSeek agent and live services on a synthetic email with harmless test indicators; its Indicator findings are reconstructed and the Behavioral AI did not run. Every other scenario is mocked and labelled as such.

| File                                         | Shows                                                         |
| -------------------------------------------- | ------------------------------------------------------------- |
| `01-recorded-overview.png`                   | Recorded run: provenance banner, run state, risk assessment   |
| `02-risk-assessment.png`                     | Severity, level, verdict, confidence, completeness, conflicts |
| `03-three-engines.png`                       | The three engine sections with their data origin              |
| `04-playbook-attachment-stage.png`           | Stage detail: tools, evidence provenance, a check not done    |
| `05-action-approval-confirm.png`             | Approval confirmation for a recommended action                |
| `06-consent-and-approved-action.png`         | Consent controls and an approved (not executed) action        |
| `07-attribution.png`                         | Data-provider attribution                                     |
| `08-running-in-progress.png`                 | Mocked run in progress                                        |
| `09-cancel-confirm.png`                      | Cancel confirmation                                           |
| `10-cancelled.png`                           | Cancelled run                                                 |
| `11-failed-resumable.png`                    | Failed stage with resume                                      |
| `12-resumed.png`, `13-resumed-completed.png` | Resumed from the failed stage, then completed                 |
| `14-timeout-stalled.png`                     | No progress (timeout) state                                   |
| `15-unavailable-risk.png`                    | Missing consent and an outage: INCONCLUSIVE, never BENIGN     |
| `16-unavailable-url-stage.png`               | Service unavailable recorded as not performed                 |
| `17`–`20` `mobile-*.png`                     | Mobile layout                                                 |
