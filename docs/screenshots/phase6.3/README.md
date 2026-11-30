# Phase 6.3 screenshots

Captured by the browser test `npm run test:e2e` (`tests/e2e/two-tier.e2e.ts`) in Chromium at 2× scale (desktop 1440 px and iPhone 13). The app runs locally (`next start`) against a test database and a **fake Gmail API** on localhost. No Google, AI, or security-service calls are made. The test also checks that browsing makes zero Gmail calls and that the only full-content read is the one Deep Check the test starts.

| File                               | Shows                                                                                                               |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `01-email-list-two-tier.png`       | Email list: Basic Analysis (preliminary, metadata only), Deep Check status, Gmail label chips                       |
| `02-settings-privacy-consents.png` | Settings: separate consents (monitoring, lookups, labels, AI, external scans) with monitoring and label sync status |
| `03-basic-analysis-only.png`       | Email page before a Deep Check: preliminary score, evidence, reported vs. verified authentication, coverage limits  |
| `04-two-tier-cards.png`            | Both cards side by side: the Deep Check authorization wording and the Run Deep Check button                         |
| `05-after-deep-check.png`          | After a Deep Check: Deep Check result, labels "High Risk" + "Deep Checked" based on the Deep Check                  |
| `06-deep-check-investigation.png`  | The existing Phase 6 investigation interface, shown only after a Deep Check                                         |
| `07-deep-check-running.png`        | Submitting: button disabled, "Running Deep Check…"                                                                  |
| `08-deep-check-result-notice.png`  | Deep Check started and in progress (badge and card state)                                                           |
| `09-mobile-basic-analysis.png`     | Mobile: Basic Analysis and Deep Check cards stacked                                                                 |
| `10-mobile-privacy-consents.png`   | Mobile: privacy consents                                                                                            |

The seeded Deep Check uses simulated reputation evidence, so its verdict is malicious but the Gmail label stays **High Risk**: MailShield / Malicious needs independently verified malicious evidence (a live service or a reliable local verification); mocked or simulated evidence never qualifies.
