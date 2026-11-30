# Phase 6.4 screenshot

| File                                  | Shows                                                                                                                                                         |
| ------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `01-verdict-ready-report-pending.png` | The validated verdict is shown as soon as the verdict stage completes, while the documentation stage is still running ("Verdict ready · report in progress"). |

Captured by `npm run test:e2e` (production build, local database, fake Gmail API). The "documentation pending" state is simulated on a finished run and then restored.
