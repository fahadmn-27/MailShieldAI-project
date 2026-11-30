# Gmail monitoring setup (Phase 6.2)

This guide is for the team member who manages Google Cloud and Vercel. Nothing here has been created or changed by the development work: every test used a local fake Gmail API and a local token verifier. Do not apply these steps until the project owner approves the Google Cloud configuration.

## How monitoring works

```
New Gmail message
  → Gmail Watch publishes { emailAddress, historyId } to a Pub/Sub topic
  → Pub/Sub push subscription → POST /api/gmail/pubsub (Google-signed OIDC token)
  → metadata-only sync from the saved history checkpoint
  → Basic Analysis (metadata only, no AI)

Cloud Scheduler, every 15 minutes
  → POST /api/gmail/maintenance (Google-signed OIDC token)
  → daily watch renewal, recovery of missed pushes and expired history,
    Basic Analysis retries, retention cleanup
```

The push carries only the mailbox address and a history ID. MailShield reads changes from its own saved checkpoint (`GmailConnection.historyId`), so a lost, late, or duplicate push never loses a message: the next sync or recovery run catches up. No monitoring path can read email content or start a Deep Check (see `docs/two-tier-architecture.md`).

## Prerequisites

1. **Deployment prerequisites (both unresolved):**
   - **Real Google OAuth permission test:** `docs/oauth-permission-test.md`, run with a dedicated test account and reviewed.
   - **Live Google Cloud integration test:** after the resources below exist in a test project, run the "Verify" checklist end to end with a test account. All development tests used a local fake Gmail API and a local token verifier, so the real Pub/Sub push, OIDC tokens, watch renewal, and Cloud Scheduler calls have not been exercised.
2. A Google Cloud project for the deployed app (not the probe project), with the OAuth consent screen and Gmail API already used by MailShield's Gmail connection.
3. A billing account linked to the project. Cloud Scheduler requires one even for its free jobs. Set a budget alert (for example $1) before creating anything.
4. The `gcloud` CLI, signed in as a project owner or editor. Replace the placeholders below:
   - `PROJECT_ID`, `PROJECT_NUMBER`
   - `APP_URL`: the deployed HTTPS origin, for example `https://mailshieldai-gp.vercel.app`
   - `REGION`: a Cloud Scheduler region, for example `europe-west1`

## 1. Enable the APIs

```bash
gcloud services enable gmail.googleapis.com pubsub.googleapis.com cloudscheduler.googleapis.com --project PROJECT_ID
```

## 2. Topic that Gmail publishes to

```bash
gcloud pubsub topics create mailshield-gmail --project PROJECT_ID
```

Allow Gmail's own publisher identity to publish to it (from Google's Gmail push documentation):

```bash
gcloud pubsub topics add-iam-policy-binding mailshield-gmail --project PROJECT_ID --member serviceAccount:gmail-api-push@system.gserviceaccount.com --role roles/pubsub.publisher
```

## 3. Push subscription with OIDC authentication

Create a service account whose identity Pub/Sub puts in the token it sends to MailShield:

```bash
gcloud iam service-accounts create mailshield-push --project PROJECT_ID --display-name "MailShield Pub/Sub push"
```

Let the Pub/Sub service agent mint tokens for it:

```bash
gcloud iam service-accounts add-iam-policy-binding mailshield-push@PROJECT_ID.iam.gserviceaccount.com --project PROJECT_ID --member serviceAccount:service-PROJECT_NUMBER@gcp-sa-pubsub.iam.gserviceaccount.com --role roles/iam.serviceAccountTokenCreator
```

Create the push subscription. The audience must equal the endpoint exactly:

```bash
gcloud pubsub subscriptions create mailshield-gmail-push --project PROJECT_ID --topic mailshield-gmail --push-endpoint APP_URL/api/gmail/pubsub --push-auth-service-account mailshield-push@PROJECT_ID.iam.gserviceaccount.com --push-auth-token-audience APP_URL/api/gmail/pubsub --ack-deadline 60 --min-retry-delay 10s --max-retry-delay 600s --message-retention-duration 1d
```

- MailShield acknowledges (2xx) every push except transient failures, which return 503 and are retried by Pub/Sub with the backoff above.
- A dead-letter topic is optional: recovery sync already covers any push that is never delivered.

## 4. Cloud Scheduler job (recovery and renewal)

Create a separate service account for the scheduler:

```bash
gcloud iam service-accounts create mailshield-scheduler --project PROJECT_ID --display-name "MailShield maintenance scheduler"
```

Create the job. It sends a Google-signed OIDC token, so no shared secret is stored in Google Cloud:

```bash
gcloud scheduler jobs create http mailshield-maintenance --project PROJECT_ID --location REGION --schedule "*/15 * * * *" --uri APP_URL/api/gmail/maintenance --http-method POST --oidc-service-account-email mailshield-scheduler@PROJECT_ID.iam.gserviceaccount.com --oidc-token-audience APP_URL/api/gmail/maintenance --attempt-deadline 300s
```

The interval can be 30 or 60 minutes to reduce database wake-ups (see costs); set `MONITORING_RECOVERY_MINUTES` to match.

## 5. Server environment variables

Set these in the deployment's server environment (Vercel project settings, by the team member who manages Vercel). None of them is sent to the browser.

| Variable                               | Value                                                                                 | Secret |
| -------------------------------------- | ------------------------------------------------------------------------------------- | ------ |
| `GMAIL_PUBSUB_TOPIC`                   | `projects/PROJECT_ID/topics/mailshield-gmail`                                         | No     |
| `GMAIL_PUBSUB_SUBSCRIPTION`            | `projects/PROJECT_ID/subscriptions/mailshield-gmail-push`                             | No     |
| `GMAIL_PUBSUB_ENDPOINT`                | `APP_URL/api/gmail/pubsub`                                                            | No     |
| `GMAIL_PUBSUB_AUDIENCE`                | the same value as the endpoint                                                        | No     |
| `GMAIL_PUBSUB_SERVICE_ACCOUNT`         | `mailshield-push@PROJECT_ID.iam.gserviceaccount.com`                                  | No     |
| `MONITORING_SCHEDULER_SERVICE_ACCOUNT` | `mailshield-scheduler@PROJECT_ID.iam.gserviceaccount.com`                             | No     |
| `MONITORING_SCHEDULER_AUDIENCE`        | `APP_URL/api/gmail/maintenance`                                                       | No     |
| `MONITORING_RECOVERY_MINUTES`          | `15` (match the scheduler interval)                                                   | No     |
| `MONITORING_CRON_SECRET`               | Optional fallback: 32+ random characters, only if a scheduler cannot send OIDC tokens | Yes    |

Existing variables stay as they are (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `TOKEN_ENCRYPTION_KEY`, `DATABASE_URL`, and so on). `PLAYBOOK_ENABLED` stays unset in production unless separately approved.

## 6. Verify (with a test account)

1. Sign in to MailShield with a test Google account listed as a test user, connect Gmail, and choose **Enable monitoring**.
2. Open `/api/gmail/diagnostics` while signed in. `status.health.status` should be `ACTIVE` within a few minutes.
3. Send a harmless email to the test account. Within a minute it should appear with a Basic Analysis result (metadata only).
4. In Pub/Sub, the subscription's unacknowledged message count should return to 0.
5. In Cloud Scheduler, the job's last run should show success (HTTP 200).

## Reliability guarantees (tested with mocks)

- **Concurrent or duplicate pushes:** one sync per mailbox at a time (lock re-read after acquisition, state writes fenced by the lock token). Losers get 503 and are redelivered; redeliveries become duplicates. Each email is stored and analyzed once.
- **Checkpoint:** advances only after a batch succeeds and never moves backwards. A message deleted before it is read is skipped; any other error stops the batch without advancing.
- **Partial work:** work stops at a deadline (240 s per push or maintenance call) and unprocessed message IDs stay pending for the next run. Basic Analysis uses per-email leases (3 minutes), so a stopped worker's emails are picked up again.
- **Disconnecting:** stops an in-flight sync at the next message, skips queued Basic Analysis retries, ignores later pushes, excludes the mailbox from maintenance, and revokes pending Deep Check authorizations.
- **Webhook tokens:** checked for signature, audience, issuer, service account, verified email, expiry, and issue time.

## Disable or roll back

- **Per user:** **Disable automatic monitoring** calls Gmail `stop`; **Disconnect Gmail** also revokes the token.
- **For everyone:**
  1. Pause or delete the scheduler job (`gcloud scheduler jobs pause mailshield-maintenance --location REGION`).
  2. Delete the subscription and topic.
  3. Clear the variables above.

  Without the variables, the push endpoint answers 503 and monitoring stays off; manual sync still works.

## Estimated costs

| Item                        | Expected usage                                                                     | Estimated cost                                                                                                                                         |
| --------------------------- | ---------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Pub/Sub                     | One small message (about 1 KB or less) per Gmail change                            | First 10 GiB of throughput per billing account per month free; a demo stays far below it: **$0**                                                       |
| Cloud Scheduler             | One job                                                                            | 3 jobs per billing account per month free, then $0.10 per job per month: **$0**                                                                        |
| Gmail API                   | Metadata reads, history, watch                                                     | No charge; per-user quota limits apply                                                                                                                 |
| Vercel Hobby                | One maintenance call every 15 minutes (about 2,900 a month) plus one call per push | Within Hobby limits for a demo; Hobby is for non-commercial use                                                                                        |
| Neon (free plan)            | Each scheduler run wakes the database                                              | Waking every 15 minutes keeps it active much of the time and uses compute hours; check the plan's allowance, and use a 30–60 minute interval if needed |
| Threat-intelligence lookups | Sender IP and domain per new message, with consent, cached                         | Free tiers; VirusTotal's public API allows 4 requests a minute and 500 a day (non-commercial)                                                          |

Prices change; confirm them on the providers' pricing pages before enabling.

Sources: [Gmail push notifications](https://developers.google.com/workspace/gmail/api/guides/push) · [Pub/Sub push authentication](https://docs.cloud.google.com/pubsub/docs/authenticate-push-subscriptions) · [Pub/Sub pricing](https://cloud.google.com/pubsub/pricing) · [Cloud Scheduler pricing](https://cloud.google.com/scheduler/pricing) · [Vercel Hobby plan](https://vercel.com/docs/plans/hobby)
