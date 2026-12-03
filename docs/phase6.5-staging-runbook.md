# Phase 6.5 — Staging (Phase B) and end-to-end tests (Phase C), browser only

Everything below runs in a web browser: Vercel and Neon dashboards, the Google Cloud
console and **Google Cloud Shell** (a terminal in the browser). No local setup.

**Approval gates.** Steps marked **[approval]** create an external resource or a
deployment. Do them only after you have approved them. Nothing here touches the
production MailShield project, its database, or its Google OAuth client.

**Accounts.** Do all Google Cloud steps signed in as the **dedicated test Gmail
account**: `gcloud workspace-add-ons deployments install` installs the add-on for the
account that runs it.

Files used: `addon/deployment.template.json`, `addon/staging.env.example`,
`addon/staging-schema.sql`, `addon/demo-emails-for-gmail.md`.

---

## Phase B — staging (about 1.5–2 hours)

### B1. Staging host **[approval]**

Recommended: a **new, separate** Vercel project for staging, so production is untouched.

1. vercel.com → **Add New… → Project** → import `fahadmn-27/MailShieldAI-project`.
   Name it e.g. `mailshield-staging`. Leave the build settings as detected.
2. Before the first deploy, or right after it: **Settings → Git → Production Branch** →
   `feature/phase6.5-gmail-addon`. This makes the staging URL stable
   (`https://mailshield-staging.vercel.app`, or whatever Vercel shows under **Domains**).
   This is the staging project's "production", not your real one.
3. **Settings → Deployment Protection**: Google must reach the add-on endpoints without a
   Vercel login. Keep protection off for this staging project's production URL
   (Vercel's default "Standard Protection" protects only preview URLs). The endpoints
   reject anything not signed by Google.
4. **Settings → Functions**: confirm **Fluid Compute** is enabled (the default for new
   projects). It allows the 300-second background Deep Check. Without it, Hobby
   functions stop at 60 seconds and investigations may stay unfinished.

Write down the staging URL; below it is `STAGING`.

### B2. Staging database **[approval]**

1. In the staging Vercel project: **Storage → Create Database → Neon (Postgres)**, free
   plan, connected to this project only. Vercel sets `DATABASE_URL` automatically.
2. Open the database in the Neon console → **SQL Editor**. Paste the whole content of
   `addon/staging-schema.sql` (open the file on GitHub, **Raw**, select all, copy), and run.
   It must end without errors. It is verified to produce exactly the current schema.

### B3. Secrets (Cloud Shell)

Open <https://shell.cloud.google.com>. Generate secrets and paste each straight into
Vercel (never into chat):

```bash
openssl rand -base64 32
```

Run it twice: once for `AUTH_SECRET`, once for `TOKEN_ENCRYPTION_KEY`.

```bash
openssl rand -hex 32
```

Run it twice: once for `CLEANUP_SECRET`, once for `CRON_SECRET`.

### B4. Google Cloud test project **[approval]**

Signed in as the test account, at <https://console.cloud.google.com>:

1. **New project**, e.g. `mailshield-addon-test`.
2. **APIs & Services → Library**: enable **Google Workspace Add-ons API** and **Gmail API**.
3. **Google Auth Platform** (OAuth consent screen): User type **External**, status
   **Testing**, app name `MailShield (testing)`; under **Audience → Test users**, add the
   test account only.
4. **Clients → Create client → Web application** (website sign-in, for linking):
   - Authorised JavaScript origin: `STAGING`
   - Authorised redirect URI: `STAGING/api/auth/callback/google`

   Put the client ID and secret into Vercel as `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`.

### B5. Environment variables in Vercel

**Settings → Environment Variables**, environment **Production** (of the staging project).
Use `addon/staging.env.example` as the checklist:

- `APP_URL` and `AUTH_URL`: `STAGING`.
- The `ADDON_*` values come in B6. Set the other values now.
- `ADDON_AI_PROVIDERS_APPROVED` and `AI_PROVIDER` stay empty, and no AI keys are set.
- `GMAIL_MONITORING_ENABLED` and `GMAIL_RESTRICTED_SCOPES_VERIFIED` must not exist.

Then **Deployments → … → Redeploy**. Open `STAGING`: the sign-in page must appear.

### B6. Add-on deployment **[approval]** (Cloud Shell, as the test account)

```bash
gcloud config set project mailshield-addon-test
```

Create the deployment file (replace the URL with yours):

```bash
curl -sL https://raw.githubusercontent.com/fahadmn-27/MailShieldAI-project/feature/phase6.5-gmail-addon/addon/deployment.template.json | sed 's#APP_URL#https://mailshield-staging.vercel.app#g' > deployment.json && cat deployment.json
```

If the repository is private, `curl` returns an error page instead. In that case, open
`addon/deployment.template.json` on GitHub, copy it, run `cloudshell edit deployment.json`,
paste, and replace `APP_URL` with your staging URL by hand.

Check that it lists exactly three scopes (`gmail.addons.execute`,
`gmail.addons.current.message.action`, `userinfo.email`) and two URLs ending in
`/api/addon/gmail/open`. Then:

```bash
gcloud workspace-add-ons deployments create mailshield-staging --deployment-file=deployment.json
```

```bash
gcloud workspace-add-ons deployments install mailshield-staging
```

```bash
gcloud workspace-add-ons get-authorization
```

In Vercel, set:

- `ADDON_SERVICE_ACCOUNT` = `serviceAccountEmail`
- `ADDON_CLIENT_ID` = `oauthClientId`
- `ADDON_AUDIENCES` = the line from `addon/staging.env.example` with your host

Then **Redeploy**.

---

## Phase C — end-to-end tests (about 1 hour; test account and synthetic emails only)

Before C3, send the emails in `addon/demo-emails-for-gmail.md` (D1–D3, L1–L2) and reuse
E1–E3 from the PoC. Record the result of every row. A screenshot is enough evidence.

| #   | Where                | Action                                                                                                                      | Pass condition                                                                                                                         |
| --- | -------------------- | --------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| C1  | Cloud Shell          | `curl -s -o /dev/null -w "%{http_code}\n" -X POST STAGING/api/addon/gmail/open -H "content-type: application/json" -d '{}'` | `401` (`503` means the `ADDON_*` variables are missing)                                                                                |
| C2  | Cloud Shell          | Same with `-H "authorization: Bearer forged"`                                                                               | `401`                                                                                                                                  |
| C3  | Gmail (test account) | Reload Gmail; open E1; open the **MailShield (MVP, testing)** add-on                                                        | Google consent screen lists only: view messages when you use the add-on, run as a Gmail add-on, see your email address. Screenshot it. |
| C4  | Gmail                | After consent                                                                                                               | Card "Connect MailShield" (account not linked yet)                                                                                     |
| C5  | Gmail → website      | Click **Connect to MailShield**; sign in with a _different_ Google account first, if you have one                           | "Different Google account" and no link. Then sign out and sign in with the test account.                                               |
| C6  | Website              | Click **Connect**                                                                                                           | "Gmail Add-on connected"                                                                                                               |
| C7  | Gmail                | Reopen E2; open the add-on                                                                                                  | Card says "Nothing from this email has been read" and the AI statement says AI is not used                                             |
| C8  | Gmail                | Click **Send and analyze**                                                                                                  | Within 30 s: "Deep Check started", "received this email (the original message)"                                                        |
| C9  | Gmail                | After about 1–2 min, click **Show result**                                                                                  | Status, unified verdict, "Investigated without AI"                                                                                     |
| C10 | Website              | **Open full report**                                                                                                        | E2 report; both attachments listed (86 bytes and 1,048,576 bytes)                                                                      |
| C11 | Gmail                | E3 (20 MB): **Send and analyze**                                                                                            | Within 30 s: "REDUCED Deep Check" with the list of what was not examined; no generic error                                             |
| C12 | Gmail                | E2 again: **Send and analyze**                                                                                              | The result card, with no second "Deep Check started"                                                                                   |
| C12b | Gmail | Open L1 (not yet sent); click **Send and analyze** twice quickly | One "Deep Check started"; any other click shows the status card, never an error. On the website, L1 appears once |
| C13 | Gmail                | D1, D2, D3, L1, L2: **Send and analyze**, then **Show result**                                                              | Phishing emails are suspicious or worse; legitimate ones are low or inconclusive                                                       |
| C14 | Gmail                | Open E4, wait 10 minutes without clicking, then click **Send and analyze**                                                  | Works: a fresh token is issued on each click. If it shows "permission … has expired", reopen and retry, and note it.                   |
| C15 | Website              | **Settings → Disconnect add-on**; then in Gmail reopen an email                                                             | "Connect MailShield" card again                                                                                                        |
| C16 | Vercel               | **Logs** for the staging deployment                                                                                         | No `ya29.` tokens and no email text in any log line                                                                                    |

Optional, Neon SQL Editor (stored data contains no tokens):

```sql
select count(*) from "StoredEmail" where source = 'GMAIL_ADDON';
```

```sql
select origin, "consentVersion", count(*) from "DeepCheckAuthorization" group by 1, 2;
```

## After testing

Leave staging running only as long as needed. To remove it: uninstall the add-on
(`gcloud workspace-add-ons deployments uninstall mailshield-staging`), delete the Vercel
staging project, the Neon database, and the test Google Cloud project. Also remove the
Apps Script PoC test deployment from the test account.

## Known warnings observed on staging (assessed, no action needed for the MVP)

- **`SECURITY WARNING: The SSL modes 'prefer', 'require', and 'verify-ca' are treated as
  aliases for 'verify-full'`** (runtime, stderr, once per cold start). Emitted by
  `pg-connection-string` because the Neon URL uses `sslmode=require`. Today `pg` 8.x
  already enforces `verify-full` (certificate and host name checked), so the connection
  is secure. It matters only on a future upgrade to `pg` 9, where `require` would stop
  verifying the certificate. Fix, when approved: change `sslmode=require` to
  `sslmode=verify-full` in the staging `DATABASE_URL` (and `DATABASE_URL_UNPOOLED`).
  This changes no behaviour today and only removes the warning. No code change.
- **`node-domexception@1.0.0` deprecated** (build). Transitive dependency:
  `google-auth-library` → `gaxios` → `node-fetch@3` → `fetch-blob`. Not used at runtime
  on Node 22, which has a built-in `DOMException`. No action; it goes away when upstream
  updates.
- **`eslint@9.39.5` deprecated** (build). Development-only dependency pulled in by
  `eslint-config-next@16.4.6`; never part of the deployed application. No action.
