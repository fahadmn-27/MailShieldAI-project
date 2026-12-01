# Phase 6.5 proof of concept: setup and test instructions

This is for you, the project owner, to perform personally on your own computer with a dedicated test account. **Read the approval checklist (section 0) first. Nothing in it has been created yet.**

**What it proves.** Whether a Gmail Add-on with only the non-sensitive `gmail.addons.current.message.action` scope can do the following, for the opened message only, after an explicit click:

- read the message's full headers, raw MIME, body and attachments;
- be refused access to any other message;
- handle the temporary tokens safely;
- authenticate securely to a backend;
- start an investigation that finishes after the add-on's 30-second limit.

**Requirements:**

- **Time:** about 2–3 hours, plus waits for the token-lifetime test (up to 60 minutes).
- **Cost:** $0. No billing account is needed or should be added. **If any Google page asks you to enable billing, stop and tell me.**
- **Data:** synthetic emails only, in a new test account. Never a personal, university, team or production account.
- **What is recorded:** status codes, Google's error reasons, yes/no flags, sizes, SHA-256 hashes and timings. **Never** subjects, addresses, bodies, file names, message IDs or tokens.

## 0. Approval checklist: what you will create

| #   | Resource                                                                                                        | Created by | Billing | Removed in section 6            |
| --- | --------------------------------------------------------------------------------------------------------------- | ---------- | ------- | ------------------------------- |
| 1   | A new Gmail account for testing                                                                                 | you        | no      | optional (keep for later tests) |
| 2   | An Apps Script project, "MailShield POC" (Google creates a hidden default Cloud project for it)                 | you        | no      | yes                             |
| 3   | A Google Cloud test project, `mailshield-poc-addon`, with 2 APIs enabled and an OAuth consent screen in Testing | you        | **no**  | yes                             |
| 4   | An HTTP add-on test deployment in that project                                                                  | you        | no      | yes                             |
| 5   | A temporary public HTTPS tunnel to your computer (Cloudflare quick tunnel, free, no account)                    | you        | no      | yes (stop the command)          |

**About item 5:** the tunnel lets Google reach the test server on your computer. Its provider relays the requests, which carry the add-on's short-lived tokens for the **test account only**. That is acceptable for synthetic data. Revoking the add-on's access afterwards (section 6) invalidates the tokens. If you prefer not to use a third-party tunnel, skip Part C; Part B alone answers the scope questions. Part C would then run later on the approved staging deployment.

**Please confirm items 1–5 before starting.** Parts A and B need only items 1–2.

## Part A: test account, software and synthetic emails

**A1. Test account.** Create a new Gmail account used only for this test, for example `mailshield.poc.<something>@gmail.com`.

**A2. Software on your computer:**

- Node.js 22 LTS (`node -v` shows `v22.`), npm and Git.
- For Part C only: the Google Cloud CLI (<https://cloud.google.com/sdk/docs/install>) and Cloudflare's `cloudflared`, from Cloudflare's official "cloudflared downloads" page.

**A3. Get the code and make the test files.** In a terminal (PowerShell on Windows, Terminal on macOS):

```bash
git clone https://github.com/fahadmn-27/MailShieldAI-project.git
```

```bash
cd MailShieldAI-project
```

```bash
git checkout feature/phase6.5-gmail-addon
```

```bash
npm ci
```

```bash
node poc/gmail-addon/make-test-files.mjs
```

It must print exactly these hashes. The attachment tests compare against them:

| File                          |      Bytes | SHA-256                                                            |
| ----------------------------- | ---------: | ------------------------------------------------------------------ |
| `poc-files/poc-note.txt`      |         86 | `10302efa9da0bcea9490ba0bf4e0dc5c26d4f6a1a37df2e8cfd19d7a8885b5ed` |
| `poc-files/poc-data-1mb.dat`  |  1,048,576 | `da85115023e75478b7de53b0f2ac5393bdf40b282a03b51afb10fa024fdebfeb` |
| `poc-files/poc-data-20mb.dat` | 20,971,520 | `072a49af032e02d1be767ce40fd88612aa6b89188ea23f297ec71390a87f0182` |

**A4. Send four synthetic emails** to the test account. Send them from a second Gmail account, ideally another new one, so that real messages are never involved. Gmail-to-Gmail mail is DKIM-signed, which the authentication test (P7) needs.

| Email | Subject              | Body                                                                                   | Attachments                        |
| ----- | -------------------- | -------------------------------------------------------------------------------------- | ---------------------------------- |
| E1    | `POC E1 plain`       | `Synthetic test message one. No personal data.`                                        | none                               |
| E2    | `POC E2 attachments` | `Synthetic test message two, with two attachments.`                                    | `poc-note.txt`, `poc-data-1mb.dat` |
| E3    | `POC E3 large`       | `Synthetic test message three, large attachment.`                                      | `poc-data-20mb.dat`                |
| E4    | `POC E4 link`        | `Synthetic test message four: https://example.com/poc` (send as normal formatted mail) | none                               |

**A5. Download the originals.** Signed in as the test account, open each email, then **⋮ (More) → Download message**. Save the files as `E1.eml` … `E4.eml` in a local folder outside the repository.

## Part B: POC-1, Apps Script add-on (no Cloud console, no billing)

B1. Signed in **only** as the test account, open <https://script.google.com>, click **New project**, and name it `MailShield POC`.

B2. Click **Project Settings** (gear icon) and tick **Show "appsscript.json" manifest file in editor**.

B3. In the editor:

- replace the contents of `appsscript.json` with `poc/gmail-addon/apps-script/appsscript.json`;
- replace `Code.gs` with `poc/gmail-addon/apps-script/Code.gs`;
- click **Save**.

B4. Click **Services +**, choose **Gmail API**, then **Add**. This enables the Gmail REST API in the script's default project; the manifest already lists it. Save again. Then open `appsscript.json` and check that `oauthScopes` still lists **only these three**:

- `gmail.addons.execute`
- `gmail.addons.current.message.action`
- `script.external_request`

If anything was added, remove it and save.

B5. **Deploy → Test deployments → Install → Done.**

B6. **Authorization check (current-message-only access).**

1. Open Gmail as the test account and reload the page.
2. Open **E2**, then click the MailShield POC icon in the right-hand panel and authorize.
3. **Screenshot the consent screen.** It should list only these three permissions:
   - "View your email messages when you interact with the add-on";
   - "Run as a Gmail add-on";
   - "Connect to an external service".
4. If it lists anything broader, such as "Read, compose, send…", **stop and send me the screenshot.**

B7. Run the cases. Each result appears as JSON in the add-on panel; it is also in the Apps Script editor under **Executions**. Copy each one into a file named as shown.

| Order | Where | Action                                          | Save as            | Answers                                                                                              |
| ----- | ----- | ----------------------------------------------- | ------------------ | ---------------------------------------------------------------------------------------------------- |
| 1     | E2    | **Consent: run P1–P6 on this message**          | `ps-E2.json`       | Granted scopes, event contents, metadata, full body, raw MIME via REST and via GmailApp, attachments |
| 2     | E1    | Consent: run P1–P6                              | `ps-E1.json`       | Same, for a plain message                                                                            |
| 3     | E1    | **Run P-OTHER** (tries E2 with E1's token)      | `ps-other.json`    | Rejection of other messages, listing and searching                                                   |
| 4     | E3    | Consent: run P1–P6                              | `ps-E3-large.json` | Size limits and timing (P10)                                                                         |
| 5     | any   | **Run P9** after about 2, 10, 30 and 60 minutes | `ps-P9-2m.json` …  | Token lifetime                                                                                       |
| 6     | —     | **Turn P8 probe on**, open E4, then turn it off | `ps-P8.json`       | What is readable on open, before any click                                                           |

Before you click "Consent", the panel must say **"Nothing from this email has been read."** That is the explicit-consent behaviour being tested.

B8. **Compare with the downloaded originals:**

```bash
npm run poc:compare-eml -- path/to/E2.eml
```

Save the output as `eml-E2.json`; repeat for E1 and E3. Then compare:

- the raw message's SHA-256 and size (P4/P5);
- the attachment hashes, which must equal section A3's table (P6);
- `auth` (DKIM/SPF/DMARC) with the add-on server's P7 result in Part C.

B9. **Mobile (P11).** In the Gmail app on Android or iPhone, signed in as the test account, open E2 and the MailShield POC add-on. Note whether the panel appears and P1–P6 runs. Save a short note as `ps-mobile.txt`.

## Part C: POC-2, HTTP add-on and backend authentication (needs items 3–5)

C1. As the test account, open <https://console.cloud.google.com>:

- click **Select a project → New project**, name it `mailshield-poc-addon`, and **do not** link a billing account;
- note the **Project ID**.

C2. **APIs & Services → Library:** enable **Google Workspace Add-ons API** and **Gmail API**. If either asks for billing, stop and tell me.

C3. Configure **Google Auth Platform**:

- **Branding:** app name `MailShield POC HTTP`, with the test account as the support and contact email.
- **Audience:** **External**, publishing status **Testing**; add the test account under **Test users**.
- **Data access:** add exactly `gmail.addons.execute`, `gmail.addons.current.message.action` and `userinfo.email`.

C4. On your computer, sign in the Cloud CLI as the **test account**:

```bash
gcloud auth login
```

```bash
gcloud config set project YOUR_PROJECT_ID
```

```bash
gcloud workspace-add-ons get-authorization
```

Copy the `serviceAccountEmail` value; requests from Google are signed by this account.

C5. Start the tunnel in one terminal, and keep it running:

```bash
cloudflared tunnel --url http://localhost:8787
```

Copy the `https://….trycloudflare.com` address it prints.

C6. Start the test server in a second terminal, in the repository folder.

macOS or Linux:

```bash
ADDON_PUBLIC_URL="https://YOUR-TUNNEL.trycloudflare.com" ADDON_SERVICE_ACCOUNT="SERVICE_ACCOUNT_EMAIL" npm run poc:addon-http
```

Windows PowerShell:

```powershell
$env:ADDON_PUBLIC_URL = "https://YOUR-TUNNEL.trycloudflare.com"
$env:ADDON_SERVICE_ACCOUNT = "SERVICE_ACCOUNT_EMAIL"
npm run poc:addon-http
```

C7. Create the deployment:

1. Copy `poc/gmail-addon/http/deployment.template.json` to `deployment.json`.
2. Replace both `PUBLIC_URL` occurrences with your tunnel address.
3. Run:

```bash
gcloud workspace-add-ons deployments create mailshield-poc --deployment-file=deployment.json
```

```bash
gcloud workspace-add-ons deployments install mailshield-poc
```

C8. **Run the cases.** Reload Gmail, open **E2** and the **MailShield POC HTTP** add-on, and authorize. Screenshot the consent screen; it should show only the add-on, current-message and email-address permissions.

1. Opening the add-on saves `poc-results/http-P1-*.json` in the repository folder.
2. **Client ID for the user-identity check:**
   - Click **Send and analyze (consent)** once. The resulting `http-start-*.json` contains `"setAddonClientIdTo": "<value>"`.
   - Stop the server (Ctrl+C) and restart it with that value added as `ADDON_CLIENT_ID="<value>"` (PowerShell: `$env:ADDON_CLIENT_ID = "<value>"`).
3. On **E2**, click **Send and analyze (consent)**. The card must appear within 30 seconds and say "Deep Check started". Then click **Refresh** at about 30, 60 and 100 seconds; the stage advances, and after about 90 seconds it shows `done: true` (asynchronous execution).
4. Open **E1**, click **Send and analyze (consent)**, then open **E2** and click **P-OTHER: try the previous message**. E2's token must not open E1 (rejection of other messages).
5. On **E4**, click each **Timeout probe** button (25 s and 35 s). Note which card appears for each, and whether Gmail shows an error.
6. On **E3** (20 MB), click **Send and analyze (consent)** (size limit and timing).
7. **Forged requests.** In a third terminal, run:

   ```bash
   curl -s -X POST https://YOUR-TUNNEL.trycloudflare.com/start -d "{}"
   ```

   The answer must be `{"error":"UNAUTHORIZED"}`, and the server log shows `P15-rejected`.

8. **Probe on open (P8, optional):** restart the server with `PROBE_ON_OPEN=1` added, open E4, then restart it without the flag.

C9. All results are in `poc-results/` as JSON. Check that none contains a subject, address, body or token; they are designed not to.

## Part D: revocation and re-grant (P14)

This needs no new resources. Run cases 1, 6 and 7 of the earlier runbook in the C1 test project (`docs/oauth-permission-test-runbook.md`): they test `include_granted_scopes`, separate versus merged grants, and revocation. Production's OAuth client is **not** used.

## Part E: what to send me

Send the contents of `poc-results/`, the `ps-*.json` files, the `eml-*.json` outputs, the two consent-screen screenshots and the mobile note. None of these contain email content or secrets.

## 6. Clean up

1. Apps Script: **Deploy → Test deployments → Uninstall**, then delete the project.
2. HTTP add-on:

   ```bash
   gcloud workspace-add-ons deployments uninstall mailshield-poc
   ```

   ```bash
   gcloud workspace-add-ons deployments delete mailshield-poc
   ```

3. Stop `cloudflared` and the test server (Ctrl+C).
4. At <https://myaccount.google.com/connections>, signed in as the test account, remove "MailShield POC" and "MailShield POC HTTP".
5. Delete the Cloud project:

   ```bash
   gcloud projects delete YOUR_PROJECT_ID
   ```

6. Delete the local `.eml` files, `deployment.json`, `poc-files/` and `poc-results/` after sending the results.

## 7. How each priority is judged

| Priority                      | Cases                        | Pass                                                                                                         |
| ----------------------------- | ---------------------------- | ------------------------------------------------------------------------------------------------------------ |
| Current-message-only access   | B6 consent screen, C0, P1–P3 | Only the narrow scopes are granted; the opened message is readable after the click                           |
| Rejection of other messages   | P-OTHER (B7.3, C8.4)         | Every attempt on another message, and every list or search, is refused (403 or an error)                     |
| Full headers                  | P2, P4 header flags          | `Authentication-Results`, `DKIM-Signature`, `Received` present                                               |
| Raw MIME                      | P4 (REST), P5 (GmailApp)     | Status 200; size and SHA-256 equal the downloaded original (or a documented difference such as line endings) |
| Email body                    | P3, P5 body sizes            | Body size greater than 0                                                                                     |
| Attachment access             | P6                           | Attachment hashes equal the section A3 table                                                                 |
| Temporary tokens              | P9; server code review       | The token lifetime is recorded; the design needs no reuse; no token is stored or logged by the server        |
| Explicit consent              | B7, C8                       | Nothing is read before the consent click; P8 records what Google allows on open                              |
| Secure backend authentication | P15, P13                     | Unsigned and forged requests get 401; the user identity verifies with the client ID                          |
| Asynchronous investigation    | P12, P12b                    | The card returns before 30 s; status refreshes until done; the timeout behaviour is recorded                 |

**If raw MIME fails:** the plan you approved applies. Deep Check runs in reduced form, with the evidence gaps disclosed and the optional EML upload offered. **No broader Gmail permission is requested.**
