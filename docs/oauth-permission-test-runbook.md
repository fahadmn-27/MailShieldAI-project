# Gmail OAuth permission test: runbook for your computer

This is the step-by-step version of [`oauth-permission-test.md`](oauth-permission-test.md), for running the test yourself. It answers one question: **does Google itself stop a token with the `gmail.metadata` permission from reading email bodies, or is that only enforced by MailShield's code?** Until it is run, MailShield does not claim Google-enforced content isolation.

- **Time:** about 45 minutes.
- **Cost:** $0. The Gmail API is free, and this test needs no billing account, no Pub/Sub, and no deployment.
- **What it changes:** only things you create for the test: a new Google test account, a new Google Cloud project, and one temporary label inside the test mailbox, which the script deletes again. Nothing in MailShield's production project, Vercel, or database is touched.

## 0. Safety rules

1. Use a **brand-new Gmail account** created only for this test. Never use your personal, university, or team account.
2. Create a **new Google Cloud project**. Do not use the project of the deployed site.
3. Never paste the client secret into chat, git, an issue, or a screenshot.
4. The script saves only HTTP status codes, Google's error reasons, granted scope names, and yes/no flags. It never saves message content, headers, snippets, addresses, message IDs, or tokens.

## 1. Software on your computer

| Software                                | Version                               | Check with         |
| --------------------------------------- | ------------------------------------- | ------------------ |
| Node.js                                 | 22 LTS (the same major version as CI) | `node -v` → `v22.` |
| npm                                     | comes with Node.js                    | `npm -v`           |
| Git                                     | any recent version                    | `git --version`    |
| A web browser (Chrome, Edge or Firefox) | any                                   |                    |

Install Node.js 22 LTS from <https://nodejs.org> if `node -v` shows another major version.

## 2. Get the code (no database or `.env` needed)

Windows PowerShell, macOS Terminal, or Linux:

```bash
git clone https://github.com/fahadmn-27/MailShieldAI-project.git
```

```bash
cd MailShieldAI-project
```

```bash
git checkout feature/phase7-testing
```

```bash
npm ci
```

The probe only uses the `googleapis` package and a temporary local web server on `127.0.0.1` for the sign-in redirect. It does not start MailShield and needs no database.

## 3. Create the test Gmail account and two test emails

1. Create a new Gmail account, for example `mailshield.probe.<something>@gmail.com`.
2. From any other address, send it two harmless emails:
   - subject `Probe 1`, plain text;
   - subject `Probe 2`, with a small harmless attachment such as a `.txt` file.

## 4. Create the Google Cloud test project (permissions)

Sign in to <https://console.cloud.google.com> with the test account (it then owns the project, so it has the **Owner** role, which is all that is needed).

1. **Create project:** name it `mailshield-oauth-probe`. No billing account is needed.
2. **APIs & Services → Library → Gmail API → Enable.**
3. **Google Auth Platform → Branding:** app name `MailShield probe`, user support email = the test account, developer contact = the test account. Save.
4. **Audience:** user type **External**, publishing status **Testing**. Under **Test users**, add the test account's address.
5. **Data access → Add or remove scopes:** add exactly these three:
   - `https://www.googleapis.com/auth/gmail.metadata`
   - `https://www.googleapis.com/auth/gmail.readonly`
   - `https://www.googleapis.com/auth/gmail.modify`

   Google lists them as **restricted** scopes. In Testing mode they work for listed test users without Google's app verification.

6. **Clients → Create client → Application type: Desktop app**, name `probe`. Copy the **Client ID** and **Client secret** into a password manager or a local note that you will delete afterwards.

## 5. Run the seven cases

Set the two values in the same terminal window you run the cases from.

Windows PowerShell:

```powershell
$env:PROBE_CLIENT_ID = "<client id>"
$env:PROBE_CLIENT_SECRET = "<client secret>"
```

macOS or Linux:

```bash
export PROBE_CLIENT_ID="<client id>" PROBE_CLIENT_SECRET="<client secret>"
```

Before **each** case, open <https://myaccount.google.com/connections> (signed in as the test account) and remove `MailShield probe` if it is listed. Then run the case. The script prints a Google sign-in link: open it in a browser window **signed in only to the test account**, click through "Google hasn't verified this app" (Continue, because it is your own test app), tick every requested permission, and return to the terminal. Cases 6 and 7 print a second link.

```bash
npx tsx scripts/oauth-scope-probe.ts metadata
```

```bash
npx tsx scripts/oauth-scope-probe.ts readonly
```

```bash
npx tsx scripts/oauth-scope-probe.ts modify --write
```

```bash
npx tsx scripts/oauth-scope-probe.ts metadata+modify --write
```

```bash
npx tsx scripts/oauth-scope-probe.ts metadata+readonly
```

```bash
npx tsx scripts/oauth-scope-probe.ts incremental-separate --write
```

```bash
npx tsx scripts/oauth-scope-probe.ts incremental-merged --write
```

`--write` lets the script create a temporary label `MailShield-Probe-xxxxxx`, add it to and remove it from one message, and delete it. The script revokes its own tokens at the end of each case. Each case saves one file in `probe-results/`, which git ignores.

## 6. Expected results

"Documented" rows follow Google's scope documentation. "To observe" rows are exactly what this test exists to find out. Record what you see; do not adjust it to match this table.

| Case                  | Check                                                                                              | Expected                                                                                                                                          |
| --------------------- | -------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1 `metadata`          | `messages.get format=full` and `format=raw`                                                        | Documented: refused (403, a "Metadata scope doesn't allow format …" message)                                                                      |
| 1 `metadata`          | `messages.list` with a `q` search                                                                  | Documented: refused (403)                                                                                                                         |
| 1 `metadata`          | `format=metadata`; snippet present?                                                                | Allowed; whether a snippet is returned: **to observe**                                                                                            |
| 2 `readonly`          | all reads                                                                                          | Allowed (200); label creation refused (403)                                                                                                       |
| 3 `modify`            | full read; label add and remove                                                                    | Allowed (200)                                                                                                                                     |
| 4 `metadata+modify`   | `format=full` and `raw`                                                                            | **To observe.** Some public developer reports suggest Google applies the metadata restriction whenever that scope is present; this is unconfirmed |
| 4 `metadata+modify`   | label add and remove                                                                               | **To observe** (expected allowed)                                                                                                                 |
| 5 `metadata+readonly` | `format=full`                                                                                      | **To observe** (same question as case 4)                                                                                                          |
| 6 separate grants     | token 1 keeps only its scopes; token 2 reads full content; revoking token 2 leaves token 1 working | **To observe**                                                                                                                                    |
| 7 merged grants       | token 2 also carries `gmail.metadata`, and full reads are refused                                  | **To observe**                                                                                                                                    |

## 7. Send the results

Send the seven JSON files from `probe-results/`. They contain no mailbox data or secrets, so you can attach them to a comment on the pull request or paste them into the chat. I will fill in the table in `oauth-permission-test.md` and update the documents.

## 8. Clean up

1. Remove `MailShield probe` at <https://myaccount.google.com/connections>.
2. Delete the Desktop client, or shut down the whole test project (**IAM & Admin → Settings → Shut down**).
3. Delete the saved client ID and secret, and the `probe-results/` folder after sending it.

## Troubleshooting

| Message                                                               | Fix                                                                                    |
| --------------------------------------------------------------------- | -------------------------------------------------------------------------------------- |
| "Access blocked: … has not completed the Google verification process" | The account signing in is not listed under **Audience → Test users**.                  |
| `redirect_uri_mismatch`                                               | The client type must be **Desktop app** (it allows the `127.0.0.1` loopback redirect). |
| "Set PROBE_CLIENT_ID and PROBE_CLIENT_SECRET."                        | Set the two variables in the same terminal window (step 5).                            |
| The browser opens the wrong Google account                            | Use a private window signed in only to the test account.                               |
| `npx tsx` not found                                                   | Run `npm ci` in the repository folder first.                                           |
