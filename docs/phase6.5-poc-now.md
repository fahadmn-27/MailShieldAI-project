# Do now: Apps Script permission test (about 60–90 minutes)

Approved resources only: (1) a test Gmail account and (2) an Apps Script project. No Cloud console, no billing, no tunnel. Use synthetic emails only. The full guide is in `docs/phase6.5-poc-setup.md` (Parts A and B).

## 1. Test account (5 min)

Create a new Gmail account used only for this, for example `mailshield.poc.<anything>@gmail.com`.

## 2. Test files (10 min, on your computer)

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

The hashes it prints must start with `10302efa…` (note), `da851150…` (1 MB) and `072a49af…` (20 MB).

## 3. Four synthetic emails (10 min)

From a second Gmail account, send these to the test account:

| Email | Subject              | Body                                                   | Attachments                                            |
| ----- | -------------------- | ------------------------------------------------------ | ------------------------------------------------------ |
| E1    | `POC E1 plain`       | `Synthetic test message one. No personal data.`        | none                                                   |
| E2    | `POC E2 attachments` | `Synthetic test message two, with two attachments.`    | `poc-files/poc-note.txt`, `poc-files/poc-data-1mb.dat` |
| E3    | `POC E3 large`       | `Synthetic test message three, large attachment.`      | `poc-files/poc-data-20mb.dat`                          |
| E4    | `POC E4 link`        | `Synthetic test message four: https://example.com/poc` | none                                                   |

In the test account, open each email and choose **⋮ → Download message**. Save the files as `E1.eml` … `E4.eml` outside the repository.

## 4. Apps Script add-on (15 min)

1. Signed in **only** as the test account, go to <https://script.google.com>, click **New project** and name it `MailShield POC`.
2. Open **Project Settings** (gear icon) and tick **Show "appsscript.json" manifest file in editor**.
3. Replace `appsscript.json` with `poc/gmail-addon/apps-script/appsscript.json`, and `Code.gs` with `poc/gmail-addon/apps-script/Code.gs`. Click **Save**.
4. Click **Services +**, choose **Gmail API**, then **Add**, and save.
5. Re-open `appsscript.json`. `oauthScopes` must list only these three; remove anything else and save:
   - `gmail.addons.execute`
   - `gmail.addons.current.message.action`
   - `script.external_request`
6. **Deploy → Test deployments → Install → Done.**

## 5. Run the tests (30 min, plus waits)

1. Reload Gmail as the test account. Open **E2**, click the MailShield POC icon in the right-hand panel, and authorize.
2. **Screenshot the Google consent screen.** If it asks for anything broader than viewing messages when you interact with the add-on, running as a Gmail add-on, and connecting to external services, stop and send me the screenshot.
3. Before you click anything, the panel must say "Nothing from this email has been read."
4. Run these and copy each JSON result into a file:

| Step | Open | Click                                                 | Save as            |
| ---- | ---- | ----------------------------------------------------- | ------------------ |
| 1    | E2   | Consent: run P1–P6 on this message                    | `ps-E2.json`       |
| 2    | E1   | Consent: run P1–P6 on this message                    | `ps-E1.json`       |
| 3    | E1   | Run P-OTHER                                           | `ps-other.json`    |
| 4    | E3   | Consent: run P1–P6 on this message                    | `ps-E3-large.json` |
| 5    | any  | Run P9 at about 2, 10, 30 and 60 minutes after step 4 | `ps-P9-2m.json` …  |
| 6    | E4   | Turn P8 probe on, re-open E4, then turn it off        | `ps-P8.json`       |

5. On your computer, for E1, E2 and E3:

   ```bash
   npm run poc:compare-eml -- path/to/E2.eml
   ```

   Save each output as `eml-E2.json` and so on.

6. Optional: open E2 in the Gmail mobile app and note whether the add-on works there.

## 6. Send me

The `ps-*.json` and `eml-*.json` files, plus the consent screenshot. They contain no email content or secrets. **Send the first results (steps 1–4) as soon as you have them; don't wait for the 60-minute P9 check.**
