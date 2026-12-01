# MVP runbook: running the Gmail Add-on against MailShield (test account only)

Use the **dedicated test Gmail account** and **synthetic emails** only. Steps marked
**[approval]** create or change an external resource; do them only after you approve them.

## A. Local, no external resources (works now)

```bash
npm run build && npm start            # with your local .env
```

1. Upload `demo/synthetic/*.eml` on the website (Upload EML) and run Deep Check.
2. Or run the scripted demo on a disposable database:

```bash
DEMO_DATABASE_URL=postgresql://... npm run demo:mvp
```

## B. Live add-on in Gmail

Prerequisite: the Apps Script POC results (raw MIME and attachments available under
`current.message.action`). If raw is refused, the add-on still works in reduced mode and says so.

1. **[approval] Public HTTPS URL** for your local MailShield, e.g. a Cloudflare quick
   tunnel (`cloudflared tunnel --url http://localhost:3000`, no account needed; the URL
   changes on each run). Set `APP_URL` and `AUTH_URL` to it and restart.
2. **[approval] Google Cloud project for the test** (deferred item):
   - Add `https://<tunnel>/api/auth/callback/google` to the Google sign-in OAuth client's
     redirect URIs (or use a separate test OAuth client).
   - Enable the _Google Workspace Add-ons API_ and the _Gmail API_.
   - Create the deployment from `addon/deployment.template.json` (replace `APP_URL`):

```bash
gcloud workspace-add-ons deployments create mailshield-mvp --deployment-file=addon/deployment.json
```

```bash
gcloud workspace-add-ons deployments install mailshield-mvp
```

3. Read the add-on service account:

```bash
gcloud workspace-add-ons get-authorization
```

Then set, and restart MailShield:

- `ADDON_SERVICE_ACCOUNT` = that service account email;
- `ADDON_AUDIENCES` = `https://<tunnel>/api/addon/gmail/open,https://<tunnel>/api/addon/gmail/start,https://<tunnel>/api/addon/gmail/status`;
- `ADDON_CLIENT_ID` = the client ID in the user ID token (the POC-2 server prints it).

4. In the test Gmail account: open a synthetic email → MailShield → **Connect to
   MailShield** → sign in with the same account → **Connect** → back in Gmail, **Send and
   analyze** → **Show result**.

## C. AI for Gmail emails (only after your approval)

1. Choose the provider and model. Recommended: Anthropic. Haiku 5.5 costs about
   $0.01 per Deep Check; Sonnet 5.5 about $0.19.
2. Set a spending cap in the provider console (e.g. $5).
3. Add the key through the secure environment form (never in chat or in a file you commit).
4. Set the provider and approve it for Gmail data:

```bash
AI_PROVIDER=anthropic
ANTHROPIC_MODEL=claude-haiku-5-5
PLAYBOOK_AGENT_PROVIDER=anthropic
PLAYBOOK_AGENT_MODEL=claude-haiku-5-5
ADDON_AI_PROVIDERS_APPROVED=anthropic
```

Without step C, add-on Deep Checks run without AI and say so.
