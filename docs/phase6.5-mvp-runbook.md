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

Superseded: there is no local computer to tunnel to. Follow
`docs/phase6.5-staging-runbook.md` (browser only: Vercel staging, Neon, Google Cloud
console and Cloud Shell), Phases B and C.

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
