# Gmail permission test (Phase 6.1 verification)

For the exact steps on your own computer (software, commands, permissions, expected results), see [`oauth-permission-test-runbook.md`](oauth-permission-test-runbook.md).

This test shows what Google itself enforces for each Gmail permission (scope), as opposed to what MailShield enforces in its own code. Its results decide whether monitoring and Deep Check use separate tokens (Option A) or one token with application-enforced limits (Option B). Do not assume that adding `gmail.metadata` to a broader token blocks full-content reads; this test is how we find out.

The probe script (`scripts/oauth-scope-probe.ts`) records only HTTP status codes, Google's error reason and message, the token's granted scopes, and yes/no flags for which fields came back. It never prints or saves message content, headers, snippets, addresses, message IDs, or tokens. Results are written to `probe-results/`, which is excluded from git.

## What you need

- A **dedicated Google test account** (a new free Gmail account). Never use a personal, university, or team account.
- A **separate Google Cloud test project**, not the project used by the deployed site. This costs nothing: the Gmail API is free and no billing is required.
- A computer with this repository checked out, Node.js, and `npm install` done.

## 1. Prepare the test mailbox

Sign in to the test account and send it two harmless emails from any other address:

1. A plain-text email with the subject `Probe 1`.
2. An email with the subject `Probe 2` and a small harmless attachment, such as a text file.

## 2. Create the test Google Cloud project

1. Open <https://console.cloud.google.com/>, create a project named, for example, `mailshield-oauth-probe`.
2. **APIs & Services → Library**: enable **Gmail API**.
3. **Google Auth Platform → Branding** (the OAuth consent screen): user type **External**, app name `MailShield probe`, and your support email. Leave the publishing status as **Testing**.
4. **Audience → Test users**: add the test account's address.
5. **Data access → Add or remove scopes**: add `.../auth/gmail.metadata`, `.../auth/gmail.readonly`, and `.../auth/gmail.modify`. Google will show them as restricted. This is expected and allowed for test users.
6. **Clients → Create client**: type **Desktop app**. Copy the client ID and client secret. Keep them out of chat, git, and screenshots.

## 3. Run each case

Run every case from a clean state. Before each case, open <https://myaccount.google.com/connections> while signed in to the test account and remove access for `MailShield probe` if it is listed. The script also revokes its tokens at the end unless you pass `--keep-grants`.

In a terminal (PowerShell example):

```powershell
$env:PROBE_CLIENT_ID = "<client id>"
$env:PROBE_CLIENT_SECRET = "<client secret>"
npx tsx scripts/oauth-scope-probe.ts metadata
```

The script prints a URL. Open it in a browser **signed in only to the test account**, approve, and return to the terminal. Cases with two steps print a second URL.

Run these cases in this order. Add `--write` only where shown: it creates a temporary label `MailShield-Probe-xxxxxx` on the test account, adds it to and removes it from one message, then deletes it.

| #   | Command argument               | Question it answers                                                                 |
| --- | ------------------------------ | ----------------------------------------------------------------------------------- |
| 1   | `metadata`                     | What does a metadata-only token allow? Is the snippet returned?                     |
| 2   | `readonly`                     | Baseline: full reads with a read-only token.                                        |
| 3   | `modify --write`               | Does modify allow full reads and labels?                                            |
| 4   | `metadata+modify --write`      | With metadata added to modify, does Google block `format=full` and `raw`?           |
| 5   | `metadata+readonly`            | Same question with read-only.                                                       |
| 6   | `incremental-separate --write` | Two separate grants (`include_granted_scopes=false`): are the tokens kept separate? |
| 7   | `incremental-merged --write`   | Two merged grants (`include_granted_scopes=true`): do the scopes combine?           |

Cases 6 and 7 re-test the first token after the second consent and again after revoking the second token.

## 4. Record the results

Send the JSON files in `probe-results/` to the project lead (they contain no mailbox data). Fill in this table from them:

| Check                                                               | Case | Result |
| ------------------------------------------------------------------- | ---- | ------ |
| Metadata token: `format=full` refused?                              | 1    |        |
| Metadata token: `format=raw` refused?                               | 1    |        |
| Metadata token: snippet present in `format=metadata`?               | 1    |        |
| Metadata token: `q` search refused?                                 | 1    |        |
| Field mask removes the snippet?                                     | 1, 2 |        |
| Modify token: `format=full` allowed?                                | 3    |        |
| Metadata + modify: `format=full` refused?                           | 4    |        |
| Metadata + modify: labels can be added and removed?                 | 4    |        |
| Separate grants: token 1 scopes unchanged after the second consent? | 6    |        |
| Separate grants: token 2 can read `format=full`?                    | 6    |        |
| Separate grants: token 1 still works after token 2 is revoked?      | 6    |        |
| Merged grants: token 2 includes metadata and gets refused?          | 7    |        |

## 5. How the result is used

- **Option A (separate tokens)** is used only if case 4 refuses full and raw reads while allowing labels, **and** case 6 shows two independent tokens: the first keeps only its own scopes, the second can read full content, and revoking one leaves the other working. Then the monitoring token is restricted by Google, and the Deep Check token is requested separately when the user first runs a Deep Check.
- **Option B (one token)** is used otherwise. Metadata-only is then enforced only by MailShield's code and database.

Either way, MailShield keeps all of its own enforcement (the metadata-only Gmail client, Deep Check authorization records, tier checks, and import rules). Google's restriction, if confirmed, is an extra layer, not a replacement.

## Which restrictions are enforced where

| Restriction                                                          | Enforced by                                                               |
| -------------------------------------------------------------------- | ------------------------------------------------------------------------- |
| A token without Gmail scopes cannot read mail                        | Google                                                                    |
| A token with only `gmail.metadata` cannot read bodies                | Google (confirmed by case 1)                                              |
| A token with `gmail.metadata` plus broader scopes cannot read bodies | Google only if cases 4 and 6 confirm it; otherwise not enforced by Google |
| `gmail.modify` can read bodies and move mail to Trash                | Allowed by Google; MailShield must restrict its own use                   |
| Automatic analysis reads metadata only                               | MailShield: metadata-only client, tier check, import rules, tests         |
| Deep Check reads content only for an email the user chose            | MailShield: Deep Check authorization record                               |
| Labels only add or remove MailShield's own labels                    | MailShield: label client and tests                                        |
| Nothing is sent to AI providers automatically                        | MailShield: tier check and egress tests                                   |

## Clean up

1. Remove `MailShield probe` at <https://myaccount.google.com/connections>.
2. Delete the Desktop client in the test project, or delete the whole test project.
3. Delete the `probe-results/` files after sharing them.
