# Live integration check: 2026-11-30

Run with `scripts/integration-check.ts` against the real services, using harmless test indicators only: `8.8.8.8`, `example.com`, and the EICAR antivirus test file (harmless by design). No email content was sent anywhere. No LLM was used: the complete investigation used the scripted reference policy. ANY.RUN was inactive.

## Each integration on its own

| Check                                                                                       | Result                                                                                                                                                         |
| ------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| IPinfo Lite, `8.8.8.8`                                                                      | OK: AS15169 Google LLC, US                                                                                                                                     |
| AbuseIPDB, `8.8.8.8`                                                                        | OK: score 0, **239 reports**, whitelisted. Verdict **UNKNOWN**: reports exist, so this is not "no reported abuse"                                              |
| VirusTotal file, EICAR SHA-256                                                              | OK: 65 engines malicious, label `virus.eicar/test`. Verdict **MALICIOUS**                                                                                      |
| VirusTotal file, unseen hash                                                                | NOT_FOUND, which becomes **UNKNOWN** (never safe)                                                                                                              |
| VirusTotal URL identifier, `https://www.google.com/`                                        | Our SHA-256 identifier equals VirusTotal's object ID, and the documented base64 form resolves to the same object. Lookups by hash work without sending the URL |
| VirusTotal URL report, `https://www.google.com/`                                            | OK: **CLEAN**                                                                                                                                                  |
| urlscan.io private scan, `https://example.com/`                                             | OK: not malicious, score 0. Verdict **CLEAN** (1 private scan used)                                                                                            |
| DNS over HTTPS                                                                              | `example.com` TXT `v=spf1 -all`; `_dmarc.example.com` `p=reject`                                                                                               |
| Independent SPF/DKIM/DMARC, synthetic unsigned message "from" example.com sent from 8.8.8.8 | SPF **FAIL**, DKIM **NONE** (verified absence), DMARC **FAIL**                                                                                                 |

## Complete investigation (all seven stages, scripted agent, live tools)

Synthetic email "from" `test@example.com`, sent from `8.8.8.8`, linking to `https://example.com/`, with the EICAR test file attached. Consent: lookups on, URL submission on, file upload off.

| Stage       | External tools                                                                           | Key evidence                                                                |
| ----------- | ---------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- |
| Triage      | none                                                                                     | payment-request wording (SUSPICIOUS)                                        |
| Headers     | `verify_email_authentication` OK, `lookup_ip_reputation` OK                              | verified SPF FAIL, DKIM VERIFIED_ABSENCE, DMARC FAIL; IP reputation UNKNOWN |
| URLs        | `check_url_reputation` OK                                                                | example.com CLEAN via VirusTotal and urlscan                                |
| Attachments | `static_scan_attachment` OK, `lookup_file_hash` OK, `submit_to_sandbox` CONSENT_REQUIRED | EICAR hash MALICIOUS via VirusTotal; sandbox skipped (optional, no consent) |
| Verdict     | none                                                                                     | **MALICIOUS_PHISHING**                                                      |

Security gaps: none. Unknown evidence: `iprep:8.8.8.8`. Duration: 29 s.
