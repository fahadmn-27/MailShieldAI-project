# Investigation: phishing

> **Read this first.** This transcript was produced by `npm run evaluate:playbook -- --transcript phishing`.
> The agent here is the **scripted reference policy** (a deterministic analyst, not an LLM), and every
> external tool result is **simulated mock data**. It shows the real agent protocol and the backend's
> enforcement: permitted tools only, validated arguments, evidence created only by tools, and every
> action recorded. A transcript from a live model run (DeepSeek or Claude) can be generated the same
> way with `--provider live` once approved.

Agent: scripted/reference-policy-1. External tools: mock (simulated data).
Scenario: Credential phishing: urgency, look-alike link, Reply-To mismatch, failed authentication.

## report_intake - COMPLETED

> Stage report_intake: gathering data with the stage's listing tools.
> Stage report_intake: recording each action from the tool results.
> Decision for "no decision": NOT_APPLICABLE.

Tool calls:

- `get_email_metadata({})` -> OK evidence: sender:external.example
- `load_original_message({})` -> OK evidence: message:0000000000000000000000000000000000000000000000000000000000000001
- `get_user_interaction({})` -> OK
- `record_action({"actionId":"load_metadata","outcome":"PERFORMED","reason":"NONE","assessment":"NO_FINDING","summary":"1 tool result(s); 1 evidence key(s).","evidenceRefs":["sender:external.example"]})` -> OK
- `record_action({"actionId":"preserve_original","outcome":"PERFORMED","reason":"NONE","assessment":"NO_FINDING","summary":"1 tool result(s); 1 evidence key(s).","evidenceRefs":["message:0000000000000000000000000000000000000000000000000000000000000001"]})` -> OK
- `record_action({"actionId":"record_user_interaction","outcome":"PERFORMED","reason":"NONE","assessment":"NO_FINDING","summary":"1 tool result(s); 0 evidence key(s).","evidenceRefs":[]})` -> OK
- `complete_stage({"summary":"Stage report_intake: 0 suspicious or malicious finding(s).","decision":"NOT_APPLICABLE","nextStepRationale":"All actions recorded; continue to the next playbook stage."})` -> OK

Actions:

- **load_metadata**: PERFORMED, NO_FINDING. 1 tool result(s); 1 evidence key(s). Cites: sender:external.example
- **preserve_original**: PERFORMED, NO_FINDING. 1 tool result(s); 1 evidence key(s). Cites: message:0000000000000000000000000000000000000000000000000000000000000001
- **record_user_interaction**: PERFORMED, NO_FINDING. 1 tool result(s); 0 evidence key(s).

Decision: NOT_APPLICABLE. All actions recorded; continue to the next playbook stage.

## initial_triage - COMPLETED

> Stage initial_triage: gathering data with the stage's listing tools.
> Stage initial_triage: recording each action from the tool results.
> Decision for "no decision": NOT_APPLICABLE.

Tool calls:

- `get_email_metadata({})` -> OK evidence: sender:external.example
- `get_user_interaction({})` -> OK
- `read_email_content({})` -> OK
- `run_indicator_rules({"category":"sender"})` -> OK evidence: rule:sender.reply_to_domain_mismatch
- `run_indicator_rules({"category":"content"})` -> OK evidence: rule:content.urgency_or_credentials
- `record_action({"actionId":"sender_identity_check","outcome":"PERFORMED","reason":"NONE","assessment":"SUSPICIOUS","summary":"3 tool result(s); 3 evidence key(s).","evidenceRefs":["sender:external.example","rule:sender.reply_to_domain_mismatch","rule:content.urgency_or_credentials"]})` -> OK
- `record_action({"actionId":"content_pressure_check","outcome":"PERFORMED","reason":"NONE","assessment":"SUSPICIOUS","summary":"3 tool result(s); 2 evidence key(s).","evidenceRefs":["rule:sender.reply_to_domain_mismatch","rule:content.urgency_or_credentials"]})` -> OK
- `record_action({"actionId":"user_context_check","outcome":"PERFORMED","reason":"NONE","assessment":"NO_FINDING","summary":"1 tool result(s); 0 evidence key(s).","evidenceRefs":[]})` -> OK
- `complete_stage({"summary":"Stage initial_triage: 2 suspicious or malicious finding(s).","decision":"NOT_APPLICABLE","nextStepRationale":"Findings raise the suspicion score; continue to the next playbook stage."})` -> OK

Actions:

- **sender_identity_check**: PERFORMED, SUSPICIOUS. 3 tool result(s); 3 evidence key(s). Cites: sender:external.example, rule:sender.reply_to_domain_mismatch, rule:content.urgency_or_credentials
- **content_pressure_check**: PERFORMED, SUSPICIOUS. 3 tool result(s); 2 evidence key(s). Cites: rule:sender.reply_to_domain_mismatch, rule:content.urgency_or_credentials
- **user_context_check**: PERFORMED, NO_FINDING. 1 tool result(s); 0 evidence key(s).

Decision: NOT_APPLICABLE. Findings raise the suspicion score; continue to the next playbook stage.

## header_analysis - COMPLETED

> Stage header_analysis: gathering data with the stage's listing tools.
> Stage header_analysis: following up on listed indicators.
> Stage header_analysis: recording each action from the tool results.
> Decision for "Are the headers authentic and aligned?": NO.

Tool calls:

- `parse_received_chain({})` -> OK evidence: ip:45.155.205.233, header:return_path_domain_mismatch, header:reply_to_domain_mismatch
- `get_receiver_auth_results({})` -> OK evidence: auth:spf, auth:dkim, auth:dmarc
- `verify_email_authentication({})` -> OK evidence: authverify:spf, authverify:dkim, authverify:dmarc [simulated]
- `lookup_ip_reputation({"ip":"45.155.205.233"})` -> OK evidence: iprep:45.155.205.233 [simulated]
- `record_action({"actionId":"extract_headers","outcome":"PERFORMED","reason":"NONE","assessment":"SUSPICIOUS","summary":"2 tool result(s); 6 evidence key(s).","evidenceRefs":["ip:45.155.205.233","header:return_path_domain_mismatch","header:reply_to_domain_mismatch","auth:spf","auth:dkim","auth:dmarc"]})` -> OK
- `record_action({"actionId":"review_received_chain","outcome":"PERFORMED","reason":"NONE","assessment":"SUSPICIOUS","summary":"2 tool result(s); 6 evidence key(s).","evidenceRefs":["ip:45.155.205.233","header:return_path_domain_mismatch","header:reply_to_domain_mismatch","auth:spf","auth:dkim","auth:dmarc"]})` -> OK
- `record_action({"actionId":"review_receiver_auth_results","outcome":"PERFORMED","reason":"NONE","assessment":"SUSPICIOUS","summary":"2 tool result(s); 6 evidence key(s).","evidenceRefs":["ip:45.155.205.233","header:return_path_domain_mismatch","header:reply_to_domain_mismatch","auth:spf","auth:dkim","auth:dmarc"]})` -> OK
- `record_action({"actionId":"verify_authentication","outcome":"PERFORMED","reason":"NONE","assessment":"SUSPICIOUS","summary":"1 tool result(s); 3 evidence key(s).","evidenceRefs":["authverify:spf","authverify:dkim","authverify:dmarc"]})` -> OK
- `record_action({"actionId":"ip_reputation","outcome":"PERFORMED","reason":"NONE","assessment":"MALICIOUS","summary":"1 tool result(s); 1 evidence key(s).","evidenceRefs":["iprep:45.155.205.233"]})` -> OK
- `complete_stage({"summary":"Stage header_analysis: 9 suspicious or malicious finding(s).","decision":"NO","nextStepRationale":"Findings raise the suspicion score; continue to the next playbook stage."})` -> OK

Actions:

- **extract_headers**: PERFORMED, SUSPICIOUS. 2 tool result(s); 6 evidence key(s). Cites: ip:45.155.205.233, header:return_path_domain_mismatch, header:reply_to_domain_mismatch, auth:spf, auth:dkim, auth:dmarc
- **review_received_chain**: PERFORMED, SUSPICIOUS. 2 tool result(s); 6 evidence key(s). Cites: ip:45.155.205.233, header:return_path_domain_mismatch, header:reply_to_domain_mismatch, auth:spf, auth:dkim, auth:dmarc
- **review_receiver_auth_results**: PERFORMED, SUSPICIOUS. 2 tool result(s); 6 evidence key(s). Cites: ip:45.155.205.233, header:return_path_domain_mismatch, header:reply_to_domain_mismatch, auth:spf, auth:dkim, auth:dmarc
- **verify_authentication**: PERFORMED, SUSPICIOUS. 1 tool result(s); 3 evidence key(s). Cites: authverify:spf, authverify:dkim, authverify:dmarc
- **ip_reputation**: PERFORMED, MALICIOUS. 1 tool result(s); 1 evidence key(s). Cites: iprep:45.155.205.233

Decision: NO. Findings raise the suspicion score; continue to the next playbook stage.

## url_analysis - COMPLETED

> Stage url_analysis: gathering data with the stage's listing tools.
> Stage url_analysis: following up on listed indicators.
> Stage url_analysis: recording each action from the tool results.
> Decision for "Malicious or suspicious URL found?": YES.

Tool calls:

- `list_urls({})` -> OK evidence: host:xn--paypl-3ve.example
- `inspect_url({"urlId":"U1"})` -> OK evidence: rule:url.lookalike_or_punycode:xn--paypl-3ve.example, rule:url.visible_destination_mismatch:xn--paypl-3ve.example
- `check_url_reputation({"urlId":"U1"})` -> OK evidence: urlrep:https://xn--paypl-3ve.example/login [simulated]
- `record_action({"actionId":"extract_urls","outcome":"PERFORMED","reason":"NONE","assessment":"NO_FINDING","summary":"1 tool result(s); 1 evidence key(s).","evidenceRefs":["host:xn--paypl-3ve.example"]})` -> OK
- `record_action({"actionId":"inspect_domains","outcome":"PERFORMED","reason":"NONE","assessment":"SUSPICIOUS","summary":"1 tool result(s); 2 evidence key(s).","evidenceRefs":["rule:url.lookalike_or_punycode:xn--paypl-3ve.example","rule:url.visible_destination_mismatch:xn--paypl-3ve.example"]})` -> OK
- `record_action({"actionId":"url_reputation","outcome":"PERFORMED","reason":"NONE","assessment":"MALICIOUS","summary":"1 tool result(s); 1 evidence key(s).","evidenceRefs":["urlrep:https://xn--paypl-3ve.example/login"]})` -> OK
- `complete_stage({"summary":"Stage url_analysis: 3 suspicious or malicious finding(s).","decision":"YES","nextStepRationale":"Findings raise the suspicion score; continue to the next playbook stage."})` -> OK

Actions:

- **extract_urls**: PERFORMED, NO_FINDING. 1 tool result(s); 1 evidence key(s). Cites: host:xn--paypl-3ve.example
- **inspect_domains**: PERFORMED, SUSPICIOUS. 1 tool result(s); 2 evidence key(s). Cites: rule:url.lookalike_or_punycode:xn--paypl-3ve.example, rule:url.visible_destination_mismatch:xn--paypl-3ve.example
- **url_reputation**: PERFORMED, MALICIOUS. 1 tool result(s); 1 evidence key(s). Cites: urlrep:https://xn--paypl-3ve.example/login

Decision: YES. Findings raise the suspicion score; continue to the next playbook stage.

## attachment_analysis - COMPLETED

> Stage attachment_analysis: gathering data with the stage's listing tools.
> Stage attachment_analysis: recording each action from the tool results.
> Decision for "Malicious or suspicious attachment found?": NO.

Tool calls:

- `list_attachments({})` -> OK
- `get_attachment_hashes({})` -> OK
- `record_action({"actionId":"identify_attachments","outcome":"PERFORMED","reason":"NONE","assessment":"NO_FINDING","summary":"1 tool result(s); 0 evidence key(s).","evidenceRefs":[]})` -> OK
- `record_action({"actionId":"hash_attachments","outcome":"NOT_APPLICABLE","reason":"NONE","assessment":"NO_FINDING","summary":"Nothing to analyze for this action.","evidenceRefs":[]})` -> OK
- `record_action({"actionId":"static_analysis","outcome":"NOT_APPLICABLE","reason":"NONE","assessment":"NO_FINDING","summary":"Nothing to analyze for this action.","evidenceRefs":[]})` -> OK
- `record_action({"actionId":"hash_reputation","outcome":"NOT_APPLICABLE","reason":"NONE","assessment":"NO_FINDING","summary":"Nothing to analyze for this action.","evidenceRefs":[]})` -> OK
- `record_action({"actionId":"sandbox_analysis","outcome":"NOT_APPLICABLE","reason":"NONE","assessment":"NO_FINDING","summary":"Nothing to analyze for this action.","evidenceRefs":[]})` -> OK
- `complete_stage({"summary":"Stage attachment_analysis: 0 suspicious or malicious finding(s).","decision":"NO","nextStepRationale":"All actions recorded; continue to the next playbook stage."})` -> OK

Actions:

- **identify_attachments**: PERFORMED, NO_FINDING. 1 tool result(s); 0 evidence key(s).
- **hash_attachments**: NOT_APPLICABLE, NO_FINDING. Nothing to analyze for this action.
- **static_analysis**: NOT_APPLICABLE, NO_FINDING. Nothing to analyze for this action.
- **hash_reputation**: NOT_APPLICABLE, NO_FINDING. Nothing to analyze for this action.
- **sandbox_analysis**: NOT_APPLICABLE, NO_FINDING. Nothing to analyze for this action.

Decision: NO. All actions recorded; continue to the next playbook stage.

## verdict - COMPLETED

> Stage verdict: gathering data with the stage's listing tools.
> Stage verdict: following up on listed indicators.
> Stage verdict: recording each action from the tool results.
> Decision for "no decision": NOT_APPLICABLE.

Tool calls:

- `get_investigation_findings({})` -> OK
- `find_similar_messages({})` -> OK
- `submit_verdict({"classification":"MALICIOUS_PHISHING","confidence":"HIGH","rationale":"2 malicious and 12 suspicious evidence item(s); 0 mandatory coverage gap(s).","evidenceRefs":["iprep:45.155.205.233","urlrep:https://xn--paypl-3ve.example/login","rule:sender.reply_to_domain_mismatch","rule:content.urgency_or_credentials","header:return_path_domain_mismatch","header:reply_to_domain_mismatch","auth:spf","auth:dkim","auth:dmarc","authverify:spf"]})` -> OK
- `propose_actions({"actions":[{"type":"QUARANTINE_MESSAGE","target":"this email","reason":"Confirmed phishing indicators.","evidenceRefs":["iprep:45.155.205.233","urlrep:https://xn--paypl-3ve.example/login","rule:sender.reply_to_domain_mismatch"]},{"type":"NOTIFY_USER","target":"recipient","reason":"Warn the user not to interact.","evidenceRefs":["iprep:45.155.205.233"]}]})` -> OK
- `record_action({"actionId":"correlate_findings","outcome":"PERFORMED","reason":"NONE","assessment":"NO_FINDING","summary":"1 tool result(s); 0 evidence key(s).","evidenceRefs":[]})` -> OK
- `record_action({"actionId":"similar_message_search","outcome":"PERFORMED","reason":"NONE","assessment":"NO_FINDING","summary":"1 tool result(s); 0 evidence key(s).","evidenceRefs":[]})` -> OK
- `record_action({"actionId":"classify","outcome":"PERFORMED","reason":"NONE","assessment":"NO_FINDING","summary":"1 tool result(s); 0 evidence key(s).","evidenceRefs":[]})` -> OK
- `record_action({"actionId":"recommend_actions","outcome":"PERFORMED","reason":"NONE","assessment":"NO_FINDING","summary":"1 tool result(s); 0 evidence key(s).","evidenceRefs":[]})` -> OK
- `complete_stage({"summary":"Stage verdict: 0 suspicious or malicious finding(s).","decision":"NOT_APPLICABLE","nextStepRationale":"All actions recorded; continue to the next playbook stage."})` -> OK

Actions:

- **correlate_findings**: PERFORMED, NO_FINDING. 1 tool result(s); 0 evidence key(s).
- **similar_message_search**: PERFORMED, NO_FINDING. 1 tool result(s); 0 evidence key(s).
- **classify**: PERFORMED, NO_FINDING. 1 tool result(s); 0 evidence key(s).
- **recommend_actions**: PERFORMED, NO_FINDING. 1 tool result(s); 0 evidence key(s).

Decision: NOT_APPLICABLE. All actions recorded; continue to the next playbook stage.

## post_incident - COMPLETED

> Stage post_incident: gathering data with the stage's listing tools.
> Stage post_incident: following up on listed indicators.
> Stage post_incident: recording each action from the tool results.
> Decision for "no decision": NOT_APPLICABLE.

Tool calls:

- `get_investigation_findings({})` -> OK
- `write_report({"summary":"Investigation complete with 19 evidence item(s).","lessonsLearned":"Recorded by the reference policy."})` -> OK
- `record_action({"actionId":"record_iocs","outcome":"PERFORMED","reason":"NONE","assessment":"NO_FINDING","summary":"1 tool result(s); 0 evidence key(s).","evidenceRefs":[]})` -> OK
- `record_action({"actionId":"write_report","outcome":"PERFORMED","reason":"NONE","assessment":"NO_FINDING","summary":"1 tool result(s); 0 evidence key(s).","evidenceRefs":[]})` -> OK
- `record_action({"actionId":"propose_blocklist_updates","outcome":"NOT_PERFORMED","reason":"TOOL_NOT_INTEGRATED","assessment":"INCONCLUSIVE","summary":"The tool for this action returned no result; this is a coverage gap.","evidenceRefs":[]})` -> OK
- `complete_stage({"summary":"Stage post_incident: 0 suspicious or malicious finding(s).","decision":"NOT_APPLICABLE","nextStepRationale":"All actions recorded; continue to the next playbook stage."})` -> OK

Actions:

- **record_iocs**: PERFORMED, NO_FINDING. 1 tool result(s); 0 evidence key(s).
- **write_report**: PERFORMED, NO_FINDING. 1 tool result(s); 0 evidence key(s).
- **propose_blocklist_updates**: NOT_PERFORMED (TOOL_NOT_INTEGRATED), INCONCLUSIVE. The tool for this action returned no result; this is a coverage gap.

Decision: NOT_APPLICABLE. All actions recorded; continue to the next playbook stage.

## Final verdict

- Proposed by agent: MALICIOUS_PHISHING (HIGH), citing iprep:45.155.205.233, urlrep:https://xn--paypl-3ve.example/login, rule:sender.reply_to_domain_mismatch, rule:content.urgency_or_credentials, header:return_path_domain_mismatch, header:reply_to_domain_mismatch, auth:spf, auth:dkim, auth:dmarc, authverify:spf
- After backend guard: **MALICIOUS_PHISHING**
- Mandatory coverage gaps: none
- Proposed actions (awaiting approval): QUARANTINE_MESSAGE, NOTIFY_USER
