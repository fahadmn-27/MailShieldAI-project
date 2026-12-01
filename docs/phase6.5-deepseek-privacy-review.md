# Phase 6.5: DeepSeek API privacy review and Google Limited Use compatibility

Date: 2026-12-01. Status: **review for your decision. No real Gmail content has been or will be sent to DeepSeek.**

All statements come from DeepSeek's official documents, read on 2026-12-01. The hosts `cdn.deepseek.com` and `static.deepseek.com` were added to this session's allowlist for read-only access.

**Sources:**

- [D1] Privacy Policy, last updated 10 February 2026: <https://cdn.deepseek.com/policies/en-US/deepseek-privacy-policy.html>
- [D2] Open Platform Terms of Service, released 22 April 2026, effective 29 April 2026: <https://cdn.deepseek.com/policies/en-US/deepseek-open-platform-terms-of-service.html>
- [D3] Context caching on disk: <https://api-docs.deepseek.com/guides/kv_cache>
- [G1] Google Workspace API user data and developer policy (Limited Use): <https://developers.google.com/workspace/workspace-api-user-data-developer-policy>

## 1. What DeepSeek states

| Topic                                            | DeepSeek's statement                                                                                                                                                                                                                      | Source      |
| ------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------- |
| Operator and law                                 | Hangzhou DeepSeek Artificial Intelligence Co., Ltd.; terms governed by the laws of the People's Republic of China (mainland)                                                                                                              | D1, D2 §10  |
| Storage location                                 | "we directly collect, process and store your Personal Data in People's Republic of China"                                                                                                                                                 | D1          |
| Use of inputs for training                       | User inputs ("Prompts" or "Inputs") are collected and used "To improve and develop the Services and to train and improve our technology, such as our machine learning models and algorithms"                                              | D1          |
| Opt-out                                          | The policy lists "the right to opt-out of using your Personal Data for training our models or optimizing our technologies". It is a right to request, not a default, and no API setting is documented                                     | D1          |
| API-specific no-training commitment              | **None found.** The Open Platform terms describe input and output ownership (the developer keeps rights in inputs) but do not exclude API inputs from training                                                                            | D2 §4       |
| Developer responsibility                         | The developer must disclose its rules to end users and obtain their consent "for the collection, processing of personal information, and delegation of personal information processing to us", and must handle end users' rights requests | D2 §3.3     |
| End users of developer apps                      | Not covered by DeepSeek's privacy policy: "The developer operating the application, as the controller… should disclose the relevant… policies to the end users"                                                                           | D1, D2 §5.5 |
| Retention                                        | "for as long as necessary"; inputs are kept "for as long as you have an account", and longer for legal or legitimate-interest purposes                                                                                                    | D1          |
| Context cache                                    | On by default for every API request and stored on disk; "automatically cleared, usually within a few hours to a few days"                                                                                                                 | D3          |
| Sensitive data                                   | "The Services are not designed or intended to process sensitive Personal Data… you should not provide sensitive Personal Data"                                                                                                            | D1          |
| Data processing agreement or zero data retention | Not offered in the documents reviewed                                                                                                                                                                                                     | D1, D2      |

## 2. Compatibility with Google Workspace Limited Use

What Google requires of data from Gmail scopes [G1]:

- **Transfer** only to provide a visible user feature, **and only with the user's consent**.
- **No** "transferring, selling, or using user data to create, train, or improve a machine learning or artificial intelligence model beyond that specific user's personalized model".
- Encryption in transit and at rest, and prompt-injection protection.
- A public Limited Use statement.

| Requirement                                | DeepSeek as documented                                                                                        | Assessment                                                                                                                         |
| ------------------------------------------ | ------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| User consent before transfer               | MailShield's consent card can satisfy this                                                                    | Can be met by our design                                                                                                           |
| **No use for training generalized models** | Inputs may be used to train DeepSeek's models; no contractual or API-level exclusion; opt-out by request only | **Not demonstrated. Treat as incompatible** until DeepSeek gives a written, contractual no-training commitment for our API account |
| Retention limited to the feature           | Kept as long as the account exists; context cache for hours to days                                           | **Not demonstrated**; no deletion commitment for API inputs                                                                        |
| Cross-border transfer                      | Stored in mainland China                                                                                      | A legal review is needed for the users' jurisdictions; not assessed here                                                           |
| Sensitive data                             | DeepSeek asks not to receive sensitive personal data; real email routinely contains it                        | Conflict for real mail                                                                                                             |

**Conclusion:**

- On DeepSeek's current published terms, sending **real Gmail content** (from the add-on or any Gmail scope) to the DeepSeek API **cannot be shown to meet Google's Limited Use requirements**. It also conflicts with DeepSeek's own advice not to send sensitive personal data.
- **Synthetic evaluation data is unaffected:** the Phase 7 datasets contain no personal data and no Google user data, so the paused Option A evaluation can still use DeepSeek legally once resumed.

## 3. Options for real Gmail content (your decision)

1. **No AI engines for add-on content until resolved (recommended first step).**
   - The Gmail Add-on Deep Check runs the Indicator Engine, the Playbook with its deterministic and lookup tools, and the Risk Engine.
   - Gaps are disclosed in the report ("AI analysis unavailable for Gmail Add-on messages").
   - EML uploads by the user keep today's behaviour under the user's own consent; this is outside Google's policy because no Google scope is involved.
   - Website consent text must still disclose DeepSeek's terms.
2. **Ask DeepSeek for a written commitment** (privacy@deepseek.com) covering:
   - no training on our API inputs;
   - a deletion period;
   - a data processing agreement.

   Then repeat this review. Exercising the training opt-out alone is not a contractual guarantee.

3. **Use a different provider for real Gmail content.** The code already supports an OpenAI provider for the Behavioral AI and Anthropic or OpenAI-compatible providers for the agent. Any candidate must pass the same review first: official API terms on training, retention, data processing agreement and storage region. **I have not verified any other provider's terms in this review.** That would be a separate check needing those providers' documentation hosts.

## 4. Controls already in place, and what Phase 6.5 adds

**Already in place:**

- Nothing reaches an AI provider automatically; AI analysis needs an explicit, per-email Deep Check authorization.
- The structural prompt-injection wrapper and detector satisfy Google's "prompt injection protection" requirement and should be documented as such.

**Added in Phase 6.5:**

- A provider allowlist **per data origin**: `GMAIL_ADDON` content may only go to providers marked Limited-Use compatible.
- Until a provider is approved, that list is empty and the AI engines are skipped for add-on content, with the gap disclosed.
- Tests prove that no request to an AI provider is made for add-on content while the list is empty.
