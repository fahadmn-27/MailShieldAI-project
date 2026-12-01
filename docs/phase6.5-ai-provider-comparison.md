# AI provider comparison: DeepSeek, OpenAI, Anthropic (for real Gmail content)

Date: 2026-12-01. Status: **for your decision. No provider was changed and no real Gmail content was sent anywhere.** The facts below come from each provider's official pages, read today:

- **DeepSeek:** [privacy policy](https://cdn.deepseek.com/policies/en-US/deepseek-privacy-policy.html), [Open Platform terms](https://cdn.deepseek.com/policies/en-US/deepseek-open-platform-terms-of-service.html), [pricing](https://api-docs.deepseek.com/quick_start/pricing/).
- **OpenAI:** ["Your data" (API)](https://developers.openai.com/api/docs/guides/your-data), [Services Agreement](https://openai.com/policies/services-agreement/) (effective 1 January 2026), [API pricing](https://developers.openai.com/api/docs/pricing).
- **Anthropic:** [Commercial Terms](https://www.anthropic.com/legal/commercial-terms) (effective 17 June 2025), [API and data retention](https://platform.claude.com/docs/en/manage-claude/api-and-data-retention), [pricing](https://platform.claude.com/docs/en/about-claude/pricing).

## 1. Privacy and Google Workspace Limited Use

|                                            | DeepSeek                                                                                               | OpenAI                                                                                                                                                                          | Anthropic                                                                                                                                                                   |
| ------------------------------------------ | ------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Training on API inputs**                 | Inputs are used "to train and improve our technology"; opt-out only by request                         | "not used to train or improve OpenAI models (unless you explicitly opt in)"; the contract (§4.2) says OpenAI "will not use Customer Content to develop or improve the Services" | The contract (§B) says "Anthropic may not train models on Customer Content from Services"; retained data "is never used for model training without your express permission" |
| **Default retention**                      | "As long as you have an account"; context cache for hours to days                                      | Abuse-monitoring logs, which may contain prompts and responses, **up to 30 days** by default                                                                                    | Conversation content "is not retained by default" (except Fable and Mythos models: 30 days)                                                                                 |
| **Zero data retention**                    | Not offered                                                                                            | Zero Data Retention or Modified Abuse Monitoring, **by OpenAI's prior approval**                                                                                                | Zero data retention **on request** through sales (the Fable and Mythos models excluded)                                                                                     |
| **Flagged or legal retention**             | —                                                                                                      | Longer if required by law or to prevent harm                                                                                                                                    | Flagged content may be kept **up to 2 years**, even with zero retention                                                                                                     |
| **Data processing agreement**              | Not found                                                                                              | Yes; incorporated in the Services Agreement (§5.3)                                                                                                                              | Not checked in this review; to confirm before launch                                                                                                                        |
| **Storage location**                       | Mainland China                                                                                         | Data residency options exist (not assessed here)                                                                                                                                | US by default; `inference_geo` controls inference location                                                                                                                  |
| **API-specific no-training agreement**     | **None found** in the privacy policy, terms or API docs; only the opt-out right (privacy@deepseek.com) | Contractual (Services Agreement §4.2)                                                                                                                                           | Contractual (Commercial Terms §B)                                                                                                                                           |
| **Limited Use fit for real Gmail content** | **No** (training use not excluded)                                                                     | **Yes in principle:** no training by contract, consent-based transfer, abuse logs up to 30 days to disclose                                                                     | **Yes in principle, strongest by default:** no training by contract, no retention by default                                                                                |

Google's Limited Use rules forbid transfers that are used to train generalized AI models. They allow transfers to provide the user-visible feature, with consent. For OpenAI and Anthropic, our consent card and privacy policy must disclose the provider and its retention (30-day abuse logs, or retention of flagged content).

## 2. Cost per Deep Check (estimates)

**Basis.** The Phase 6.4 live investigation's token profile (DeepSeek):

- agent: 60,357 input tokens, of which 40,576 were cached, plus 12,536 output tokens;
- Behavioral AI: about 2,000 input and 1,500 output tokens.

Other models will use somewhat different token counts, so these are **estimates** at standard prices, excluding cache-write premiums.

| Provider and model          | Price in / out per million tokens (cached in) | Agent per investigation | Behavioral AI per email | **Deep Check total** |
| --------------------------- | --------------------------------------------- | ----------------------: | ----------------------: | -------------------: |
| DeepSeek (current)          | $0.30 / $1.20 peak, half off-peak ($0.006)    |            $0.011–0.021 |            $0.001–0.002 |     **$0.012–0.023** |
| OpenAI `gpt-6.2-sol`        | $2 / $10 ($0.10)                              |                 ≈ $0.17 |                ≈ $0.019 |          **≈ $0.19** |
| Anthropic Claude Haiku 5.5  | $0.10 / $0.50 ($0.01)                         |                ≈ $0.009 |                ≈ $0.001 |         **≈ $0.010** |
| Anthropic Claude Sonnet 5.5 | $2 / $10 ($0.10)                              |                 ≈ $0.17 |                ≈ $0.019 |          **≈ $0.19** |
| Anthropic Claude Opus 5.5   | $4 / $20 ($0.20)                              |                 ≈ $0.34 |                ≈ $0.038 |          **≈ $0.37** |

For a supervisor demonstration of about 10 Deep Checks: Haiku 5.5 ≈ $0.10, Sonnet 5.5 or `gpt-6.2-sol` ≈ $1.90, Opus 5.5 ≈ $3.70.

## 3. Fit with our code

|                             | DeepSeek                                 | OpenAI                                                                                                                        | Anthropic                                                                                                                                                 |
| --------------------------- | ---------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Agent adapter**           | Active (`openai-compatible.ts`)          | `openai-compatible.ts` targets DeepSeek's Chat Completions; would need checking with OpenAI's models and reasoning parameters | **Exists and is tested** (`providers/anthropic.ts`): strict tool schemas, `tool_choice: auto`, effort control, thinking blocks replayed, refusal handling |
| **Behavioral AI adapter**   | Active (Responses API with a Zod schema) | **Exists** (`OpenAIAnalysisProvider`, `store: false`)                                                                         | **Missing:** a new adapter using structured outputs with the same schema                                                                                  |
| **Tool calling**            | Yes                                      | Yes                                                                                                                           | Yes (strict tools)                                                                                                                                        |
| **Structured outputs**      | JSON via the schema adapter              | Yes                                                                                                                           | Yes (`output_config.format`, strict tools)                                                                                                                |
| **Migration effort**        | —                                        | About 2–3 h: verify the agent adapter on OpenAI models, configure, run tests                                                  | About 2–3 h: write and test the Behavioral adapter, configure, run tests                                                                                  |
| **Account and keys needed** | Have                                     | OpenAI API key and billing                                                                                                    | Anthropic API key and billing                                                                                                                             |

## 4. Recommendation

**Use Anthropic for real Gmail content** (Gmail Add-on Deep Checks):

- the strongest default privacy (a contractual no-training clause and no retention by default);
- a tested agent adapter;
- zero data retention is available later.

**Model choice is yours:**

- **Claude Opus 5.5** is the default model in my implementation guidance (≈ $0.37 per Deep Check).
- **Claude Sonnet 5.5** is about half that.
- **Claude Haiku 5.5** costs about the same as DeepSeek today (≈ $0.010).

I will not pick a cheaper model on your behalf. It can be changed later by configuration only.

**Keep DeepSeek only for synthetic data** (the paused Phase 7 evaluation), where no user data is involved.

**OpenAI** is a sound second choice if you prefer it: its Behavioral adapter exists, the agent adapter needs checking, and abuse logs are kept for 30 days by default.

**Before Thursday this needs:**

1. your choice of provider and model;
2. an API key added through the environment's secure credential form (never in chat);
3. approval of a small spending cap for the demonstration (for example $5) and for the integration tests.

**Until then,** add-on Deep Checks run without the AI engines, with the gap disclosed, as the plan already specifies.
