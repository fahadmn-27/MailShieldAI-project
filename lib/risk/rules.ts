/*
 * Risk Engine rules: canonical evidence keys, weights, family caps, and
 * source tiers. Every number here is part of the versioned, documented
 * scoring contract (docs/risk-engine.md). Change RISK_ENGINE_VERSION when
 * any of them change.
 */

export const RISK_ENGINE_VERSION = "risk-1.5.0";

/**
 * The score ranks how severe the risk is from the evidence found. It is not a
 * probability that the email is phishing and is not calibrated as one.
 */
export const SCORE_MEANING =
  "Risk severity index (0-100) built from weighted evidence; not a probability that the email is phishing.";

/**
 * Confidence rates how well the evidence supports the verdict (agreement,
 * coverage, confirmation). It is a heuristic, not a calibrated probability of
 * being correct, so it never reaches 1.
 */
export const CONFIDENCE_MEANING =
  "Heuristic evidence-strength rating (0-0.95); not a calibrated probability that the verdict is correct.";
export const CONFIDENCE_MAX = 0.95;
/** Agreement credit for an engine whose evidence is shared with the Indicator engine. */
export const SHARED_EVIDENCE_CREDIT = 0.5;

export type Family =
  | "identity"
  | "content"
  | "authentication"
  | "url"
  | "ip"
  | "domain"
  | "attachment";

/** Higher tier wins when the same fact is reported by several sources. */
export type Tier =
  "RULE" | "REPORTED" | "LOCAL_ANALYSIS" | "VERIFIED" | "EXTERNAL";
export const TIER_RANK: Record<Tier, number> = {
  RULE: 1,
  REPORTED: 1,
  LOCAL_ANALYSIS: 2,
  VERIFIED: 3,
  EXTERNAL: 4,
};

/** Correlated signals in one family cannot push the score past its cap. */
export const FAMILY_CAPS: Record<Family, number> = {
  identity: 0.55,
  content: 0.65,
  authentication: 0.6,
  url: 0.8,
  ip: 0.5,
  /** Sender and Reply-To domain reputation (risk-1.2.0). Never confirmed. */
  domain: 0.6,
  attachment: 0.85,
};

/** Suspicion weights (0-1) per canonical indicator type. */
export const WEIGHTS = {
  "identity:display_address_mismatch": 0.45,
  "identity:sender_malformed": 0.35,
  "identity:reply_to_mismatch": 0.25,
  "identity:return_path_mismatch": 0.15,
  "identity:no_received_chain": 0.15,
  /** risk-1.5.0: sender or Reply-To domain imitating the recipient's domain or the displayed brand. */
  "identity:sender_lookalike": 0.45,
  /** risk-1.5.0: reply subject without thread headers (weak alone). */
  "identity:fake_reply": 0.15,
  "content:urgency_credentials": 0.2,
  "content:payment_request": 0.35,
  "content:prompt_injection": 0.5,
  /** risk-1.5.0: English, Arabic, and mixed-language fraud patterns. */
  "content:payment_redirection": 0.45,
  "content:payroll_diversion": 0.45,
  "content:gift_card_request": 0.45,
  "content:card_data_request": 0.4,
  "content:bec_request": 0.4,
  "content:password_in_message": 0.15,
  "auth:spf:verified_fail": 0.3,
  "auth:dkim:verified_fail": 0.4,
  "auth:dmarc:verified_fail": 0.45,
  "auth:spf:reported_fail": 0.15,
  "auth:dkim:reported_fail": 0.2,
  "auth:dmarc:reported_fail": 0.25,
  "url:lookalike": 0.55,
  "url:visible_mismatch": 0.4,
  "url:ip_host": 0.4,
  "url:shortener": 0.15,
  /** risk-1.5.0: OAuth consent link asking for mailbox access for a foreign app. */
  "url:oauth_consent": 0.55,
  "url:file_download": 0.3,
  "url:reputation_suspicious": 0.45,
  "ip:reputation_malicious": 0.5,
  "ip:reputation_suspicious": 0.35,
  "domain:reputation_malicious": 0.55,
  "domain:reputation_suspicious": 0.35,
  "attachment:double_extension": 0.55,
  "attachment:executable_name": 0.5,
  "attachment:unusual_extension": 0.2,
  "attachment:disk_image": 0.45,
  "attachment:html_file": 0.3,
  "attachment:reputation_suspicious": 0.5,
  "attachment:static_high": 0.45,
  "attachment:static_medium": 0.2,
  /** Simulated (mock) malicious results never count as confirmed. */
  simulated_malicious: 0.5,
} as const;

export const STATIC_HIGH_WEIGHTS: Record<string, number> = {
  executable_content: 0.6,
  html_credential_form: 0.6,
  archive_executable: 0.55,
  office_macros: 0.5,
  pdf_javascript: 0.5,
  pdf_launch: 0.5,
  rtf_embedded_object: 0.5,
  script_content: 0.5,
  type_mismatch: 0.45,
};

/** Confirmed malicious evidence sets a floor; two confirmed families raise it. */
export const CONFIRMED_FLOOR = 90;
export const CONFIRMED_FLOOR_MULTI = 95;

/** The Behavioral AI is one bounded term; it saw the rule findings, so it is capped. */
export const BEHAVIORAL_CONFIDENCE_FACTOR = {
  HIGH: 0.9,
  MEDIUM: 0.7,
  LOW: 0.5,
} as const;
export const BEHAVIORAL_CAP = 0.6;

export const THRESHOLDS = {
  malicious: 70,
  suspicious: 40,
  benignMax: 20,
} as const;

export const COMPLETENESS_PENALTIES = {
  behavioralMissing: 20,
  indicatorMissing: 10,
  playbookMissing: 30,
  perMissingCheck: 8,
  missingChecksMax: 40,
  perUnknown: 5,
  unknownMax: 20,
} as const;

export function hostOf(value: string) {
  const target = value.includes("->")
    ? value.split("->").pop()!.trim()
    : value.trim();
  try {
    return new URL(target).hostname.toLowerCase();
  } catch {
    return target
      .toLowerCase()
      .replace(/^https?:\/\//, "")
      .split(/[/?#:]/)[0];
  }
}

export type RuleMapping = {
  key: string;
  family: Family;
  weightKey: keyof typeof WEIGHTS;
  label: string;
};

/** Maps an Indicator-engine check (or the same rule inside the Playbook) to its canonical key. */
export function mapRule(
  checkId: string,
  supportingValue: string,
  attachmentId: (name: string) => string,
): RuleMapping | null {
  switch (checkId) {
    case "sender.missing_or_malformed":
      return {
        key: "identity:sender_malformed",
        family: "identity",
        weightKey: "identity:sender_malformed",
        label: "Missing or malformed sender",
      };
    case "sender.display_address_mismatch":
      return {
        key: "identity:display_address_mismatch",
        family: "identity",
        weightKey: "identity:display_address_mismatch",
        label: "Display name shows a different address",
      };
    case "sender.reply_to_domain_mismatch":
      return {
        key: "identity:reply_to_mismatch",
        family: "identity",
        weightKey: "identity:reply_to_mismatch",
        label: "Reply-To goes to a different domain",
      };
    case "content.urgency_or_credentials":
      return {
        key: "content:urgency_credentials",
        family: "content",
        weightKey: "content:urgency_credentials",
        label: "Urgency or credential request",
      };
    case "content.payment_request":
      return {
        key: "content:payment_request",
        family: "content",
        weightKey: "content:payment_request",
        label: "Payment or bank-detail request",
      };
    case "sender.lookalike_domain":
      return {
        key: "identity:sender_lookalike",
        family: "identity",
        weightKey: "identity:sender_lookalike",
        label: "Sender domain imitates a known domain",
      };
    case "thread.reply_without_thread_headers":
      return {
        key: "identity:fake_reply",
        family: "identity",
        weightKey: "identity:fake_reply",
        label: "Reply subject without a real conversation",
      };
    case "content.payment_redirection":
      return {
        key: "content:payment_redirection",
        family: "content",
        weightKey: "content:payment_redirection",
        label: "Payments redirected to a new bank account",
      };
    case "content.payroll_diversion":
      return {
        key: "content:payroll_diversion",
        family: "content",
        weightKey: "content:payroll_diversion",
        label: "Salary account change request",
      };
    case "content.card_data_request":
      return {
        key: "content:card_data_request",
        family: "content",
        weightKey: "content:card_data_request",
        label: "Request for payment-card details",
      };
    case "content.gift_card_request":
      return {
        key: "content:gift_card_request",
        family: "content",
        weightKey: "content:gift_card_request",
        label: "Gift-card request",
      };
    case "content.bec_request":
      return {
        key: "content:bec_request",
        family: "content",
        weightKey: "content:bec_request",
        label: "Money request under pressure or secrecy",
      };
    case "content.password_in_message":
      return {
        key: "content:password_in_message",
        family: "content",
        weightKey: "content:password_in_message",
        label: "Password supplied in the message",
      };
    case "url.oauth_consent":
      return {
        key: `url:${hostOf(supportingValue)}:oauth_consent`,
        family: "url",
        weightKey: "url:oauth_consent",
        label: "Link asks to grant an app access to your mailbox",
      };
    case "url.file_download":
      return {
        key: `url:${hostOf(supportingValue)}:file_download`,
        family: "url",
        weightKey: "url:file_download",
        label: "Link downloads an archive or program",
      };
    case "attachment.disk_image":
      return {
        key: `file:${attachmentId(supportingValue)}:disk_image`,
        family: "attachment",
        weightKey: "attachment:disk_image",
        label: "Disk-image attachment",
      };
    case "attachment.html_file":
      return {
        key: `file:${attachmentId(supportingValue)}:html_file`,
        family: "attachment",
        weightKey: "attachment:html_file",
        label: "Web-page attachment",
      };
    case "url.ip_address":
      return {
        key: `url:${hostOf(supportingValue)}:ip_host`,
        family: "url",
        weightKey: "url:ip_host",
        label: "Link uses a numeric IP address",
      };
    case "url.shortener":
      return {
        key: `url:${hostOf(supportingValue)}:shortener`,
        family: "url",
        weightKey: "url:shortener",
        label: "Link uses a URL shortener",
      };
    case "url.lookalike_or_punycode":
      return {
        key: `url:${hostOf(supportingValue)}:lookalike`,
        family: "url",
        weightKey: "url:lookalike",
        label: "Look-alike or punycode domain",
      };
    case "url.visible_destination_mismatch":
      return {
        key: `url:${hostOf(supportingValue)}:visible_mismatch`,
        family: "url",
        weightKey: "url:visible_mismatch",
        label: "Link text shows a different destination",
      };
    case "attachment.double_extension":
      return {
        key: `file:${attachmentId(supportingValue)}:double_extension`,
        family: "attachment",
        weightKey: "attachment:double_extension",
        label: "Attachment has a double extension",
      };
    case "attachment.executable_or_script":
      return {
        key: `file:${attachmentId(supportingValue)}:executable_name`,
        family: "attachment",
        weightKey: "attachment:executable_name",
        label: "Attachment has an executable or script extension",
      };
    case "attachment.unusual_extension":
      return {
        key: `file:${attachmentId(supportingValue)}:unusual_extension`,
        family: "attachment",
        weightKey: "attachment:unusual_extension",
        label: "Attachment has an unusual extension",
      };
    default:
      return null;
  }
}
