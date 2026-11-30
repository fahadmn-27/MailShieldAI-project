/*
 * Risk Engine rules: canonical evidence keys, weights, family caps, and
 * source tiers. Every number here is part of the versioned, documented
 * scoring contract (docs/risk-engine.md). Change RISK_ENGINE_VERSION when
 * any of them change.
 */

export const RISK_ENGINE_VERSION = "risk-1.4.0";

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
  "content:urgency_credentials": 0.2,
  "content:payment_request": 0.35,
  "content:prompt_injection": 0.5,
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
  "url:reputation_suspicious": 0.45,
  "ip:reputation_malicious": 0.5,
  "ip:reputation_suspicious": 0.35,
  "domain:reputation_malicious": 0.55,
  "domain:reputation_suspicious": 0.35,
  "attachment:double_extension": 0.55,
  "attachment:executable_name": 0.5,
  "attachment:unusual_extension": 0.2,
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
