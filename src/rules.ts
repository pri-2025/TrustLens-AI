/**
 * Deterministic rules engine — Phase 2.
 *
 * Rules are applied in order. Each rule produces a RuleSignal with matched evidence.
 * Critical rules (severity === "critical") cannot be overridden by AI model output.
 *
 * Input text is treated as untrusted — no eval, no dynamic code execution.
 */

export type RuleSeverity = "critical" | "high" | "medium" | "low";

export interface RuleSignal {
  id: string;
  name: string;
  description: string;
  evidence: string[];
  severity: RuleSeverity;
  recommendation: string;
}

export interface RuleEvaluationResult {
  matchedSignals: RuleSignal[];
  criticalCount: number;
  highCount: number;
  summary: string;
}

// ---------------------------------------------------------------------------
// Rule definitions
// ---------------------------------------------------------------------------

interface RuleDef {
  id: string;
  name: string;
  description: string;
  severity: RuleSeverity;
  recommendation: string;
  patterns: RegExp[];
  /** If true, ANY pattern match triggers the signal. Otherwise ALL must match. */
  anyMatch?: boolean;
  /** Optional combined-context check: requires both A and B to be present */
  contextCheck?: (normalized: string) => boolean;
}

const RULE_DEFINITIONS: RuleDef[] = [
  // -------------------------------------------------------------------------
  // 1. OTP / PIN / CVV / password requests (CRITICAL — common fraud vector)
  // -------------------------------------------------------------------------
  {
    id: "RULE_OTP_PIN_REQUEST",
    name: "Credential / OTP / PIN Request",
    severity: "critical",
    description:
      "Message requests or prompts for confidential authentication credentials (OTP, PIN, CVV, password). No legitimate bank or government body will ever ask for these.",
    recommendation:
      "Do NOT share any OTP, PIN or CVV. Hang up immediately if on a call. Contact your bank directly through their official number.",
    anyMatch: true,
    patterns: [
      /\b(?:share|enter|send|provide|give|tell|type|submit|reveal)\s+(?:your\s+)?(?:otp|one[- ]time[- ](?:password|pin|code)|pin|upi[- ]?pin|cvv|cvc|atm[- ]?pin|password|passcode|mpin)\b/gi,
      /\b(?:otp|one[- ]time[- ]password|cvv)\s+(?:is|required|needed|sent|received)\b/gi,
      /\b(?:do\s+not\s+share\s+(?:this\s+)?otp|never\s+share\s+otp)\b/gi, // contextually identifies OTP
      /\b(?:enter|input)\s+(?:your\s+)?(?:\d{4,8}[- ]?){1,3}\s+(?:to\s+)?(?:verify|confirm|proceed|login)\b/gi,
      /\bupi\s+(?:pin|mpin)\s+(?:to\s+)?(?:receive|claim|verify|activate)\b/gi
    ]
  },

  // -------------------------------------------------------------------------
  // 2. Urgency and account threats (CRITICAL)
  // -------------------------------------------------------------------------
  {
    id: "RULE_URGENCY_THREAT",
    name: "Coercive Urgency / Account Threat",
    severity: "critical",
    description:
      "Message uses artificial panic, threats of disconnection, account blocking, legal action, or severe immediate consequences to pressure the recipient into acting without thinking.",
    recommendation:
      "Do not act under pressure. Contact the official organisation directly through their published helpline, not any number in this message.",
    anyMatch: true,
    patterns: [
      /\b(?:account|card|service|sim|kyc|profile|netbanking|wallet|upi)\s+(?:\w+\s+){0,3}(?:will\s+be\s+|is\s+being\s+|has\s+been\s+)?(?:blocked|locked|suspended|terminated|deactivated|closed|frozen|disabled)\b/gi,
      /\b(?:electricity|power|gas|water)\s+(?:connection\s+)?(?:will\s+be\s+|is\s+being\s+)?(?:disconnected|cut[- ]off|stopped|terminated)\b/gi,
      /\b(?:update|verify|complete|submit)\s+(?:your\s+)?kyc\s*(?:immediately|now|urgently|today|within)?\b/gi,
      /\b(?:act\s+immediately|immediate\s+action\s+required|within\s+(?:24|12|48|6|2)\s+hours?|last\s+warning|final\s+notice|urgent\s+notice|urgent\s+action\s+required)\b/gi,
      /\b(?:avoid\s+(?:penalty|fine|disconnection|suspension|arrest|legal\s+action))\b/gi,
      /\b(?:legal\s+action|arrest|fir|court\s+order|police\s+complaint)\s+(?:will\s+be\s+)?(?:taken|filed|initiated)\b/gi,
      /\b(?:your\s+)?(?:number|mobile|phone)\s+(?:will\s+be\s+)?(?:blocked|deactivated|disconnected)\b/gi
    ]
  },

  // -------------------------------------------------------------------------
  // 3. Fake refunds, rewards, lottery and prize scams (HIGH)
  // -------------------------------------------------------------------------
  {
    id: "RULE_FAKE_REWARD",
    name: "Fake Refund / Reward / Prize",
    severity: "high",
    description:
      "Message promises a refund, cashback, lottery prize or unexpected reward — often requires paying a fee or sharing credentials to 'claim' it.",
    recommendation:
      "Legitimate refunds are processed automatically. Never pay to receive money. Verify directly with the company through their official website.",
    anyMatch: true,
    patterns: [
      /\b(?:you\s+have\s+won|congratulations[,!]?\s+you|lucky\s+winner|selected\s+as\s+(?:the\s+)?winner)\b/gi,
      /\b(?:claim|receive|collect)\s+(?:your\s+)?(?:reward|prize|refund|cashback|bonus|gift|winning)\b/gi,
      /\b(?:pending\s+)?refund\s+of\s+(?:rs\.?|inr|₹)\s*[\d,]+\b/gi,
      /\b(?:rs\.?|inr|₹)\s*[\d,]+\s+(?:has\s+been\s+)?(?:credited|transferred|deposited|added)\s+(?:to\s+)?(?:your\s+)?(?:account|wallet|upi)\b/gi,
      /\b(?:scratch\s+card|spin\s+(?:the\s+)?wheel|activate\s+reward)\b/gi,
      /\b(?:income\s+tax|itr|tds)\s+(?:refund|return)\s+(?:of\s+)?(?:rs\.?|inr|₹)\s*[\d,]+\b/gi
    ]
  },

  // -------------------------------------------------------------------------
  // 4. Impersonation of banks, government bodies and customer support (HIGH)
  // -------------------------------------------------------------------------
  {
    id: "RULE_IMPERSONATION",
    name: "Impersonation of Bank / Government / Support",
    severity: "high",
    description:
      "Message impersonates a trusted authority — bank, government department, telecom provider or customer-support agent — to gain trust before making a fraudulent request.",
    recommendation:
      "Verify the sender's identity through official channels. Official agencies never ask for credentials or money through SMS or calls.",
    anyMatch: true,
    patterns: [
      /\b(?:this\s+is|calling\s+from|message\s+from)\s+(?:sbi|hdfc|icici|axis|kotak|pnb|bob|union\s+bank|rbi|sebi|income\s+tax\s+department|trai|dot|bsnl|airtel|jio|vodafone|amazon|flipkart|paytm|google\s+pay|phonepe|npci|irdai|epfo|uidai)\b/gi,
      /\b(?:rbi|reserve\s+bank|trai|income\s+tax)\s+(?:officer|official|representative|agent|department)\b/gi,
      /\b(?:customer\s+(?:care|support|service)|helpdesk|toll[- ]free)\s+(?:team\s+)?(?:calling|speaking|here)\b/gi,
      /\b(?:your\s+)?bank\s+(?:officer|manager|executive|representative)\b/gi,
      /\b(?:government\s+of\s+india|ministry\s+of|pm\s+(?:care|relief))\b/gi
    ]
  },

  // -------------------------------------------------------------------------
  // 5. Suspicious links and APK downloads (HIGH)
  // -------------------------------------------------------------------------
  {
    id: "RULE_SUSPICIOUS_LINK",
    name: "Suspicious Link or APK Download",
    severity: "high",
    description:
      "Message contains a link to an unofficial domain, a URL-shortened link, or a direct APK download — common malware and phishing delivery methods.",
    recommendation:
      "Do NOT click any link in this message. Do NOT install APK files from unknown sources. Access your bank or service through the official app or website directly.",
    anyMatch: true,
    patterns: [
      /https?:\/\/(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|rb\.gy|is\.gd|short\.io|tiny\.cc|cutt\.ly|v\.gd|bl\.ink)[^\s]*/gi,
      /https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}[^\s]*/gi, // raw IP addresses
      /\b(?:download|install|click|open|tap)\s+(?:the\s+)?(?:link|apk|app|file)\b/gi,
      /\.apk(?:\?[^\s]*)?(?:\s|$)/gi,
      /https?:\/\/[a-z0-9-]+\.(?:xyz|top|click|link|site|online|live|fun|win|pw|tk|ml|ga|cf|gq)[^\s]*/gi // suspicious TLDs
    ]
  },

  // -------------------------------------------------------------------------
  // 6. Payment / money transfer requests (MEDIUM)
  // -------------------------------------------------------------------------
  {
    id: "RULE_PAYMENT_REQUEST",
    name: "Unsolicited Payment or Transfer Request",
    severity: "medium",
    description:
      "Message asks the recipient to send money, pay a fee, or scan a QR code to receive funds — a common advance-fee and QR-reversal scam pattern.",
    recommendation:
      "Never send money to receive money. Never scan a QR code you did not initiate. Verify any payment request by calling the person directly.",
    anyMatch: true,
    patterns: [
      /\b(?:send|transfer|pay|deposit)\s+(?:rs\.?|inr|₹)\s*[\d,]+\b/gi,
      /\b(?:registration|processing|verification|activation|delivery|customs)\s+fee\s+(?:of\s+)?(?:rs\.?|inr|₹)\s*[\d,]+\b/gi,
      /\b(?:scan|use)\s+(?:this\s+)?(?:qr|qr\s+code|barcode)\s+(?:to\s+)?(?:receive|claim|verify)\b/gi,
      /\b(?:pay\s+(?:to\s+)?(?:receive|get|claim|unlock|activate))\b/gi,
      /\brequest\s+(?:money|payment|funds)\b/gi
    ]
  },

  // -------------------------------------------------------------------------
  // 7. KYC / document / personal information harvesting (MEDIUM)
  // -------------------------------------------------------------------------
  {
    id: "RULE_INFO_HARVESTING",
    name: "Personal Information / Document Request",
    severity: "medium",
    description:
      "Message asks the recipient to share personal documents, Aadhaar, PAN, bank details, or fill in a form — a common identity-theft vector.",
    recommendation:
      "Do not share identity documents, Aadhaar, PAN, or banking details over SMS, chat, or unverified websites.",
    anyMatch: true,
    patterns: [
      /\b(?:share|send|upload|submit|provide|enter)\s+(?:your\s+)?(?:aadhaar|aadhar|pan|voter\s+id|passport|driving\s+licence|bank\s+(?:statement|passbook|details|account))\b/gi,
      /\b(?:date\s+of\s+birth|dob)\s+(?:and|with|along)\s+(?:your\s+)?(?:aadhaar|pan|name)\b/gi,
      /\bkyc\s+(?:documents?|verification|update|details?)\b/gi,
      /\bfill\s+(?:in|out|the)\s+(?:form|details|survey)\s+(?:to\s+)?(?:verify|activate|unlock|claim)\b/gi
    ]
  }
];

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Evaluates all deterministic rules against the provided text.
 * Returns matched signals sorted by severity (critical first).
 */
export function evaluateRules(text: string): RuleEvaluationResult {
  const normalized = text.toLowerCase();
  const matchedSignals: RuleSignal[] = [];

  for (const rule of RULE_DEFINITIONS) {
    const evidenceSet = new Set<string>();

    for (const pattern of rule.patterns) {
      pattern.lastIndex = 0;
      const matches = text.match(pattern);
      if (matches) {
        matches.forEach((m) => evidenceSet.add(m.trim()));
      }
      pattern.lastIndex = 0;
    }

    // Context check (optional secondary gate)
    const contextPassed = rule.contextCheck ? rule.contextCheck(normalized) : true;

    if (evidenceSet.size > 0 && contextPassed) {
      matchedSignals.push({
        id: rule.id,
        name: rule.name,
        description: rule.description,
        evidence: Array.from(evidenceSet),
        severity: rule.severity,
        recommendation: rule.recommendation
      });
    }
  }

  // Sort: critical → high → medium → low
  const severityOrder: Record<RuleSeverity, number> = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3
  };
  matchedSignals.sort(
    (a, b) => severityOrder[a.severity] - severityOrder[b.severity]
  );

  const criticalCount = matchedSignals.filter((s) => s.severity === "critical").length;
  const highCount = matchedSignals.filter((s) => s.severity === "high").length;

  return {
    matchedSignals,
    criticalCount,
    highCount,
    summary:
      matchedSignals.length > 0
        ? `${matchedSignals.length} signal(s) detected (${criticalCount} critical, ${highCount} high).`
        : "No deterministic red flags detected."
  };
}

/**
 * Legacy wrapper — keeps Phase 1 UI code working while Phase 2 migrates.
 * @deprecated Use evaluateRules() instead.
 */
export function evaluateBasicRules(text: string): {
  matchedSignals: RuleSignal[];
  summary: string;
} {
  const result = evaluateRules(text);
  return { matchedSignals: result.matchedSignals, summary: result.summary };
}
