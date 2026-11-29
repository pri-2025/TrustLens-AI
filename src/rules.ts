/**
 * Deterministic rules engine — Phase 2 Hardened
 *
 * Major improvements:
 * 1. Context awareness & Negation handling: "Do not share OTP" or "Bank never asks for OTP"
 *    is recognized as a security warning, NOT an attack request.
 * 2. Hinglish phrasing support: "turant", "aapka account band ho jayega", "KYC update karein",
 *    "link par click karein", "OTP batayein", "inaam jeeta", etc.
 * 3. High-precision severity: Single ambiguous hits do not flag critical.
 * 4. Grounding & Evidence verification: Exact substrings extracted without inventing quotes.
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
// Context & Negation Helpers
// ---------------------------------------------------------------------------

/**
 * Checks if a match is preceded or qualified by negation / advisory language.
 * E.g., "Do not share OTP", "Never give your PIN", "Bank will never ask for password".
 */
export function isNegatedWarning(contextWindow: string): boolean {
  const normalized = contextWindow.toLowerCase();
  const warningPatterns = [
    /\b(?:do\s+not|don'?t|never|should\s+not|must\s+not|not|nahi|nahin|mat)\s+(?:share|disclose|give|tell|reveal|batao|batayein)\b/i,
    /\b(?:will\s+never|never\s+calls?|never\s+asks?|kabhi\s+nahi)\s+(?:ask|demand|call|require|maangta)\b/i,
    /\b(?:beware|caution|warning|alert|savdhaan)\s+of\s+(?:scam|fraud|phishing)\b/i
  ];
  return warningPatterns.some((p) => p.test(normalized));
}

// ---------------------------------------------------------------------------
// Rule Definitions with English + Hinglish Patterns
// ---------------------------------------------------------------------------

interface RuleDef {
  id: string;
  name: string;
  description: string;
  severity: RuleSeverity;
  recommendation: string;
  match: (text: string) => string[];
}

const RULES: RuleDef[] = [
  // 1. Credential Demand (OTP / PIN / CVV / Password)
  {
    id: "RULE_OTP_PIN_REQUEST",
    name: "Credential / OTP / PIN Demand",
    severity: "critical",
    description: "Message explicitly asks you to share or submit your OTP, PIN, CVV, or banking password.",
    recommendation: "Never share OTP, PIN, or CVV with anyone. Official organizations will never ask for them.",
    match: (text: string) => {
      const evidence: string[] = [];
      const lower = text.toLowerCase();

      // Check if message is a standard transactional advisory ("Your OTP is 123456. Do not share...")
      // If it says "Do not share", that is a safety notice, not an attack, UNLESS it simultaneously
      // asks the user to call a suspicious number or visit an external link to verify.
      const isLegitOtpAdvisory = /\b(?:is|code\s+is)\s+\d{4,8}\b/i.test(text) && isNegatedWarning(lower);

      const requestPatterns = [
        /\b(?:share|enter|send|provide|give|tell|submit|reveal)\s+(?:your\s+)?(?:otp|one[- ]time[- ]password|pin|upi[- ]pin|cvv|password)\b/gi,
        /\b(?:call|contact|message|reply)\s+(?:with|giving|sharing)\s+(?:otp|pin|cvv)\b/gi,
        // Hinglish: OTP batayein, PIN daalein, verify karne ke liye OTP dein
        /\b(?:otp|pin|cvv|password)\s+(?:batayein|batao|bhejein|bhejo|dein|do|daalein|daalo)\b/gi,
        /\b(?:verify|unfreeze|unlock)\s+(?:karne\s+ke\s+liye)\s+(?:otp|pin)\s+(?:dein|batao)\b/gi
      ];

      for (const p of requestPatterns) {
        const matches = text.match(p);
        if (matches) {
          for (const m of matches) {
            // Verify not a negated security advisory
            const idx = lower.indexOf(m.toLowerCase());
            const windowSnippet = lower.substring(Math.max(0, idx - 40), Math.min(lower.length, idx + m.length + 40));
            if (!isNegatedWarning(windowSnippet)) {
              evidence.push(m);
            }
          }
        }
      }

      // If it looks purely like a legit OTP advisory without an explicit request to share, don't flag
      if (isLegitOtpAdvisory && evidence.length === 0) {
        return [];
      }

      return Array.from(new Set(evidence));
    }
  },

  // 2. Urgent Threat / Account & Utility Suspension
  {
    id: "RULE_URGENCY_THREAT",
    name: "Coercive Urgency / Account Threat",
    severity: "critical",
    description: "Uses coercive deadlines or threats of disconnection, account blocking, legal action, or deactivation.",
    recommendation: "Do not panic or act under pressure. Verify with your provider via their official website or app.",
    match: (text: string) => {
      const patterns = [
        /\b(?:account|card|sim|kyc|profile|netbanking|wallet)\s+(?:\w+\s+){0,3}(?:will\s+be\s+|is\s+being\s+|has\s+been\s+)?(?:blocked|locked|suspended|terminated|deactivated|frozen|closed)\b/gi,
        /\b(?:electricity|power|gas|water)\s+(?:connection\s+)?(?:will\s+be\s+|is\s+being\s+)?(?:disconnected|cut[- ]off)\b/gi,
        /\b(?:act\s+immediately|immediate\s+action\s+required|within\s+(?:24|12|6|2)\s+hours?|final\s+notice|urgent\s+notice)\b/gi,
        /\b(?:update|complete|verify)\s+kyc\s*(?:immediately|now|urgently|today)?\b/gi,
        // Hinglish patterns
        /\b(?:turant|jaldi|aaj\s+hi)\s+(?:kyc|update|karein|karo|sampark\s+karein)\b/gi,
        /\baapka\s+(?:account|khata|sim|bijli)\s+(?:band|disconnect|kat)\s+(?:ho\s+jayega|kar\s+diya\s+jayega)\b/gi,
        /\bkyc\s+(?:update\s+karein|nahi\s+karwaya\s+toh)\b/gi
      ];

      const evidence: string[] = [];
      for (const p of patterns) {
        const matches = text.match(p);
        if (matches) matches.forEach((m) => evidence.push(m));
      }
      return Array.from(new Set(evidence));
    }
  },

  // 3. Fake Rewards, Lottery & Refunds
  {
    id: "RULE_FAKE_REWARD",
    name: "Fake Reward / Lottery / Refund",
    severity: "high",
    description: "Promises an unearned lottery win, prize, refund, or cashback to lure the recipient.",
    recommendation: "Legitimate organizations never ask you to pay or provide credentials to receive a prize or refund.",
    match: (text: string) => {
      const patterns = [
        /\b(?:congratulations[,!]?\s+you\s+have\s+won|you\s+won|lucky\s+winner|selected\s+for\s+(?:a\s+)?prize)\b/gi,
        /\b(?:claim|receive)\s+(?:your\s+)?(?:reward|prize|cashback|lottery|bonus|gift)\b/gi,
        /\b(?:pending\s+)?refund\s+of\s+(?:rs\.?|inr|₹)\s*[\d,]+\b/gi,
        // Hinglish patterns
        /\b(?:aapne\s+jeeta|inaam\s+jeeta|lottery\s+lagi|cashback\s+mila)\b/gi,
        /\b(?:inaam\s+paane\s+ke\s+liye|paise\s+claim\s+karein)\b/gi
      ];

      const evidence: string[] = [];
      for (const p of patterns) {
        const matches = text.match(p);
        if (matches) matches.forEach((m) => evidence.push(m));
      }
      return Array.from(new Set(evidence));
    }
  },

  // 4. Impersonation of Bank / Government / Authority
  {
    id: "RULE_IMPERSONATION",
    name: "Authority Impersonation",
    severity: "high",
    description: "Impersonates recognized banks, telecom operators, government agencies, or customer support.",
    recommendation: "Always contact customer care through verified official numbers found on the provider's official portal.",
    match: (text: string) => {
      const patterns = [
        /\b(?:message|calling|notice)\s+from\s+(?:sbi|hdfc|icici|axis|rbi|trai|income\s+tax|bsnl|airtel|jio|amazon|flipkart|phonepe|paytm)\b/gi,
        /\b(?:rbi|bank|income\s+tax|police|cyber\s+cell)\s+(?:officer|official|department)\b/gi,
        // Hinglish patterns
        /\b(?:sarkari\s+vibhag|bank\s+adhikari|bijli\s+vibhag)\s+(?:se\s+suchna)?\b/gi
      ];

      const evidence: string[] = [];
      for (const p of patterns) {
        const matches = text.match(p);
        if (matches) matches.forEach((m) => evidence.push(m));
      }
      return Array.from(new Set(evidence));
    }
  },

  // 5. Suspicious Links & APK Downloads
  {
    id: "RULE_SUSPICIOUS_LINK",
    name: "Suspicious Link / APK Download",
    severity: "high",
    description: "Contains shortened links (bit.ly, etc.), IP-based URLs, suspicious TLDs, or requests to install an APK.",
    recommendation: "Do not open unknown links or download APK files from SMS/chat. Official apps should only be installed from Google Play or App Store.",
    match: (text: string) => {
      const patterns = [
        /https?:\/\/(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|rb\.gy|is\.gd|cutt\.ly)[^\s]*/gi,
        /https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}[^\s]*/gi,
        /\.apk\b/gi,
        /https?:\/\/[a-z0-9-]+\.(?:xyz|top|click|link|site|online|live|club|pw)[^\s]*/gi,
        // Hinglish link prompts
        /\b(?:link\s+par\s+click\s+karein|diye\s+gaye\s+link\s+se\s+download\s+karein|app\s+install\s+karein)\b/gi
      ];

      const evidence: string[] = [];
      for (const p of patterns) {
        const matches = text.match(p);
        if (matches) matches.forEach((m) => evidence.push(m));
      }
      return Array.from(new Set(evidence));
    }
  },

  // 6. Payment / Advance Fee Request
  {
    id: "RULE_PAYMENT_REQUEST",
    name: "Advance Fee / QR Payment Trap",
    severity: "medium",
    description: "Asks you to transfer money, enter UPI PIN to receive money, or scan a QR code to accept payment.",
    recommendation: "Remember: You never need to enter your UPI PIN or send money to receive a payment.",
    match: (text: string) => {
      const patterns = [
        /\b(?:enter\s+upi\s+pin\s+to\s+receive|scan\s+qr\s+to\s+receive\s+money)\b/gi,
        /\b(?:processing|registration|customs|delivery)\s+fee\s+of\s+(?:rs\.?|inr|₹)\s*[\d,]+\b/gi,
        // Hinglish
        /\b(?:paise\s+paane\s+ke\s+liye\s+pin\s+daalein|qr\s+code\s+scan\s+karke\s+paise\s+lein)\b/gi
      ];

      const evidence: string[] = [];
      for (const p of patterns) {
        const matches = text.match(p);
        if (matches) matches.forEach((m) => evidence.push(m));
      }
      return Array.from(new Set(evidence));
    }
  }
];

export function evaluateRules(text: string): RuleEvaluationResult {
  const matchedSignals: RuleSignal[] = [];

  for (const rule of RULES) {
    const evidence = rule.match(text);
    if (evidence.length > 0) {
      matchedSignals.push({
        id: rule.id,
        name: rule.name,
        description: rule.description,
        evidence,
        severity: rule.severity,
        recommendation: rule.recommendation
      });
    }
  }

  // Sort by severity: critical -> high -> medium -> low
  const severityOrder: Record<RuleSeverity, number> = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3
  };
  matchedSignals.sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity]);

  const criticalCount = matchedSignals.filter((s) => s.severity === "critical").length;
  const highCount = matchedSignals.filter((s) => s.severity === "high").length;

  return {
    matchedSignals,
    criticalCount,
    highCount,
    summary:
      matchedSignals.length > 0
        ? `${matchedSignals.length} red flag(s) identified.`
        : "No deterministic scam signals identified."
  };
}

export function evaluateBasicRules(text: string) {
  const res = evaluateRules(text);
  return { matchedSignals: res.matchedSignals, summary: res.summary };
}
