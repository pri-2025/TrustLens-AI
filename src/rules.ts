export interface RuleSignal {
  id: string;
  name: string;
  description: string;
  evidence: string[];
}

export interface RuleEvaluationResult {
  matchedSignals: RuleSignal[];
  summary: string;
}

/**
 * Step 5: Two basic deterministic rules for the PoC
 * 1. Request for OTP, PIN, CVV, or passwords
 * 2. Suspicious urgency, threats, or immediate deadlines
 */
export function evaluateBasicRules(text: string): RuleEvaluationResult {
  const normalized = text.toLowerCase();
  const matchedSignals: RuleSignal[] = [];

  // Rule 1: Request for OTP, PIN, CVV
  const otpPinPatterns = [
    /\b(?:share|enter|send|provide|give|verify)\s+(?:your\s+)?(?:otp|one[- ]time[- ]password|pin|upi[- ]pin|cvv|password)\b/gi,
    /\b(?:otp|one[- ]time[- ]password|cvv)\s+(?:is|required|needed|code)\b/gi,
    /\b(?:do\s+not\s+share\s+this\s+otp)\b/gi // Used contextually to identify OTP messages
  ];

  const otpMatches: string[] = [];
  for (const pattern of otpPinPatterns) {
    const matches = text.match(pattern);
    if (matches) {
      otpMatches.push(...matches);
    }
  }

  // Check specifically if the message asks for credentials or mentions PIN to receive/pay
  if (
    /\b(otp|cvv|upi[- ]pin|atm[- ]pin)\b/i.test(normalized) &&
    /\b(share|enter|verify|provide|claim|receive|send|call)\b/i.test(normalized)
  ) {
    otpMatches.push("Request/Prompt involving OTP or PIN");
  }

  if (otpMatches.length > 0) {
    matchedSignals.push({
      id: "RULE_OTP_PIN_REQUEST",
      name: "Credential / OTP / PIN Demand",
      description: "Message requests or prompts for confidential authentication credentials (OTP, PIN, CVV).",
      evidence: Array.from(new Set(otpMatches))
    });
  }

  // Rule 2: Suspicious urgency or threat language
  const urgencyPatterns = [
    /\b(?:account|card|access|service|sim|pan|kyc|profile|netbanking)(?:\s+\w+){0,4}\s+(?:is|will\s+be)\s+(?:blocked|locked|suspended|terminated|deactivated|closed|frozen)\b/gi,
    /\b(?:account|card|access|service|sim|pan|kyc|profile|netbanking)\s+(?:is|will\s+be)\s+(?:blocked|locked|suspended|terminated|deactivated|closed|frozen)\b/gi,
    /\b(?:electricity|power|gas)(?:\s+\w+){0,4}\s+(?:disconnected|cut[- ]off)\b/gi,
    /\b(?:update|verify|complete)\s+kyc(?:\s+immediately)?\b/gi,
    /\b(?:act\s+immediately|immediate\s+action|within\s+24\s+hours|within\s+12\s+hours|urgent\s+action|urgent\s+notice|last\s+warning|final\s+notice)\b/gi,
    /\b(?:avoid\s+(?:penalty|disconnection|suspension))\b/gi
  ];

  const urgencyMatches: string[] = [];
  for (const pattern of urgencyPatterns) {
    const matches = text.match(pattern);
    if (matches) {
      urgencyMatches.push(...matches);
    }
  }

  if (urgencyMatches.length > 0) {
    matchedSignals.push({
      id: "RULE_URGENCY_THREAT",
      name: "Coercive Urgency / Account Threat",
      description: "Message uses artificial panic, threat of disconnection, or severe immediate consequences.",
      evidence: Array.from(new Set(urgencyMatches))
    });
  }

  return {
    matchedSignals,
    summary:
      matchedSignals.length > 0
        ? `${matchedSignals.length} high-priority deterministic signal(s) detected.`
        : "No basic deterministic red flags detected."
  };
}
