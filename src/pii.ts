/**
 * PII detection and redaction for Indian context — Phase 2 Hardened
 *
 * Rules:
 * 1. Apply longer & structured identifiers (Aadhaar, PAN, Bank Account, IFSC) BEFORE Phone Numbers.
 * 2. Strict phone boundary matching: 10-digit Indian numbers starting 6-9, with strict word/number
 *    boundaries so that 12-digit account numbers or arbitrary 14-digit timestamps don't partially match.
 * 3. Text is treated as untrusted input — only replaces, never evals.
 */

export interface PiiRedactionResult {
  redactedText: string;
  detectedTypes: string[];
  matchCount: number;
}

interface PatternDef {
  type: string;
  placeholder: string;
  pattern: RegExp;
}

const PII_PATTERNS: PatternDef[] = [
  // 1. Email addresses (must run early to prevent domain/parts matching phone/UPI)
  {
    type: "EMAIL",
    placeholder: "[EMAIL]",
    pattern: /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g
  },

  // 2. Aadhaar-like numbers (12 digits with optional spaces or hyphens every 4 digits)
  {
    type: "AADHAAR",
    placeholder: "[AADHAAR]",
    pattern: /(?<!\d)[2-9]\d{3}[\s-]\d{4}[\s-]\d{4}(?!\d)/g
  },

  // 3. PAN card numbers: 5 uppercase letters, 4 digits, 1 uppercase letter
  {
    type: "PAN",
    placeholder: "[PAN]",
    pattern: /(?<![A-Za-z0-9])[A-Z]{5}[0-9]{4}[A-Z](?![A-Za-z0-9])/g
  },

  // 4. IFSC codes: 4 letters + '0' + 6 alphanumeric
  {
    type: "IFSC",
    placeholder: "[IFSC]",
    pattern: /(?<![A-Za-z0-9])[A-Z]{4}0[A-Z0-9]{6}(?![A-Za-z0-9])/g
  },

  // 5. UPI IDs: username@provider
  {
    type: "UPI_ID",
    placeholder: "[UPI_ID]",
    pattern: /\b[a-zA-Z0-9._+-]{2,}@(?:oksbi|okaxis|okicici|okhdfcbank|ybl|ibl|apl|upi|paytm|freecharge|airtel|jio|kotak|sbi|hdfc|icici|axis|payzapp|jupiter|fi|slice|navi|[a-zA-Z]{3,})\b/gi
  },

  // 6. Bank account numbers: 11 to 18 consecutive digits not already captured
  {
    type: "BANK_ACCOUNT",
    placeholder: "[ACCOUNT]",
    pattern: /(?<!\d)\d{11,18}(?!\d)/g
  },

  // 7. Indian Mobile Numbers:
  // Must start with 6-9, optionally prefixed by +91, 91, or 0.
  // CRITICAL FIX: Negative lookbehind/lookahead (?<!\d)...(?!\d) so that partial digits
  // of 11-18 digit account numbers or reference IDs are NOT matched.
  {
    type: "PHONE",
    placeholder: "[PHONE]",
    pattern: /(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)/g
  },

  // 8. CVV / Security codes in context
  {
    type: "CVV",
    placeholder: "[CVV]",
    pattern: /\b(?:cvv|cvc|security\s+code)[:\s]*\d{3,4}(?!\d)/gi
  },

  // 9. OTP codes in context
  {
    type: "OTP",
    placeholder: "[OTP]",
    pattern: /\b(?:otp|one[- ]time[- ](?:password|code|pin))[:\s]*\d{4,8}(?!\d)/gi
  }
];

export function detectPii(text: string): string[] {
  const found = new Set<string>();
  for (const { type, pattern } of PII_PATTERNS) {
    pattern.lastIndex = 0;
    if (pattern.test(text)) {
      found.add(type);
    }
    pattern.lastIndex = 0;
  }
  return Array.from(found);
}

export function redactPii(text: string): PiiRedactionResult {
  let redacted = text;
  const detectedTypes = new Set<string>();
  let matchCount = 0;

  for (const { type, placeholder, pattern } of PII_PATTERNS) {
    pattern.lastIndex = 0;
    redacted = redacted.replace(pattern, () => {
      detectedTypes.add(type);
      matchCount++;
      return placeholder;
    });
    pattern.lastIndex = 0;
  }

  return {
    redactedText: redacted,
    detectedTypes: Array.from(detectedTypes),
    matchCount
  };
}
