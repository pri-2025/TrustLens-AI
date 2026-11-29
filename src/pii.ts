/**
 * PII detection and redaction for Indian context.
 * Text is treated as untrusted input — this module only reads and replaces; it does not eval.
 *
 * Redacted before any cloud call so sensitive data never leaves the device.
 */

export interface PiiMatch {
  type: string;
  value: string;
  placeholder: string;
}

export interface PiiRedactionResult {
  redactedText: string;
  detectedTypes: string[];
  matchCount: number;
}

// ---------------------------------------------------------------------------
// Pattern definitions
// ---------------------------------------------------------------------------

const PII_PATTERNS: Array<{ type: string; placeholder: string; pattern: RegExp }> = [
  // Indian mobile numbers: 10-digit starting with 6-9, optionally prefixed +91 / 91 / 0
  {
    type: "PHONE",
    placeholder: "[PHONE]",
    pattern: /(?:\+91|91|0)?[6-9]\d{9}\b/g
  },

  // UPI IDs: localpart@provider
  {
    type: "UPI_ID",
    placeholder: "[UPI_ID]",
    pattern: /[a-zA-Z0-9._+-]{3,}@(?:oksbi|okaxis|okicici|okhdfcbank|ybl|ibl|apl|upi|paytm|freecharge|airtel|jio|kotak|sbi|hdfc|icici|axis|payzapp|jupiter|fi|slice|navi)\b/gi
  },

  // Generic UPI-style handles (fallback for less-known PSPs)
  {
    type: "UPI_ID",
    placeholder: "[UPI_ID]",
    pattern: /\b[a-zA-Z0-9._+-]{3,}@[a-zA-Z]{3,}\b/g
  },

  // Email addresses
  {
    type: "EMAIL",
    placeholder: "[EMAIL]",
    pattern: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g
  },

  // Aadhaar-like: 12-digit number (with optional spaces every 4 digits)
  {
    type: "AADHAAR",
    placeholder: "[AADHAAR]",
    pattern: /\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b/g
  },

  // PAN card: 5 uppercase letters, 4 digits, 1 uppercase letter
  {
    type: "PAN",
    placeholder: "[PAN]",
    pattern: /\b[A-Z]{5}[0-9]{4}[A-Z]\b/g
  },

  // Bank account numbers: 9–18 consecutive digits (heuristic; applied after Aadhaar)
  {
    type: "BANK_ACCOUNT",
    placeholder: "[ACCOUNT]",
    pattern: /\b\d{9,18}\b/g
  },

  // IFSC codes: 4 uppercase letters + 0 + 6 alphanumeric chars
  {
    type: "IFSC",
    placeholder: "[IFSC]",
    pattern: /\b[A-Z]{4}0[A-Z0-9]{6}\b/g
  },

  // CVV: 3–4 digit code (only flagged when near card-related keywords)
  // Pattern: "cvv <digits>" or "<digits> cvv"
  {
    type: "CVV",
    placeholder: "[CVV]",
    pattern: /\b(?:cvv|cvc|security\s+code)[:\s]*\d{3,4}\b/gi
  },

  // OTP-like codes: short numeric sequences in OTP context
  {
    type: "OTP",
    placeholder: "[OTP]",
    pattern: /\b(?:otp|one[- ]time[- ](?:password|code|pin))[:\s]*\d{4,8}\b/gi
  },

  // URLs with suspicious file extensions (APK, EXE etc.) — not PII but scrubbed
  {
    type: "SUSPICIOUS_URL",
    placeholder: "[URL]",
    pattern: /https?:\/\/[^\s<>"{}|\\^`[\]]{5,}/gi
  }
];

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Detects PII types present in a message without redacting.
 */
export function detectPii(text: string): string[] {
  const found = new Set<string>();
  for (const { type, pattern } of PII_PATTERNS) {
    // Reset lastIndex in case pattern is reused
    pattern.lastIndex = 0;
    if (pattern.test(text)) {
      found.add(type);
    }
    pattern.lastIndex = 0;
  }
  return Array.from(found);
}

/**
 * Redacts all PII from `text`, replacing each match with its placeholder.
 * Returns the sanitised text and a list of types that were found and removed.
 */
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
