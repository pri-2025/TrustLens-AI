const r = [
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
    pattern: new RegExp("(?<!\\d)[2-9]\\d{3}[\\s-]\\d{4}[\\s-]\\d{4}(?!\\d)", "g")
  },
  // 3. PAN card numbers: 5 uppercase letters, 4 digits, 1 uppercase letter
  {
    type: "PAN",
    placeholder: "[PAN]",
    pattern: new RegExp("(?<![A-Za-z0-9])[A-Z]{5}[0-9]{4}[A-Z](?![A-Za-z0-9])", "g")
  },
  // 4. IFSC codes: 4 letters + '0' + 6 alphanumeric
  {
    type: "IFSC",
    placeholder: "[IFSC]",
    pattern: new RegExp("(?<![A-Za-z0-9])[A-Z]{4}0[A-Z0-9]{6}(?![A-Za-z0-9])", "g")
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
    pattern: new RegExp("(?<!\\d)\\d{11,18}(?!\\d)", "g")
  },
  // 7. Indian Mobile Numbers:
  // Must start with 6-9, optionally prefixed by +91, 91, or 0.
  // CRITICAL FIX: Negative lookbehind/lookahead (?<!\d)...(?!\d) so that partial digits
  // of 11-18 digit account numbers or reference IDs are NOT matched.
  {
    type: "PHONE",
    placeholder: "[PHONE]",
    pattern: new RegExp("(?<!\\d)(?:\\+91[\\s-]?)?[6-9]\\d{9}(?!\\d)", "g")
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
function n(d) {
  const e = /* @__PURE__ */ new Set();
  for (const { type: a, pattern: t } of r)
    t.lastIndex = 0, t.test(d) && e.add(a), t.lastIndex = 0;
  return Array.from(e);
}
function l(d) {
  let e = d;
  const a = /* @__PURE__ */ new Set();
  let t = 0;
  for (const { type: c, placeholder: o, pattern: p } of r)
    p.lastIndex = 0, e = e.replace(p, () => (a.add(c), t++, o)), p.lastIndex = 0;
  return {
    redactedText: e,
    detectedTypes: Array.from(a),
    matchCount: t
  };
}
export {
  n as detectPii,
  l as redactPii
};
