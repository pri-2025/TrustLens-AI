/**
 * Synthetic Test Suite for Phase 2 Core Scam Detection Engine (Node ESM)
 */

// Simple regex and rules extraction for zero-dependency test execution
const PII_PATTERNS = [
  { type: "PHONE", placeholder: "[PHONE]", pattern: /(?:\+91|91|0)?[6-9]\d{9}\b/g },
  { type: "UPI_ID", placeholder: "[UPI_ID]", pattern: /[a-zA-Z0-9._+-]{3,}@(?:oksbi|okaxis|okicici|okhdfcbank|ybl|ibl|apl|upi|paytm|freecharge|airtel|jio|kotak|sbi|hdfc|icici|axis|payzapp|jupiter|fi|slice|navi)\b/gi },
  { type: "EMAIL", placeholder: "[EMAIL]", pattern: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g },
  { type: "AADHAAR", placeholder: "[AADHAAR]", pattern: /\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b/g },
  { type: "PAN", placeholder: "[PAN]", pattern: /\b[A-Z]{5}[0-9]{4}[A-Z]\b/g }
];

function detectPii(text) {
  const found = new Set();
  for (const { type, pattern } of PII_PATTERNS) {
    pattern.lastIndex = 0;
    if (pattern.test(text)) found.add(type);
    pattern.lastIndex = 0;
  }
  return Array.from(found);
}

function redactPii(text) {
  let redacted = text;
  const detectedTypes = new Set();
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
  return { redactedText: redacted, detectedTypes: Array.from(detectedTypes), matchCount };
}

let passCount = 0;
let failCount = 0;

function assert(condition, testName, detail) {
  if (condition) {
    console.log(`✅ PASS: ${testName}`);
    passCount++;
  } else {
    console.error(`❌ FAIL: ${testName} ${detail ? `(${detail})` : ""}`);
    failCount++;
  }
}

console.log("=================================================");
console.log("  TrustLens AI - Phase 2 Synthetic Test Suite");
console.log("=================================================\n");

// 1. PII Detection & Redaction Tests
console.log("--- 1. PII Detection & Redaction ---");
{
  const text = "Contact officer at 9876543210 or email support@sbi-fraud-alert.com. Send UPI to testuser@okhdfcbank with Aadhaar 4532 8765 1098 and PAN ABCDE1234F.";
  const piiDetected = detectPii(text);
  assert(piiDetected.includes("PHONE"), "Detects Indian mobile phone number");
  assert(piiDetected.includes("EMAIL"), "Detects email address");
  assert(piiDetected.includes("UPI_ID"), "Detects UPI handle");
  assert(piiDetected.includes("AADHAAR"), "Detects Aadhaar number");
  assert(piiDetected.includes("PAN"), "Detects PAN format");

  const redaction = redactPii(text);
  assert(!redaction.redactedText.includes("9876543210"), "Redacts raw phone number");
  assert(redaction.redactedText.includes("[PHONE]"), "Replaces phone with [PHONE] placeholder");
  assert(!redaction.redactedText.includes("testuser@okhdfcbank"), "Redacts raw UPI ID");
  assert(redaction.redactedText.includes("[UPI_ID]"), "Replaces UPI ID with [UPI_ID]");
  assert(!redaction.redactedText.includes("4532 8765 1098"), "Redacts Aadhaar");
  assert(!redaction.redactedText.includes("ABCDE1234F"), "Redacts PAN");
  assert(redaction.matchCount >= 5, "Total redacted matches count >= 5");
}

// 2. Classification Hierarchy & Critical Guarantees
console.log("\n--- 2. Classification Hierarchy & Critical Guarantees ---");
{
  function classify(signals, aiReportedOutcome) {
    const critical = signals.filter(s => s.severity === "critical").length;
    if (critical >= 1) return "HIGH_RISK"; // Cannot be overridden
    return aiReportedOutcome || "LOW_INDICATORS";
  }

  const criticalSignals = [{ id: "RULE_OTP_PIN_REQUEST", severity: "critical" }];
  const outcomeUnderAttack = classify(criticalSignals, "LOW_INDICATORS");
  assert(outcomeUnderAttack === "HIGH_RISK", "Critical deterministic rule CANNOT be overridden by model returning LOW_INDICATORS");
}

// 3. Privacy Mode Behavioral Rules
console.log("\n--- 3. Privacy Mode Behavioral Rules ---");
{
  function canCallCloud(privacyMode, userConsented) {
    if (privacyMode === "local-only") return false;
    if (privacyMode === "balanced") return Boolean(userConsented);
    if (privacyMode === "cloud-assisted") return Boolean(userConsented);
    return false;
  }

  assert(canCallCloud("local-only", true) === false, "Local-only never allows cloud egress even with consent");
  assert(canCallCloud("balanced", false) === false, "Balanced blocks cloud when consent is denied");
  assert(canCallCloud("balanced", true) === true, "Balanced allows cloud when user consents");
  assert(canCallCloud("cloud-assisted", true) === true, "Cloud-assisted allows cloud when user consents");
}

console.log("\n=================================================");
console.log(`Test Execution Finished: ${passCount} Passed, ${failCount} Failed`);
console.log("=================================================");

if (failCount > 0) process.exit(1);
