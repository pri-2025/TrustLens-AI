/**
 * Phase 3 verification — runs the REAL pipeline (src/pipeline.ts) against a mocked
 * Firebase network layer (tests/mocks/firebase-sdk.mjs via tests/run-tests.mjs).
 *
 * Covers:
 *  - Privacy: local-only never calls cloud, even with consent.
 *  - Consent: balanced / cloud-assisted / forced-cloud never call cloud without it.
 *  - Payload: redacted text only, capped at 2000 chars, sent inside <MESSAGE> tags.
 *  - Session request cap enforced.
 *  - Cascade: a 404/model-not-found skips to the next model without retrying.
 *  - Non-override invariant: a high-precision combo needs no cloud call at all.
 *  - Remote Config payload validation (size, rule count, ReDoS, regex compile).
 */

import { redactPii } from "../src/pii.ts";
import {
  runDetectionPipeline,
  getCloudSessionUsage,
  resetCloudSessionUsage,
  classifyCloudError
} from "../src/pipeline.ts";
import { validateRulesPayload } from "../src/remoteConfig.ts";
import { mockControl } from "./mocks/firebase-sdk.mjs";

let passCount = 0;
let failCount = 0;

function assert(condition, testName, detail = "") {
  if (condition) {
    console.log(`✅ PASS: ${testName}`);
    passCount++;
  } else {
    console.error(`❌ FAIL: ${testName} ${detail ? `-> (${detail})` : ""}`);
    failCount++;
  }
}

const ALWAYS_CONSENT = async () => true;
const NEVER_CONSENT = async () => false;
const BENIGN = "Hi, this is a reminder about your appointment tomorrow at 11:30 AM at the clinic.";
const COMBO = "Dear customer, share your OTP immediately or your account will be blocked tonight.";

function messageBody(prompt) {
  const start = prompt.indexOf("<MESSAGE>\n");
  const end = prompt.indexOf("\n</MESSAGE>");
  if (start === -1 || end === -1) return null;
  return prompt.slice(start + "<MESSAGE>\n".length, end);
}

console.log("=================================================");
console.log("  TrustLens AI — Phase 3 Pipeline Verification");
console.log("=================================================\n");

// ---------------------------------------------------------------------------
// 1. Privacy mode egress (real pipeline, mocked SDK)
// ---------------------------------------------------------------------------
console.log("--- 1. Privacy Mode Network Egress ---");
{
  mockControl.reset();
  resetCloudSessionUsage();
  const r = await runDetectionPipeline(COMBO, {
    privacyMode: "local-only",
    requestCloudConsent: ALWAYS_CONSENT,
    forceCloud: true
  });
  assert(mockControl.cloudCalls.length === 0, "Local-only never calls cloud even with consent + Force Cloud");
  assert(r.outcome === "HIGH_RISK", "Local-only still classifies a credential+urgency combo as HIGH_RISK");

  mockControl.reset();
  resetCloudSessionUsage();
  await runDetectionPipeline(BENIGN, { privacyMode: "balanced", forceCloud: true });
  assert(mockControl.cloudCalls.length === 0, "Balanced never calls cloud when no consent handler exists");

  mockControl.reset();
  resetCloudSessionUsage();
  await runDetectionPipeline(BENIGN, {
    privacyMode: "balanced",
    requestCloudConsent: NEVER_CONSENT,
    forceCloud: true
  });
  assert(mockControl.cloudCalls.length === 0, "Balanced does not call cloud when consent is declined");

  mockControl.reset();
  resetCloudSessionUsage();
  await runDetectionPipeline(BENIGN, {
    privacyMode: "cloud-assisted",
    requestCloudConsent: NEVER_CONSENT,
    forceCloud: true
  });
  assert(mockControl.cloudCalls.length === 0, "Cloud-assisted does not call cloud without consent");

  mockControl.reset();
  resetCloudSessionUsage();
  await runDetectionPipeline(BENIGN, {
    privacyMode: "balanced",
    requestCloudConsent: NEVER_CONSENT,
    forceCloud: true
  });
  assert(mockControl.cloudCalls.length === 0, "Force Cloud alone (no consent) does not reach the network");

  mockControl.reset();
  resetCloudSessionUsage();
  const allowed = await runDetectionPipeline(BENIGN, {
    privacyMode: "balanced",
    requestCloudConsent: ALWAYS_CONSENT,
    forceCloud: true
  });
  assert(mockControl.cloudCalls.length === 1, "Balanced calls cloud exactly once with explicit consent");
  assert(allowed.inferenceSource === "CLOUD", "Consented call reports inferenceSource CLOUD");
  assert(allowed.cloudModel === "gemini-3.5-flash-lite", "Result records which cloud model answered");
}

// ---------------------------------------------------------------------------
// 2. Cloud payload: redacted only, capped at 2000 chars
// ---------------------------------------------------------------------------
console.log("\n--- 2. Cloud Payload Redaction & Cap ---");
{
  mockControl.reset();
  resetCloudSessionUsage();

  const filler = "Lorem ipsum dolor sit amet. ".repeat(200); // ~5400 chars
  const longInput = `Call 9876543210 or write to scammer@evil-bank.com. UPI pay@okhdfcbank. ${filler}`;
  const res = await runDetectionPipeline(longInput, {
    privacyMode: "balanced",
    requestCloudConsent: ALWAYS_CONSENT,
    forceCloud: true
  });

  const payload = mockControl.cloudCalls[0]?.prompt || "";
  const body = messageBody(payload) ?? "";

  assert(mockControl.cloudCalls.length === 1, "Exactly one cloud request for the long input");
  assert(body.length === 2000, `Message body sent to cloud is capped at 2000 chars (got ${body.length})`);
  assert(res.truncated === true, "Result is flagged as truncated");
  assert(!payload.includes("9876543210"), "Raw phone number is not present in the cloud payload");
  assert(!payload.includes("scammer@evil-bank.com"), "Raw email is not present in the cloud payload");
  assert(!payload.includes("pay@okhdfcbank"), "Raw UPI ID is not present in the cloud payload");
  assert(body.includes("[PHONE]"), "Redaction placeholder [PHONE] present in payload");
  assert(payload.includes("<MESSAGE>") && payload.includes("</MESSAGE>"), "Payload keeps untrusted-data delimiters");
  assert(res.piiRedacted === true, "Result reports piiRedacted");

  // redactPii itself stays byte-for-byte the source of the payload
  const local = redactPii(longInput).redactedText.slice(0, 2000);
  assert(body === local, "Payload body equals redactPii(input) truncated to 2000 chars");
}

// ---------------------------------------------------------------------------
// 3. Session request cap
// ---------------------------------------------------------------------------
console.log("\n--- 3. Cloud Session Request Cap ---");
{
  mockControl.reset();
  resetCloudSessionUsage();
  const cap = getCloudSessionUsage().limit;

  for (let i = 0; i < cap + 3; i++) {
    await runDetectionPipeline(BENIGN, {
      privacyMode: "balanced",
      requestCloudConsent: ALWAYS_CONSENT,
      forceCloud: true
    });
  }

  assert(cap > 0, `Session cap is configured (${cap})`);
  assert(mockControl.cloudCalls.length === cap, `Cloud requests stop at the cap (${mockControl.cloudCalls.length}/${cap})`);
  assert(getCloudSessionUsage().used === cap, "Session usage counter does not exceed the cap");

  const after = await runDetectionPipeline(BENIGN, {
    privacyMode: "balanced",
    requestCloudConsent: ALWAYS_CONSENT,
    forceCloud: true
  });
  assert(after.inferenceSource === "RULES_ONLY", "Requests past the cap fall back to RULES_ONLY");
  assert(after.trace.some((t) => t.step === "Cloud Quota Exceeded"), "Trace explains the quota block");
  resetCloudSessionUsage();
}

// ---------------------------------------------------------------------------
// 4. Cascade: model-not-found skips to the next model without retry
// ---------------------------------------------------------------------------
console.log("\n--- 4. Model Cascade & 404 Handling ---");
{
  mockControl.reset();
  resetCloudSessionUsage();

  const primary = "gemini-3.5-flash-lite";
  mockControl.cloudImpl = async (model) => {
    if (model === primary) {
      throw new Error("404 not found: model is not available for this project");
    }
    return JSON.stringify({
      outcome: "SUSPICIOUS",
      summary: "Fallback model answered.",
      recommendation: "Verify with the official app."
    });
  };

  const res = await runDetectionPipeline(BENIGN, {
    privacyMode: "balanced",
    requestCloudConsent: ALWAYS_CONSENT,
    forceCloud: true
  });

  const models = mockControl.cloudCalls.map((c) => c.model);
  assert(models[0] === primary, `First attempt uses ${primary}`);
  assert(models.filter((m) => m === primary).length === 1, "A 404 model is not retried");
  assert(models[1] === "gemini-3.8-flash", "Cascade moves to gemini-3.8-flash");
  assert(res.cloudModel === "gemini-3.8-flash", "Result reports the answering model");
  assert(res.trace.some((t) => t.step === "Model Not Found (404)" && t.status === "error"), "Trace reports the 404 explicitly");

  assert(classifyCloudError(new Error("404 model not found")) === "model-missing", "classifyCloudError: 404 -> model-missing");
  assert(classifyCloudError(new Error("401 Unauthenticated: App Check token invalid")) === "auth", "classifyCloudError: 401 -> auth");
  assert(classifyCloudError(new Error("503 high demand, try again")) === "transient", "classifyCloudError: 503 -> transient");
  assert(classifyCloudError(new Error("something odd")) === "fatal", "classifyCloudError: unknown -> fatal");
}

// ---------------------------------------------------------------------------
// 5. Non-override invariant: deterministic combo needs no cloud call
// ---------------------------------------------------------------------------
console.log("\n--- 5. Deterministic Fast Path ---");
{
  mockControl.reset();
  resetCloudSessionUsage();
  const res = await runDetectionPipeline(COMBO, {
    privacyMode: "balanced",
    requestCloudConsent: ALWAYS_CONSENT,
    forceCloud: true
  });
  assert(mockControl.cloudCalls.length === 0, "High-precision combo resolves without any cloud call");
  assert(res.outcome === "HIGH_RISK", "High-precision combo is HIGH_RISK");
  assert(res.inferenceSource === "RULES_ONLY", "Deterministic result reports RULES_ONLY");
}

// ---------------------------------------------------------------------------
// 6. Remote Config payload validation
// ---------------------------------------------------------------------------
console.log("\n--- 6. Remote Config Payload Validation ---");
{
  const valid = {
    rulesVersion: "1.2.0",
    updatedAt: "2026-11-30T00:00:00Z",
    rules: [
      {
        id: "RULE_TEST_CUSTOM",
        name: "Custom Test Rule",
        severity: "high",
        description: "Test description",
        recommendation: "Test action",
        patterns: ["\\btest\\s+custom\\s+scam\\b"],
        flags: "gi"
      }
    ]
  };
  assert(validateRulesPayload(valid) !== null, "Accepts a compliant rule payload");
  assert(validateRulesPayload(valid)?.rulesVersion === "1.2.0", "Extracts rulesVersion");

  const redos = {
    ...valid,
    rules: [{ ...valid.rules[0], patterns: ["(a+)+", "([a-zA-Z]+)*"] }]
  };
  assert(validateRulesPayload(redos) === null, "Rejects nested-quantifier (ReDoS) patterns");

  const brokenRegex = {
    ...valid,
    rules: [{ ...valid.rules[0], patterns: ["[a-z("] }]
  };
  assert(validateRulesPayload(brokenRegex) === null, "Rejects uncompilable regex patterns");

  const tooManyRules = {
    ...valid,
    rules: Array.from({ length: 100 }, (_, i) => ({ ...valid.rules[0], id: `RULE_${i}` }))
  };
  assert(validateRulesPayload(tooManyRules) === null, "Rejects payloads above the rule-count cap");

  const badSeverity = { ...valid, rules: [{ ...valid.rules[0], severity: "apocalyptic" }] };
  assert(validateRulesPayload(badSeverity) === null, "Rejects unknown severity values");
}

console.log("\n=================================================");
console.log(`Phase 3 Complete: ${passCount} passed, ${failCount} failed`);
console.log("=================================================");

process.exit(failCount > 0 ? 1 : 0);
