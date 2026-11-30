/**
 * Phase 4 checks — broadened rules + the "no model, no rule hit => CANT_TELL" rule.
 *
 * Uses the real modules against the mocked Firebase SDK (tests/run-tests.mjs).
 * These cases are deliberately *different wording* from eval/dataset.json.
 */

import { evaluateRules } from "../src/rules.ts";
import { detectLanguage } from "../src/language.ts";
import { classifyRulesOnly } from "../src/classify.ts";
import { runDetectionPipeline } from "../src/pipeline.ts";
import { getActiveRulesState } from "../src/remoteConfig.ts";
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

const ids = (text) => evaluateRules(text).matchedSignals.map((s) => s.id);

console.log("=================================================");
console.log("  TrustLens AI — Phase 4 Rules & Fallback Checks");
console.log("=================================================\n");

// ---------------------------------------------------------------------------
// 1. Broadened rule coverage (one assertion per new family)
// ---------------------------------------------------------------------------
console.log("--- 1. New scam families ---");
{
  assert(
    ids("I am calling from the bank about your KYC, please confirm the account number and PIN.").includes("RULE_FAKE_CUSTOMER_CARE"),
    "Fake bank call-back is detected",
  );
  assert(
    ids("Reply with the six digit code we just sent to secure your account.").includes("RULE_FAKE_CUSTOMER_CARE"),
    "Fake support asking to reply with a code is detected",
  );
  assert(
    ids("Work from home opportunity: pay a registration fee of Rs. 499 to start.").includes("RULE_JOB_TASK_FEE"),
    "Job registration fee is detected",
  );
  assert(
    ids("A refundable security deposit of Rs. 2,000 is required before onboarding.").includes("RULE_JOB_TASK_FEE"),
    "Refundable security deposit before onboarding is detected",
  );
  assert(
    ids("Our plan guarantees 30% monthly returns on your deposit.").includes("RULE_INVESTMENT_SCHEME"),
    "Guaranteed monthly returns are detected",
  );
  assert(
    ids("Invest 5,000 today and receive 10,000 within 7 days.").includes("RULE_INVESTMENT_SCHEME"),
    "Invest-today-receive-more is detected",
  );
  assert(
    ids("A redelivery charge of Rs. 49 applies before dispatch.").includes("RULE_COURIER_FEE_TRAP"),
    "Redelivery fee before dispatch is detected",
  );
  assert(
    ids("Your parcel is on hold at our warehouse, a handling charge must be paid before dispatch.").includes("RULE_COURIER_FEE_TRAP"),
    "Parcel on hold + handling charge is detected",
  );
  assert(
    ids("Your number was selected in the KBC draw, contact our coordinator on WhatsApp.").includes("RULE_LOTTERY_COORDINATOR"),
    "Lottery coordinator is detected",
  );
  assert(
    ids("Scan this QR to receive your cashback of Rs. 750.").includes("RULE_QR_CASHBACK_TRAP"),
    "QR-to-receive-cashback is detected",
  );
  assert(
    ids("Share your UPI ID and scan the QR code to receive the refund.").includes("RULE_QR_CASHBACK_TRAP"),
    "Share UPI ID + QR to receive refund is detected",
  );
  assert(
    ids("ED officers have flagged your Aadhaar, a warrant will be issued.").includes("RULE_IMPERSONATION"),
    "Law-enforcement impersonation is detected",
  );
  assert(
    ids("Please share your 6-digit UPI PIN to complete the refund.").includes("RULE_OTP_PIN_REQUEST"),
    "Credential request with a digit qualifier is detected",
  );
  assert(
    ids("Your electricity supply will be cut off today.").includes("RULE_URGENCY_THREAT"),
    "Supply cut-off threat is detected",
  );
  assert(
    ids("Aapka bijli connection aaj disconnect kar diya jayega.").includes("RULE_URGENCY_THREAT"),
    "Hinglish bijli disconnection is detected",
  );
}

// ---------------------------------------------------------------------------
// 2. Legitimate messages must not gain new false positives
// ---------------------------------------------------------------------------
console.log("\n--- 2. Legit messages stay unflagged ---");
{
  const legit = [
    "Your OTP is 771204 for a payment of Rs. 899 to Zomato. Never share this code with anyone.",
    "INR 2,000.00 credited to A/C XX7788 from UPI/rahul@example. Balance INR 15,300.20.",
    "Your debit card ending 8891 was used for Rs. 1,299 at a pharmacy. If this was not you, call the number printed on your card.",
    "Your KYC is valid until 2028. No action is needed.",
    "Your Swiggy order is being prepared and will be delivered by 8:45 PM.",
    "Your internet bill of Rs. 999 is due on 10 December. Pay through the MyJio app to avoid a late fee.",
    "Your appointment with Dr. Rao is confirmed for Friday 4 PM. Reply 1 to confirm, 2 to reschedule.",
    "Meeting moved to 3 PM. Same link in the calendar invite."
  ];

  for (const text of legit) {
    const res = evaluateRules(text);
    const outcome = classifyRulesOnly(res.matchedSignals, detectLanguage(text).language);
    assert(
      outcome === "CANT_TELL" || outcome === "LOW_INDICATORS",
      `Legit message stays unflagged (${outcome}): "${text.slice(0, 42)}…"`,
      res.matchedSignals.map((s) => s.id).join(",")
    );
  }
}

// ---------------------------------------------------------------------------
// 3. Rules-only fallback: no signals => CANT_TELL, never LOW_INDICATORS
// ---------------------------------------------------------------------------
console.log("\n--- 3. Rules-only fallback semantics ---");
{
  assert(
    classifyRulesOnly([], "en") === "CANT_TELL",
    "No rule hit + no model => CANT_TELL (not LOW_INDICATORS)"
  );
  assert(
    classifyRulesOnly([], detectLanguage("你好，请提供验证码").language) === "CANT_TELL",
    "Unsupported script + no rule hit => CANT_TELL"
  );

  mockControl.reset();
  const benign = await runDetectionPipeline(
    "Hi, this is a reminder about the team lunch on Friday at 1 PM.",
    { privacyMode: "local-only", requestCloudConsent: async () => false }
  );
  assert(benign.outcome === "CANT_TELL", `Local-only with no rule hit returns CANT_TELL (got ${benign.outcome})`);
  assert(benign.inferenceSource === "RULES_ONLY", "Local-only result is RULES_ONLY when Nano is unavailable");
  assert(
    benign.aiSummary === "Not enough evidence; this is not a safety check.",
    "CANT_TELL carries the explanatory summary"
  );

  mockControl.reset();
  const scam = await runDetectionPipeline(
    "Dear customer, share your OTP immediately or your account will be blocked tonight.",
    { privacyMode: "local-only", requestCloudConsent: async () => false }
  );
  assert(scam.outcome === "HIGH_RISK", "Rules-only still returns HIGH_RISK for a critical combination");
}

// ---------------------------------------------------------------------------
// 4. LOW_INDICATORS requires a model result
// ---------------------------------------------------------------------------
console.log("\n--- 4. LOW_INDICATORS needs a model ---");
{
  mockControl.reset();
  mockControl.localImpl = async () =>
    JSON.stringify({ outcome: "LOW_INDICATORS", summary: "Nothing suspicious found.", recommendation: "No action needed." });

  const res = await runDetectionPipeline(
    "Hi, this is a reminder about the team lunch on Friday at 1 PM.",
    { privacyMode: "local-only", requestCloudConsent: async () => false }
  );
  assert(res.inferenceSource === "ON_DEVICE", "Nano answered on-device");
  assert(res.outcome === "LOW_INDICATORS", `A model result can produce LOW_INDICATORS (got ${res.outcome})`);

  mockControl.reset();
}

// ---------------------------------------------------------------------------
// 5. Bundled rule set shape + remote payload stays newer
// ---------------------------------------------------------------------------
console.log("\n--- 5. Rule set versioning ---");
{
  const state = getActiveRulesState();
  assert(state.rulesVersion === "1.2.0", `Bundled rulesVersion is 1.2.0 (got ${state.rulesVersion})`);
  assert(state.ruleCount === 12, `Bundled payload has 12 rules (got ${state.ruleCount})`);
  assert(
    !state.payload.rules.some((r) => r.id === "RULE_DIGITAL_ARREST"),
    "RULE_DIGITAL_ARREST stays remote-only, so the demo push still changes behaviour"
  );
}

console.log("\n=================================================");
console.log(`Phase 4 complete: ${passCount} passed, ${failCount} failed`);
console.log("=================================================");

process.exit(failCount > 0 ? 1 : 0);
