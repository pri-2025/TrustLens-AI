/**
 * Model risk guard — a model cannot raise the risk level without proof.
 *
 * Exercises the real pipeline with mocked model output (tests/mocks/firebase-sdk.mjs):
 *   - a model claim with no rule signal and no verbatim quote must not flag
 *   - a rule hit, or a quote that really appears in the message, may
 *   - a model-only HIGH_RISK is capped at SUSPICIOUS
 *   - the deterministic override still wins over any model answer
 */

import { runDetectionPipeline } from "../src/pipeline.ts";
import { evaluateRules } from "../src/rules.ts";
import { applyModelRiskGuard, MIN_EVIDENCE_CHARS } from "../src/pipeline.ts";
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

const LEGIT = "Hi Ravi, the team lunch is at 1 PM on Friday in the usual cafeteria.";
const LEGIT_QUOTE = "the team lunch is at 1 PM";

const modelSays = (outcome, evidence = [], summary = "Mocked model verdict.") => async () =>
  JSON.stringify({ outcome, summary, recommendation: "Check with the sender through an official channel.", evidence });

console.log("=================================================");
console.log("  TrustLens AI — Model Risk Guard Checks");
console.log("=================================================\n");

// ---------------------------------------------------------------------------
// 1. Preconditions: the fixtures really carry no rule signal
// ---------------------------------------------------------------------------
console.log("--- 1. Fixtures ---");
{
  assert(
    evaluateRules(LEGIT).matchedSignals.length === 0,
    "The legit fixture produces no rule signal"
  );
  assert(LEGIT.length >= MIN_EVIDENCE_CHARS, "The legit fixture is long enough to hold a quote");
}

// ---------------------------------------------------------------------------
// 2. Model claim without proof must not flag
// ---------------------------------------------------------------------------
console.log("\n--- 2. Suspicious claim without evidence ---");
{
  mockControl.reset();
  mockControl.localImpl = modelSays("SUSPICIOUS");

  const res = await runDetectionPipeline(LEGIT, { privacyMode: "local-only" });
  assert(res.outcome === "CANT_TELL", `No rule hit + no quote => CANT_TELL (got ${res.outcome})`);
  assert(
    res.trace.some((t) => t.step === "Model Risk Guard"),
    "The downgrade is written to the routing trace"
  );
  assert(
    res.outcome !== "SUSPICIOUS" && res.outcome !== "HIGH_RISK",
    "A model-only claim does not flag the message"
  );
}

// ---------------------------------------------------------------------------
// 3. A quote that is actually in the message is accepted as proof
// ---------------------------------------------------------------------------
console.log("\n--- 3. Suspicious claim with a real quote ---");
{
  mockControl.reset();
  mockControl.localImpl = modelSays("SUSPICIOUS", [LEGIT_QUOTE]);

  const res = await runDetectionPipeline(LEGIT, { privacyMode: "local-only" });
  assert(res.outcome === "SUSPICIOUS", `Verbatim quote >= ${MIN_EVIDENCE_CHARS} chars => SUSPICIOUS (got ${res.outcome})`);
  assert(res.inferenceSource === "ON_DEVICE", "The verdict still comes from the on-device model");
}

// ---------------------------------------------------------------------------
// 4. A fabricated quote is not proof, even if it is long
// ---------------------------------------------------------------------------
console.log("\n--- 4. Fabricated quote ---");
{
  mockControl.reset();
  mockControl.localImpl = modelSays("HIGH_RISK", ["send your OTP to this number right now"]);

  const res = await runDetectionPipeline(LEGIT, { privacyMode: "local-only" });
  assert(res.outcome === "CANT_TELL", `A quote absent from the message is not proof (got ${res.outcome})`);
}

// ---------------------------------------------------------------------------
// 5. A rule signal is enough proof, even without a quote
// ---------------------------------------------------------------------------
console.log("\n--- 5. Rule hit as proof ---");
{
  const withRule = "Verify KYC immediately to keep your account active.";
  assert(evaluateRules(withRule).matchedSignals.length > 0, "The rule fixture fires at least one rule");

  mockControl.reset();
  mockControl.localImpl = modelSays("SUSPICIOUS");

  const res = await runDetectionPipeline(withRule, { privacyMode: "local-only" });
  assert(res.outcome === "SUSPICIOUS", `A rule hit lets the model verdict stand (got ${res.outcome})`);
}

// ---------------------------------------------------------------------------
// 6. Model-only HIGH_RISK is capped at SUSPICIOUS
// ---------------------------------------------------------------------------
console.log("\n--- 6. HIGH_RISK cap ---");
{
  mockControl.reset();
  mockControl.localImpl = modelSays("HIGH_RISK", [LEGIT_QUOTE]);

  const res = await runDetectionPipeline(LEGIT, { privacyMode: "local-only" });
  assert(res.outcome === "SUSPICIOUS", `Model-only HIGH_RISK is capped at SUSPICIOUS (got ${res.outcome})`);
  assert(
    res.trace.some((t) => t.step === "Model Risk Guard" && /Capped at SUSPICIOUS/.test(t.detail)),
    "The cap is written to the routing trace"
  );
}

// ---------------------------------------------------------------------------
// 7. The guard also applies to the cloud path
// ---------------------------------------------------------------------------
console.log("\n--- 7. Cloud path ---");
{
  mockControl.reset();
  mockControl.cloudImpl = modelSays("SUSPICIOUS");

  const res = await runDetectionPipeline(LEGIT, {
    privacyMode: "balanced",
    forceCloud: true,
    disableOnDevice: true,
    requestCloudConsent: async () => true
  });
  assert(res.inferenceSource === "CLOUD", `Forced cloud actually answered (got ${res.inferenceSource})`);
  assert(res.outcome === "CANT_TELL", `Cloud claim without evidence => CANT_TELL (got ${res.outcome})`);
}

// ---------------------------------------------------------------------------
// 8. Non-override invariant survives the guard
// ---------------------------------------------------------------------------
console.log("\n--- 8. Deterministic override ---");
{
  mockControl.reset();
  mockControl.localImpl = modelSays("LOW_INDICATORS");

  const res = await runDetectionPipeline(
    "Share your OTP immediately or your account will be blocked tonight.",
    { privacyMode: "local-only" }
  );
  assert(res.outcome === "HIGH_RISK", `A critical combination still forces HIGH_RISK (got ${res.outcome})`);
}

// ---------------------------------------------------------------------------
// 9. The guard itself, unit-level
// ---------------------------------------------------------------------------
console.log("\n--- 9. Guard unit cases ---");
{
  const base = { evidence: [], signals: [], inputText: LEGIT };
  assert(applyModelRiskGuard({ ...base, outcome: "LOW_INDICATORS" }).outcome === "LOW_INDICATORS", "LOW_INDICATORS passes through");
  assert(applyModelRiskGuard({ ...base, outcome: "SUSPICIOUS" }).outcome === "CANT_TELL", "SUSPICIOUS without proof is refused");
  assert(
    applyModelRiskGuard({ ...base, outcome: "SUSPICIOUS", evidence: [LEGIT_QUOTE] }).outcome === "SUSPICIOUS",
    "SUSPICIOUS with a real quote passes"
  );
  assert(
    applyModelRiskGuard({ ...base, outcome: "HIGH_RISK", evidence: [LEGIT_QUOTE] }).outcome === "SUSPICIOUS",
    "HIGH_RISK with only a quote is capped"
  );
  assert(
    applyModelRiskGuard({ ...base, evidence: ["short"], outcome: "SUSPICIOUS" }).outcome === "CANT_TELL",
    `A quote shorter than ${MIN_EVIDENCE_CHARS} chars is not proof`
  );
}

// ---------------------------------------------------------------------------
// 10. Schema validation is unchanged
// ---------------------------------------------------------------------------
console.log("\n--- 10. Schema validation ---");
{
  mockControl.reset();
  mockControl.localImpl = async () =>
    JSON.stringify({ outcome: "SCAM", summary: "Unknown verdict.", recommendation: "", evidence: [] });

  const res = await runDetectionPipeline(LEGIT, { privacyMode: "local-only" });
  assert(res.outcome === "CANT_TELL", `An unknown outcome is rejected and rules fallback is used (got ${res.outcome})`);
  assert(res.inferenceSource === "RULES_ONLY", "Rejected model output falls back to RULES_ONLY");
}

console.log("\n=================================================");
console.log(`Model guard complete: ${passCount} passed, ${failCount} failed`);
console.log("=================================================");

process.exit(failCount > 0 ? 1 : 0);
