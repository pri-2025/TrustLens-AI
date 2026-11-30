/**
 * Remote Config verification — real src/remoteConfig.ts + real pipeline, mocked SDK.
 *
 * Order matters: the module keeps a single active rule set, so scenarios that must
 * observe the *bundled* state run before anything loads a remote or cached payload.
 *
 * Coverage:
 *  - zero dependency on Remote Config at boot (bundled rules classify on their own)
 *  - cloud_enabled kill switch blocks cloud
 *  - cloud_request_cap is enforced
 *  - fetch failure -> cached -> bundled fallback, with a visible error code
 *  - valid remote payload becomes active and is cached
 *  - invalid JSON / invalid regex / oversized / ReDoS / bad schema: payload rejected
 *    WHOLE and the previous rules stay in force
 */

import { evaluateRules } from "../src/rules.ts";
import { classifyFromRules } from "../src/classify.ts";
import { detectLanguage } from "../src/language.ts";
import {
  initRemoteConfig,
  getActiveRulesState,
  validateRulesPayload,
  loadCachedConfig
} from "../src/remoteConfig.ts";
import { runDetectionPipeline, resetCloudSessionUsage } from "../src/pipeline.ts";
import { mockControl } from "./mocks/firebase-sdk.mjs";
import sampleRemote from "../remote-config/scam_rules_v1.json";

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

const STORAGE_KEY = "trustlens_cached_rules_v1";
const BENIGN = "Hi, this is a reminder about your appointment tomorrow at 11:30 AM at the clinic.";
const ALWAYS_CONSENT = async () => true;

function installStorage() {
  const store = new Map();
  globalThis.localStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
    clear: () => store.clear(),
    key: () => null,
    length: 0
  };
  return store;
}

const storageBacking = installStorage();

console.log("=================================================");
console.log("  TrustLens AI — Remote Config Verification");
console.log("=================================================\n");

// ---------------------------------------------------------------------------
// 1. Detection works with ZERO Remote Config dependency
// ---------------------------------------------------------------------------
console.log("--- 1. Zero Remote Config dependency (bundled defaults) ---");
{
  const state = getActiveRulesState();
  assert(state.source === "bundled", `Initial rule source is bundled (got ${state.source})`);
  assert(state.rulesVersion === "1.2.0", `Bundled rulesVersion is 1.2.0 (got ${state.rulesVersion})`);
  assert(state.ruleCount === 12, `Bundled payload has 12 rules (got ${state.ruleCount})`);
  assert(state.cloudEnabled === true, "Cloud enabled by default");
  assert(state.cloudRequestCap === 15, "Cloud cap defaults to 15");

  const scam = evaluateRules("Dear customer, share your OTP immediately or your account will be blocked tonight.");
  const outcome = classifyFromRules(scam.matchedSignals, detectLanguage(scam.matchedSignals.length ? "x" : "x").language);
  assert(scam.matchedSignals.length >= 2, "Bundled rules detect the OTP + urgency combo with no Remote Config");
  assert(outcome === "HIGH_RISK", `Rules classify the combo as HIGH_RISK (got ${outcome})`);

  assert(loadCachedConfig() === null, "No cached payload before any fetch");
}

// ---------------------------------------------------------------------------
// 2. cloud_enabled kill switch
// ---------------------------------------------------------------------------
console.log("\n--- 2. cloud_enabled kill switch ---");
{
  mockControl.reset();
  resetCloudSessionUsage();
  mockControl.remoteConfig.values = { cloud_enabled: false };

  const state = await initRemoteConfig();
  assert(state.cloudEnabled === false, "cloud_enabled=false is applied from Remote Config");

  const res = await runDetectionPipeline(BENIGN, {
    privacyMode: "balanced",
    requestCloudConsent: ALWAYS_CONSENT,
    forceCloud: true
  });
  assert(mockControl.cloudCalls.length === 0, "Kill switch prevents all cloud egress");
  assert(res.inferenceSource === "RULES_ONLY", "Kill switch result is RULES_ONLY");
  assert(res.trace.some((t) => t.step === "Cloud Kill-Switch"), "Trace explains the kill switch");

  mockControl.remoteConfig.values = { cloud_enabled: true };
  const restored = await initRemoteConfig();
  assert(restored.cloudEnabled === true, "cloud_enabled=true restores cloud");
}

// ---------------------------------------------------------------------------
// 3. cloud_request_cap
// ---------------------------------------------------------------------------
console.log("\n--- 3. cloud_request_cap ---");
{
  mockControl.reset();
  resetCloudSessionUsage();
  mockControl.remoteConfig.values = { cloud_request_cap: 3 };

  const state = await initRemoteConfig();
  assert(state.cloudRequestCap === 3, `cloud_request_cap=3 is applied (got ${state.cloudRequestCap})`);

  for (let i = 0; i < 5; i++) {
    await runDetectionPipeline(BENIGN, {
      privacyMode: "balanced",
      requestCloudConsent: ALWAYS_CONSENT,
      forceCloud: true
    });
  }
  assert(mockControl.cloudCalls.length === 3, `Exactly 3 cloud calls allowed (got ${mockControl.cloudCalls.length})`);

  mockControl.remoteConfig.values = {};
  const reset = await initRemoteConfig();
  assert(reset.cloudRequestCap === 15, "Cap falls back to 15 when the parameter is absent");
}

// ---------------------------------------------------------------------------
// 4. Fallback: fetch failure with no cache -> bundled
// ---------------------------------------------------------------------------
console.log("\n--- 4. Fetch failure -> bundled ---");
{
  mockControl.reset();
  storageBacking.clear();
  mockControl.remoteConfig.fail = true;

  const state = await initRemoteConfig();
  assert(state.source === "bundled", `Fetch failure keeps bundled rules (got ${state.source})`);
  assert(String(state.lastError).startsWith("REMOTE_FETCH_FAILED"), `lastError reports the fetch failure (got ${state.lastError})`);
  assert(state.payload.rules.length === 12, "Bundled rule count is untouched after a failed fetch");
}

// ---------------------------------------------------------------------------
// 5. Cached fallback
// ---------------------------------------------------------------------------
console.log("\n--- 5. Cached fallback ---");
{
  const cachedPayload = {
    rulesVersion: "9.9.9-cached",
    updatedAt: "2026-11-25T10:00:00Z",
    rules: sampleRemote.rules
  };
  mockControl.reset();
  storageBacking.set(STORAGE_KEY, JSON.stringify(cachedPayload));

  const state = await initRemoteConfig();
  assert(state.source === "cached", `Cached payload is used when the server has nothing (got ${state.source})`);
  assert(state.rulesVersion === "9.9.9-cached", `Cached version is active (got ${state.rulesVersion})`);
  assert(state.ruleCount === sampleRemote.rules.length, "Cached rules are the ones evaluated");
  assert(state.lastError === null, "No error when the cached payload is valid");
}

// ---------------------------------------------------------------------------
// 6. Valid remote payload becomes active (and is cached)
// ---------------------------------------------------------------------------
console.log("\n--- 6. Remote payload applied ---");
{
  mockControl.reset();
  resetCloudSessionUsage();
  mockControl.remoteConfig.values = { scam_rules_v1: JSON.stringify(sampleRemote) };

  const state = await initRemoteConfig();
  assert(state.source === "remote", `Published payload is labelled remote (got ${state.source})`);
  assert(state.rulesVersion === sampleRemote.rulesVersion, `Remote rulesVersion wins (got ${state.rulesVersion})`);
  assert(state.ruleCount === sampleRemote.rules.length, `Remote rule count applied (got ${state.ruleCount})`);
  assert(state.lastError === null, "No error after a successful push");

  assert(
    sampleRemote.rules.some((r) => r.id === "RULE_DIGITAL_ARREST"),
    "Sample push ships RULE_DIGITAL_ARREST (the new rule vs bundled defaults)"
  );

  const arrest = evaluateRules(
    "This is CBI investigation. A narcotics parcel is held in your name, join the video call now."
  );
  assert(
    arrest.matchedSignals.some((s) => s.id === "RULE_DIGITAL_ARREST"),
    "A rule that exists only in the remote payload is actually evaluated"
  );
  assert(
    classifyFromRules(arrest.matchedSignals, "en") === "HIGH_RISK",
    "Remote-only rule drives the non-override HIGH_RISK path"
  );

  const cached = loadCachedConfig();
  assert(cached?.rulesVersion === sampleRemote.rulesVersion, "Applied remote payload is written to the cache");
}

// ---------------------------------------------------------------------------
// 7. Rejection: previous rules survive every invalid payload
// ---------------------------------------------------------------------------
console.log("\n--- 7. Whole-payload rejection ---");
{
  const before = getActiveRulesState();
  const beforeVersion = before.rulesVersion;
  const beforeCount = before.ruleCount;

  const invalidCases = [
    ["invalid JSON", "{not json"],
    ["missing rules array", JSON.stringify({ rulesVersion: "2.0.0", updatedAt: "2026-11-30T00:00:00Z" })],
    ["unknown severity", JSON.stringify({ ...sampleRemote, rulesVersion: "2.0.1", rules: [{ ...sampleRemote.rules[0], severity: "apocalyptic" }] })],
    ["invalid regex", JSON.stringify({ ...sampleRemote, rulesVersion: "2.0.2", rules: [{ ...sampleRemote.rules[0], patterns: ["[a-z("] }] })],
    ["ReDoS nested quantifier", JSON.stringify({ ...sampleRemote, rulesVersion: "2.0.3", rules: [{ ...sampleRemote.rules[0], patterns: ["(a+)+"] }] })],
    ["oversized rule count", JSON.stringify({
      ...sampleRemote,
      rulesVersion: "2.0.4",
      rules: Array.from({ length: 40 }, (_, i) => ({ ...sampleRemote.rules[0], id: `RULE_BULK_${i}` }))
    })],
    ["oversized pattern", JSON.stringify({
      ...sampleRemote,
      rulesVersion: "2.0.5",
      rules: [{ ...sampleRemote.rules[0], patterns: ["a".repeat(400)] }]
    })]
  ];

  for (const [name, payload] of invalidCases) {
    mockControl.reset();
    mockControl.remoteConfig.values = { scam_rules_v1: payload };
    const state = await initRemoteConfig();
    const kept =
      state.rulesVersion === beforeVersion &&
      state.ruleCount === beforeCount &&
      state.lastError === "REMOTE_PAYLOAD_REJECTED";
    assert(kept, `Rejects ${name} and keeps v${beforeVersion} (${beforeCount} rules)`, `got v${state.rulesVersion}, ${state.lastError}`);
  }

  // Direct validator assertions (same function the app uses)
  assert(validateRulesPayload("{not json") === null, "validateRulesPayload rejects a non-object");
  assert(validateRulesPayload({ rulesVersion: "1", updatedAt: "x", rules: [] }) === null, "validateRulesPayload rejects an empty rule list");
  assert(
    validateRulesPayload({
      ...sampleRemote,
      rules: [sampleRemote.rules[0], { ...sampleRemote.rules[1], id: sampleRemote.rules[0].id }]
    }) === null,
    "validateRulesPayload rejects duplicate rule ids"
  );
  assert(validateRulesPayload(sampleRemote) !== null, "validateRulesPayload accepts the shipped sample payload");
}

// ---------------------------------------------------------------------------
// 8. Recovery: a later valid push is applied and clears the error
// ---------------------------------------------------------------------------
console.log("\n--- 8. Recovery after rejection ---");
{
  mockControl.reset();
  mockControl.remoteConfig.values = { scam_rules_v1: JSON.stringify(sampleRemote) };
  const state = await initRemoteConfig();
  assert(state.source === "remote", "A valid push after a rejection is applied");
  assert(state.lastError === null, "lastError is cleared by the next valid push");
  assert(state.rulesVersion === sampleRemote.rulesVersion, "Active version is the newly pushed one");
}

console.log("\n=================================================");
console.log(`Remote Config complete: ${passCount} passed, ${failCount} failed`);
console.log("=================================================");

process.exit(failCount > 0 ? 1 : 0);
