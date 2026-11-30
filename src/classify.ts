/**
 * Pure classification logic — no Firebase, no browser APIs.
 *
 * Kept separate from src/pipeline.ts so the Node evaluation harness (`npm run eval`)
 * can measure rules-only behaviour against the real production code without dragging
 * the Firebase SDK (and its browser globals) into a Node process.
 */

import type { RuleSignal } from "./rules";
import type { DetectedLanguage } from "./language";

export type RiskOutcome = "HIGH_RISK" | "SUSPICIOUS" | "LOW_INDICATORS" | "CANT_TELL";

/**
 * A high-precision deterministic combination that model output must never override.
 */
export function isHighPrecisionCriticalCombo(signals: RuleSignal[]): boolean {
  const hasCredential = signals.some((s) => s.id === "RULE_OTP_PIN_REQUEST");
  const hasUrgency    = signals.some((s) => s.id === "RULE_URGENCY_THREAT");
  const hasLink       = signals.some((s) => s.id === "RULE_SUSPICIOUS_LINK");
  const hasReward     = signals.some((s) => s.id === "RULE_FAKE_REWARD");
  const hasImperson   = signals.some((s) => s.id === "RULE_IMPERSONATION");
  const hasDigitalArrest = signals.some((s) => s.id === "RULE_DIGITAL_ARREST");

  if (hasDigitalArrest) return true;

  const criticalCount = signals.filter((s) => s.severity === "critical").length;
  if (criticalCount >= 2) return true;
  if (hasCredential && (hasUrgency || hasLink || hasImperson)) return true;
  if (hasUrgency && (hasLink || hasReward)) return true;

  return false;
}

/**
 * Classification when NO model produced a result (rules-only fallback paths).
 *
 * `LOW_INDICATORS` is reserved for the case where a model actually ran and found nothing.
 * Without a model, absence of rule hits is not evidence of safety, so the honest answer is
 * `CANT_TELL` ("Not enough evidence; this is not a safety check").
 * Weak single-medium-signal results are also `CANT_TELL`: only the strong deterministic
 * outcomes HIGH_RISK / SUSPICIOUS are asserted from rules alone.
 */
export function classifyRulesOnly(signals: RuleSignal[], lang: DetectedLanguage): RiskOutcome {
  const outcome = classifyFromRules(signals, lang);
  if (outcome === "HIGH_RISK" || outcome === "SUSPICIOUS") return outcome;
  return "CANT_TELL";
}

export function classifyFromRules(signals: RuleSignal[], lang: DetectedLanguage): RiskOutcome {
  if (isHighPrecisionCriticalCombo(signals)) {
    return "HIGH_RISK";
  }

  const critical = signals.filter((s) => s.severity === "critical").length;
  const high     = signals.filter((s) => s.severity === "high").length;
  const medium   = signals.filter((s) => s.severity === "medium").length;

  if (critical >= 1 || high >= 2) return "SUSPICIOUS";
  if (high === 1 || medium >= 2)  return "SUSPICIOUS";
  if (medium === 1)               return "LOW_INDICATORS";

  if (lang === "unsupported") {
    return "CANT_TELL";
  }

  return "LOW_INDICATORS";
}
