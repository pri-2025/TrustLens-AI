/**
 * Deterministic rules engine — Phase 3 (Remote Config Enabled)
 *
 * Rules are dynamically loaded from `getActiveRulesState().payload.rules`,
 * which resolves via: Remote Config -> Cached LocalStorage -> Bundled Default JSON.
 *
 * All context & negation logic remains strictly enforced in code.
 */

import { getActiveRulesState, type SerializedRule } from "./remoteConfig";

export type RuleSeverity = "critical" | "high" | "medium" | "low";

export interface RuleSignal {
  id: string;
  name: string;
  description: string;
  evidence: string[];
  severity: RuleSeverity;
  recommendation: string;
}

export interface RuleEvaluationResult {
  matchedSignals: RuleSignal[];
  criticalCount: number;
  highCount: number;
  summary: string;
}

/**
 * Checks if a match is preceded or qualified by negation / advisory language.
 * E.g., "Do not share OTP", "Never give your PIN", "Bank will never ask for password".
 */
export function isNegatedWarning(contextWindow: string): boolean {
  const normalized = contextWindow.toLowerCase();
  const warningPatterns = [
    /\b(?:do\s+not|don'?t|never|should\s+not|must\s+not|not|nahi|nahin|mat)\s+(?:share|disclose|give|tell|reveal|batao|batayein)\b/i,
    /\b(?:will\s+never|never\s+calls?|never\s+asks?|kabhi\s+nahi)\s+(?:ask|demand|call|require|maangta)\b/i,
    /\b(?:beware|caution|warning|alert|savdhaan)\s+of\s+(?:scam|fraud|phishing)\b/i
  ];
  return warningPatterns.some((p) => p.test(normalized));
}

/**
 * Evaluates rules against the current active rules payload (Remote -> Cached -> Bundled).
 */
export function evaluateRules(text: string, customRulesList?: SerializedRule[]): RuleEvaluationResult {
  const matchedSignals: RuleSignal[] = [];
  const rulesToEvaluate = customRulesList || getActiveRulesState().payload.rules;
  const lower = text.toLowerCase();

  for (const rule of rulesToEvaluate) {
    const evidenceSet = new Set<string>();

    for (const patStr of rule.patterns) {
      try {
        const regex = new RegExp(patStr, rule.flags || "gi");
        const matches = text.match(regex);
        if (matches) {
          for (const m of matches) {
            // Apply contextual negation filter specifically to credential/OTP checks
            if (rule.id === "RULE_OTP_PIN_REQUEST") {
              const idx = lower.indexOf(m.toLowerCase());
              const windowSnippet = lower.substring(
                Math.max(0, idx - 40),
                Math.min(lower.length, idx + m.length + 40)
              );
              if (isNegatedWarning(windowSnippet)) {
                continue; // Suppress false-positive warning
              }
            }
            evidenceSet.add(m);
          }
        }
      } catch {
        // Pattern compilation already validated, skip on runtime error
      }
    }

    if (evidenceSet.size > 0) {
      matchedSignals.push({
        id: rule.id,
        name: rule.name,
        description: rule.description,
        evidence: Array.from(evidenceSet),
        severity: rule.severity,
        recommendation: rule.recommendation
      });
    }
  }

  // Sort by severity: critical -> high -> medium -> low
  const severityOrder: Record<RuleSeverity, number> = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3
  };
  matchedSignals.sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity]);

  const criticalCount = matchedSignals.filter((s) => s.severity === "critical").length;
  const highCount = matchedSignals.filter((s) => s.severity === "high").length;

  return {
    matchedSignals,
    criticalCount,
    highCount,
    summary:
      matchedSignals.length > 0
        ? `${matchedSignals.length} red flag(s) identified.`
        : "No deterministic scam signals identified."
  };
}

export function evaluateBasicRules(text: string) {
  const res = evaluateRules(text);
  return { matchedSignals: res.matchedSignals, summary: res.summary };
}
