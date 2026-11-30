import { getActiveRulesState as v } from "./remoteConfig.js";
function w(n) {
  const i = n.toLowerCase();
  return [
    /\b(?:do\s+not|don'?t|never|should\s+not|must\s+not|not|nahi|nahin|mat)\s+(?:share|disclose|give|tell|reveal|batao|batayein)\b/i,
    /\b(?:will\s+never|never\s+calls?|never\s+asks?|kabhi\s+nahi)\s+(?:ask|demand|call|require|maangta)\b/i,
    /\b(?:beware|caution|warning|alert|savdhaan)\s+of\s+(?:scam|fraud|phishing)\b/i
  ].some((a) => a.test(i));
}
function y(n, i) {
  const t = [], a = i || v().payload.rules, r = n.toLowerCase();
  for (const e of a) {
    const s = /* @__PURE__ */ new Set();
    for (const u of e.patterns)
      try {
        const g = new RegExp(u, e.flags || "gi"), l = n.match(g);
        if (l)
          for (const o of l) {
            if (e.id === "RULE_OTP_PIN_REQUEST") {
              const d = r.indexOf(o.toLowerCase()), f = r.substring(
                Math.max(0, d - 40),
                Math.min(r.length, d + o.length + 40)
              );
              if (w(f))
                continue;
            }
            s.add(o);
          }
      } catch {
      }
    s.size > 0 && t.push({
      id: e.id,
      name: e.name,
      description: e.description,
      evidence: Array.from(s),
      severity: e.severity,
      recommendation: e.recommendation
    });
  }
  const c = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3
  };
  t.sort((e, s) => c[e.severity] - c[s.severity]);
  const m = t.filter((e) => e.severity === "critical").length, h = t.filter((e) => e.severity === "high").length;
  return {
    matchedSignals: t,
    criticalCount: m,
    highCount: h,
    summary: t.length > 0 ? `${t.length} red flag(s) identified.` : "No deterministic scam signals identified."
  };
}
function b(n) {
  const i = y(n);
  return { matchedSignals: i.matchedSignals, summary: i.summary };
}
export {
  b as evaluateBasicRules,
  y as evaluateRules,
  w as isNegatedWarning
};
