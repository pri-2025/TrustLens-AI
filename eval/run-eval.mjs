/**
 * Rules-only evaluation harness (`npm run eval`).
 *
 * Runs the REAL production modules (src/rules.ts, src/language.ts, src/classify.ts)
 * over two sets via tsx. No built files, no patched output, no Firebase:
 *   - eval/dataset.json — the original 46 messages, used during rule development
 *   - eval/holdout.json — 30 messages written BEFORE the second rules iteration, never tuned on
 *
 * Prediction mapping (stated up front, applied identically to both sets):
 *   HIGH_RISK / SUSPICIOUS -> flagged as scam
 *   LOW_INDICATORS         -> not flagged, and only reachable with a model result
 *   CANT_TELL              -> not flagged (reported separately; it is a refusal to judge)
 *
 * The classification used here is `classifyRulesOnly`, i.e. exactly what the app shows when
 * no model produced a result.
 */

import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

import dataset from "./dataset.json" with { type: "json" };
import holdout from "./holdout.json" with { type: "json" };
import { evaluateRules } from "../src/rules.ts";
import { detectLanguage } from "../src/language.ts";
import { classifyRulesOnly } from "../src/classify.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const FLAGGING_OUTCOMES = new Set(["HIGH_RISK", "SUSPICIOUS"]);
const pct = (n, d) => (d === 0 ? "n/a" : `${((n / d) * 100).toFixed(1)}%`);
const ratio = (n, d) => (d === 0 ? "n/a" : (n / d).toFixed(3));

function evaluateSet(set) {
  const rows = set.messages.map((msg) => {
    const rules = evaluateRules(msg.text);
    const lang = detectLanguage(msg.text);
    const outcome = classifyRulesOnly(rules.matchedSignals, lang.language);
    return {
      ...msg,
      outcome,
      flagged: FLAGGING_OUTCOMES.has(outcome),
      detectedLanguage: lang.language,
      signals: rules.matchedSignals.map((s) => ({ id: s.id, severity: s.severity, evidence: s.evidence })),
      reason: rules.matchedSignals.length
        ? rules.matchedSignals.map((s) => `${s.id}(${s.severity})`).join(", ")
        : "no rule matched"
    };
  });

  const positives = rows.filter((r) => r.label === "scam");
  const negatives = rows.filter((r) => r.label === "legit");
  const tp = rows.filter((r) => r.label === "scam" && r.flagged).length;
  const fn = rows.filter((r) => r.label === "scam" && !r.flagged).length;
  const fp = rows.filter((r) => r.label === "legit" && r.flagged).length;
  const tn = rows.filter((r) => r.label === "legit" && !r.flagged).length;
  const cantTell = rows.filter((r) => r.outcome === "CANT_TELL");

  const byCategory = {};
  for (const row of rows) {
    byCategory[row.category] ??= { label: row.label, total: 0, flagged: 0, missed: 0 };
    byCategory[row.category].total++;
    if (row.flagged) byCategory[row.category].flagged++;
    if (row.label === "scam" && !row.flagged) byCategory[row.category].missed++;
  }

  const outcomeCounts = rows.reduce((acc, r) => {
    acc[r.outcome] = (acc[r.outcome] || 0) + 1;
    return acc;
  }, {});

  return {
    ...set,
    rows,
    positives: positives.length,
    negatives: negatives.length,
    tp, fn, fp, tn,
    cantTell: cantTell.length,
    cantTellScams: cantTell.filter((r) => r.label === "scam").length,
    precision: ratio(tp, tp + fp),
    recall: ratio(tp, tp + fn),
    fnr: ratio(fn, tp + fn),
    fpr: ratio(fp, fp + tn),
    accuracy: (tp + tn + fp + fn) === 0 ? "n/a" : ((tp + tn) / (tp + fp + fn + tn)).toFixed(3),
    misses: rows.filter((r) => (r.label === "scam") !== r.flagged),
    byCategory,
    outcomeCounts
  };
}

const SETS = [
  {
    key: "dataset",
    title: "Original dataset",
    note: "`eval/dataset.json` — the 46 messages used while developing stages 1-3. The second rules iteration was informed by its misses.",
    data: dataset
  },
  {
    key: "holdout",
    title: "Held-out set",
    note: "`eval/holdout.json` — 30 messages written before the second rules iteration and never used to tune them. This is the honest generalisation check.",
    data: holdout
  }
];

const results = SETS.map((s) => evaluateSet({ ...s, messages: s.data.messages }));
const lines = [];

lines.push("# TrustLens AI — Rules-Only Evaluation");
lines.push("");
lines.push(`Generated: ${new Date().toISOString()}`);
lines.push("");
lines.push("**Engine:** deterministic rules only (`src/rules.ts` + `src/language.ts` + `src/classify.ts`), " +
  "bundled rule set, no Gemini Nano and no cloud. All messages are synthetic; domains are RFC 2606 " +
  "reserved names and all numbers are fake.");
lines.push("");
lines.push("**Mapping:** `HIGH_RISK`/`SUSPICIOUS` = flagged scam; `CANT_TELL` = not flagged and reported " +
  "separately (without a model, \"no rule matched\" is not evidence of safety, so the app says so). " +
  "`LOW_INDICATORS` is only reachable when a model produced a result, so it never appears in these tables.");
lines.push("");

lines.push("## Summary");
lines.push("");
lines.push("| Set | Messages | Scam | Legit | TP | PN | FP | TN | Precision | Recall | FNR | FPR | Accuracy |");
lines.push("|---|---|---|---|---|---|---|---|---|---|---|---|---|");
for (const r of results) {
  lines.push(`| ${r.title} | ${r.rows.length} | ${r.positives} | ${r.negatives} (${pct(r.negatives, r.rows.length)}) | ${r.tp} | ${r.fn} | ${r.fp} | ${r.tn} | ${r.precision} | ${r.recall} | ${r.fnr} | ${r.fpr} | ${r.accuracy} |`);
}
lines.push("");
lines.push("`PN` = positive negatives, i.e. scams that produced no flag (false negatives).");
lines.push("");

for (const r of results) {
  lines.push(`## ${r.title}`);
  lines.push("");
  lines.push(r.note);
  lines.push("");
  lines.push("| | Flagged scam | Not flagged |");
  lines.push("|---|---|---|");
  lines.push(`| **Actual scam** (${r.positives}) | TP = ${r.tp} | FN = ${r.fn} |`);
  lines.push(`| **Actual legit** (${r.negatives}) | FP = ${r.fp} | TN = ${r.tn} |`);
  lines.push("");
  lines.push(`Precision ${r.precision} · Recall ${r.recall} · FNR ${r.fnr} · FPR ${r.fpr} · Accuracy ${r.accuracy} · CANT_TELL ${r.cantTell} (${r.cantTellScams} of them scams)`);
  lines.push("");
  lines.push("| Outcome | Count |");
  lines.push("|---|---|");
  for (const key of ["HIGH_RISK", "SUSPICIOUS", "LOW_INDICATORS", "CANT_TELL"]) {
    lines.push(`| ${key} | ${r.outcomeCounts[key] || 0} |`);
  }
  lines.push("");
  lines.push("### By category");
  lines.push("");
  lines.push("| Category | Label | Total | Flagged | Missed scams |");
  lines.push("|---|---|---|---|---|");
  for (const [cat, v] of Object.entries(r.byCategory).sort()) {
    lines.push(`| ${cat} | ${v.label} | ${v.total} | ${v.flagged} | ${v.missed} |`);
  }
  lines.push("");
  lines.push(`### Every misclassified message (${r.misses.length})`);
  lines.push("");
  if (r.misses.length === 0) {
    lines.push("None.");
    lines.push("");
  } else {
    for (const m of r.misses) {
      lines.push(`#### ${m.id} — ${m.label} classified as ${m.outcome}`);
      lines.push("");
      lines.push(`- Category: \`${m.category}\` · language: \`${m.language}\` (detected \`${m.detectedLanguage}\`)`);
      lines.push(`- Text: "${m.text}"`);
      lines.push(`- Reason: ${m.reason}`);
      lines.push("");
    }
  }
}

lines.push("## Caveats");
lines.push("");
lines.push("- Both sets are small (46 and 30 self-authored messages) and are smoke tests, not benchmarks.");
lines.push("- The holdout set was written by the same author, so blind spots can still overlap; it is independent of the rule patterns, not of the author.");
lines.push("- Rules-only numbers say nothing about Gemini Nano or the cloud path. Those are measured separately from `#/eval` in a real browser.");
lines.push("");

const reportPath = path.join(here, "RESULTS.md");
writeFileSync(reportPath, lines.join("\n"), "utf8");

for (const r of results) {
  console.log(`\n${r.title}: ${r.rows.length} messages (${r.positives} scam / ${r.negatives} legit)`);
  console.log(`  TP ${r.tp}  FN ${r.fn}  FP ${r.fp}  TN ${r.tn}`);
  console.log(`  precision ${r.precision}  recall ${r.recall}  FNR ${r.fnr}  FPR ${r.fpr}  accuracy ${r.accuracy}`);
  console.log(`  CANT_TELL ${r.cantTell}`);
}
console.log(`\nFull report written to ${path.relative(process.cwd(), reportPath)}`);
