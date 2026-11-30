/**
 * Rules-only evaluation harness (`npm run eval`).
 *
 * Runs the REAL production modules (src/rules.ts, src/language.ts, src/classify.ts)
 * over eval/dataset.json via tsx. No built files, no patched output, no Firebase.
 *
 * Prediction mapping — intentionally conservative and stated up front:
 *   HIGH_RISK / SUSPICIOUS -> flagged as scam
 *   LOW_INDICATORS         -> not flagged
 *   CANT_TELL              -> not flagged (counted and reported separately; it is not
 *                             a claim of safety, so counting it as "legit" would flatter
 *                             the numbers — the CANT_TELL column is printed instead)
 */

import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

import dataset from "./dataset.json" with { type: "json" };
import { evaluateRules } from "../src/rules.ts";
import { detectLanguage } from "../src/language.ts";
import { classifyFromRules } from "../src/classify.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const FLAGGING_OUTCOMES = new Set(["HIGH_RISK", "SUSPICIOUS"]);

const rows = dataset.messages.map((msg) => {
  const rules = evaluateRules(msg.text);
  const lang = detectLanguage(msg.text);
  const outcome = classifyFromRules(rules.matchedSignals, lang.language);
  const flagged = FLAGGING_OUTCOMES.has(outcome);

  return {
    ...msg,
    outcome,
    flagged,
    detectedLanguage: lang.language,
    signals: rules.matchedSignals.map((s) => ({ id: s.id, severity: s.severity, evidence: s.evidence })),
    reason: rules.matchedSignals.length
      ? rules.matchedSignals.map((s) => `${s.id}(${s.severity})`).join(", ")
      : "no rule matched"
  };
});

const total = rows.length;
const positives = rows.filter((r) => r.label === "scam");
const negatives = rows.filter((r) => r.label === "legit");

const tp = rows.filter((r) => r.label === "scam" && r.flagged).length;
const fn = rows.filter((r) => r.label === "scam" && !r.flagged).length;
const fp = rows.filter((r) => r.label === "legit" && r.flagged).length;
const tn = rows.filter((r) => r.label === "legit" && !r.flagged).length;
const cantTell = rows.filter((r) => r.outcome === "CANT_TELL");
const cantTellScams = cantTell.filter((r) => r.label === "scam").length;

const pct = (n, d) => (d === 0 ? "n/a" : `${((n / d) * 100).toFixed(1)}%`);
const ratio = (n, d) => (d === 0 ? "n/a" : (n / d).toFixed(3));

const precision = tp + fp === 0 ? null : tp / (tp + fp);
const recall = tp + fn === 0 ? null : tp / (tp + fn);
const fnr = tp + fn === 0 ? null : fn / (tp + fn);
const fpr = fp + tn === 0 ? null : fp / (fp + tn);
const accuracy = tp + tn + fp + fn === 0 ? null : (tp + tn) / (tp + fp + fn + tn);

const byCategory = {};
for (const row of rows) {
  const key = row.category;
  byCategory[key] ??= { total: 0, flagged: 0, label: row.label, missed: 0 };
  byCategory[key].total++;
  if (row.flagged) byCategory[key].flagged++;
  if (row.label === "scam" && !row.flagged) byCategory[key].missed++;
}

const misses = rows.filter((r) => (r.label === "scam") !== r.flagged);
const outcomeCounts = rows.reduce((acc, r) => {
  acc[r.outcome] = (acc[r.outcome] || 0) + 1;
  return acc;
}, {});

const lines = [];
lines.push("# TrustLens AI — Rules-Only Evaluation");
lines.push("");
lines.push(`Generated: ${new Date().toISOString()}`);
lines.push(`Dataset: \`eval/dataset.json\` v${dataset.datasetVersion} — ${total} synthetic messages ` +
  `(${positives.length} scam / ${negatives.length} legit, ${pct(negatives.length, total)} legit).`);
lines.push("");
lines.push("**Engine:** deterministic rules only (`src/rules.ts` + `src/language.ts` + `src/classify.ts`), " +
  "bundled rule set, no Gemini Nano and no cloud. Every message is synthetic; all domains are RFC 2606 " +
  "reserved names and all numbers are fake.");
lines.push("");
lines.push("**Mapping:** `HIGH_RISK`/`SUSPICIOUS` = flagged scam; `LOW_INDICATORS` = not flagged; " +
  "`CANT_TELL` = not flagged and reported separately (it is a refusal to judge, not a clean bill of health).");
lines.push("");
lines.push("## Confusion matrix");
lines.push("");
lines.push("| | Flagged scam | Not flagged |");
lines.push("|---|---|---|");
lines.push(`| **Actual scam** (${positives.length}) | TP = ${tp} | FN = ${fn} |`);
lines.push(`| **Actual legit** (${negatives.length}) | FP = ${fp} | TN = ${tn} |`);
lines.push("");
lines.push("## Metrics");
lines.push("");
lines.push("| Metric | Value |");
lines.push("|---|---|");
lines.push(`| Precision | ${ratio(tp, tp + fp)} (${pct(tp, tp + fp)}) |`);
lines.push(`| Recall | ${ratio(tp, tp + fn)} (${pct(tp, tp + fn)}) |`);
lines.push(`| False-negative rate (missed scams) | ${ratio(fn, tp + fn)} (${pct(fn, tp + fn)}) |`);
lines.push(`| False-positive rate (legit flagged) | ${ratio(fp, fp + tn)} (${pct(fp, fp + tn)}) |`);
lines.push(`| Accuracy | ${accuracy === null ? "n/a" : accuracy.toFixed(3)} (${pct(tp + tn, total)}) |`);
lines.push(`| CANT_TELL results | ${cantTell.length} (${cantTellScams} of them were scams) |`);
lines.push("");
lines.push("## Outcome distribution");
lines.push("");
lines.push("| Outcome | Count |");
lines.push("|---|---|");
for (const key of ["HIGH_RISK", "SUSPICIOUS", "LOW_INDICATORS", "CANT_TELL"]) {
  lines.push(`| ${key} | ${outcomeCounts[key] || 0} |`);
}
lines.push("");
lines.push("## By category");
lines.push("");
lines.push("| Category | Label | Total | Flagged | Missed scams |");
lines.push("|---|---|---|---|---|");
for (const [cat, v] of Object.entries(byCategory).sort()) {
  lines.push(`| ${cat} | ${v.label} | ${v.total} | ${v.flagged} | ${v.missed} |`);
}
lines.push("");
lines.push(`## Every misclassified message (${misses.length})`);
lines.push("");
if (misses.length === 0) {
  lines.push("None.");
} else {
  for (const m of misses) {
    lines.push(`### ${m.id} — ${m.label} classified as ${m.outcome}`);
    lines.push("");
    lines.push(`- Category: \`${m.category}\` · language: \`${m.language}\` (detected \`${m.detectedLanguage}\`)`);
    lines.push(`- Text: "${m.text}"`);
    lines.push(`- Reason: ${m.reason}`);
    lines.push("");
  }
}
lines.push("## Caveats");
lines.push("");
lines.push("- 46 self-authored messages is a smoke test, not a benchmark. Numbers are not comparable to any published evaluation.");
lines.push("- The dataset was written without looking at rule patterns, but it was written by the same author, so blind spots can overlap.");
lines.push("- Rules-only numbers say nothing about Gemini Nano or the cloud path. Those are reported separately from `#/eval` in a real browser.");
lines.push("");

const reportPath = path.join(here, "RESULTS.md");
writeFileSync(reportPath, lines.join("\n"), "utf8");

console.log(lines.slice(0, 26).join("\n"));
console.log(`\nFull report written to ${path.relative(process.cwd(), reportPath)}`);
console.log(`Unflagged scams: ${fn} | Flagged legit: ${fp} | CANT_TELL: ${cantTell.length}`);
