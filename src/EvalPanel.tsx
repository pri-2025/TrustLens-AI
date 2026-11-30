import { useState } from "react";
import dataset from "../eval/dataset.json";
import {
  runDetectionPipeline,
  getCloudSessionUsage,
  resetCloudSessionUsage,
  type RiskOutcome,
  type PipelineOptions
} from "./pipeline.ts";
import { getActiveRulesState } from "./remoteConfig.ts";

/**
 * Hidden evaluation page: `#/eval`.
 *
 * Runs eval/dataset.json through the real pipeline in three configs:
 *   1. rules only        — Gemini Nano and cloud both skipped
 *   2. rules + Nano      — local-only privacy mode (zero egress by construction)
 *   3. rules + cloud — forced cloud with Nano skipped, so the cloud model itself is measured
 *      in balanced mode with ONE up-front consent that states how many redacted messages may
 *      be sent; the pipeline's own cap, App Check and cloud_enabled checks still apply per message.
 *
 * Nothing here is estimated: every number comes from a real run in your browser.
 * Gemini Nano and cloud results differ per machine, which is why they are not
 * pre-filled in eval/RESULTS.md.
 */

const FLAGGING: RiskOutcome[] = ["HIGH_RISK", "SUSPICIOUS"];

interface Row {
  id: string;
  label: string;
  category: string;
  language: string;
  text: string;
}

interface Result {
  id: string;
  label: string;
  outcome: RiskOutcome;
  flagged: boolean;
  source: string;
  cloudModel: string | null;
  durationMs: number;
  signals: string;
  error?: string;
}

type ConfigKey = "rules" | "nano" | "full";

const CONFIGS: { key: ConfigKey; title: string; blurb: string }[] = [
  { key: "rules", title: "Rules only", blurb: "deterministic rules, no AI" },
  { key: "nano", title: "Rules + Nano", blurb: "local-only, zero egress" },
  { key: "full", title: "Rules + cloud (forced cloud, skips Nano)", blurb: "forced cloud, Nano skipped, one consent" }
];

const rows = (dataset as { messages: Row[] }).messages;

function optionsFor(key: ConfigKey, consent: boolean): PipelineOptions {
  if (key === "rules") return { privacyMode: "local-only", disableOnDevice: true };
  if (key === "nano") return { privacyMode: "local-only" };
  // Forcing the cloud stage is the point of this config: with Nano in the way the cloud
  // model is only reached when the local stage produces no usable result, which is not a
  // measurement of the cloud model.
  return {
    privacyMode: "balanced",
    forceCloud: true,
    disableOnDevice: true,
    requestCloudConsent: consent ? async () => true : undefined
  };
}

function metrics(results: Result[]) {
  const scam = results.filter((r) => r.label === "scam");
  const legit = results.filter((r) => r.label === "legit");
  const tp = scam.filter((r) => r.flagged).length;
  const fn = scam.length - tp;
  const fp = legit.filter((r) => r.flagged).length;
  const tn = legit.length - fp;
  const pct = (n: number, d: number) => (d === 0 ? "n/a" : `${((n / d) * 100).toFixed(1)}%`);

  return {
    tp,
    fn,
    fp,
    tn,
    precision: pct(tp, tp + fp),
    recall: pct(tp, tp + fn),
    fnr: pct(fn, tp + fn),
    fpr: pct(fp, fp + tn),
    accuracy: pct(tp + tn, results.length)
  };
}

function toMarkdown(all: Record<string, Result[]>) {
  const out: string[] = [
    "# TrustLens AI — in-browser evaluation",
    "",
    `Generated: ${new Date().toISOString()}`,
    `Dataset: eval/dataset.json (${rows.length} synthetic messages)`,
    `Rules: v${getActiveRulesState().rulesVersion} (${getActiveRulesState().source}, ${getActiveRulesState().ruleCount} rules)`,
    ""
  ];

  for (const cfg of CONFIGS) {
    const results = all[cfg.key];
    if (!results) continue;
    const m = metrics(results);
    out.push(`## ${cfg.title} (${cfg.blurb})`, "");
    out.push("| TP | FN | FP | TN | Precision | Recall | FNR | FPR | Accuracy |");
    out.push("|---|---|---|---|---|---|---|---|---|");
    out.push(`| ${m.tp} | ${m.fn} | ${m.fp} | ${m.tn} | ${m.precision} | ${m.recall} | ${m.fnr} | ${m.fpr} | ${m.accuracy} |`);
    out.push("");
    const misses = results.filter((r) => (r.label === "scam") !== r.flagged);
    out.push(`Misclassified: ${misses.length}`);
    out.push("");
    if (misses.length) {
      out.push("| id | label | outcome | source | model | signals |");
      out.push("|---|---|---|---|---|---|");
      for (const r of misses) {
        out.push(`| ${r.id} | ${r.label} | ${r.outcome} | ${r.source} | ${r.cloudModel || "-"} | ${r.signals || "none"} |`);
      }
      out.push("");
    }
  }
  return out.join("\n");
}

function download(name: string, content: string, type: string) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

export default function EvalPanel() {
  const [results, setResults] = useState<Record<string, Result[]>>({});
  const [running, setRunning] = useState<ConfigKey | null>(null);
  const [progress, setProgress] = useState({ done: 0, total: 0, label: "" });
  const [consentGiven, setConsentGiven] = useState(false);
  const [log, setLog] = useState<string[]>([]);
  const [expanded, setExpanded] = useState<string | null>("rules");

  const rulesState = getActiveRulesState();
  const usage = getCloudSessionUsage();

  function append(line: string) {
    setLog((prev) => [...prev, line].slice(-12));
  }

  async function runConfig(key: ConfigKey) {
    if (key === "full" && !consentGiven) {
      append("Cloud run skipped: consent not given.");
      return;
    }

    setRunning(key);
    setProgress({ done: 0, total: rows.length, label: CONFIGS.find((c) => c.key === key)!.title });
    if (key === "full") resetCloudSessionUsage();

    const collected: Result[] = [];
    try {
      for (let i = 0; i < rows.length; i++) {
        const row = rows[i];
        const det = await runDetectionPipeline(row.text, optionsFor(key, consentGiven));
        const flagged = FLAGGING.includes(det.outcome);
        collected.push({
          id: row.id,
          label: row.label,
          outcome: det.outcome,
          flagged,
          source: det.inferenceSource,
          cloudModel: det.cloudModel,
          durationMs: det.durationMs,
          signals: det.signals.map((s) => s.id).join(","),
          error: det.error
        });
        setProgress({ done: i + 1, total: rows.length, label: CONFIGS.find((c) => c.key === key)!.title });
      }
      setResults((prev) => ({ ...prev, [key]: collected }));
      const m = metrics(collected);
      append(`${key}: ${collected.length} messages · P ${m.precision} · R ${m.recall} · FPR ${m.fpr}`);
    } catch (err: any) {
      append(`${key} failed: ${err?.message || String(err)}`);
    } finally {
      setRunning(null);
    }
  }

  return (
    <div style={{ maxWidth: 900, margin: "0 auto", padding: "20px 16px", fontFamily: "inherit" }}>
      <h1 style={{ fontSize: 20, fontWeight: 700, marginBottom: 4 }}>TrustLens AI — Evaluation</h1>
      <p style={{ fontSize: 12, color: "#94a3b8", marginTop: 0 }}>
        {rows.length} synthetic messages ({rows.filter((r) => r.label === "legit").length} legit) ·{" "}
        rules v{rulesState.rulesVersion} ({rulesState.source}, {rulesState.ruleCount} rules)
      </p>

      <section style={{ border: "1px solid #1e293b", borderRadius: 8, padding: 12, marginBottom: 12 }}>
        <label style={{ display: "flex", gap: 8, alignItems: "flex-start", fontSize: 12, color: "#cbd5e1" }}>
          <input
            type="checkbox"
            checked={consentGiven}
            onChange={(e) => setConsentGiven(e.target.checked)}
            style={{ marginTop: 2 }}
          />
          <span>
            Consent to cloud inference for the third config (forced cloud, Gemini Nano skipped): up to{" "}
            <strong>{Math.min(rows.length, usage.limit)}</strong> redacted messages may be sent
            (session cap {usage.limit}; PII redacted, 2000 chars max, App Check required,
            {" "}cloud_enabled = {String(rulesState.cloudEnabled)}). Names and addresses are not redacted.
          </span>
        </label>
      </section>

      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 12 }}>
        {CONFIGS.map((cfg) => (
          <button
            key={cfg.key}
            onClick={() => runConfig(cfg.key)}
            disabled={running !== null || (cfg.key === "full" && !consentGiven)}
            style={{
              padding: "8px 14px",
              borderRadius: 6,
              fontSize: 12,
              fontWeight: 600,
              cursor: running ? "not-allowed" : "pointer",
              background: results[cfg.key] ? "rgba(16,185,129,0.15)" : "#0284c7",
              color: results[cfg.key] ? "#6ee7b7" : "#fff",
              border: results[cfg.key] ? "1px solid rgba(16,185,129,0.4)" : "none",
              opacity: cfg.key === "full" && !consentGiven ? 0.5 : 1
            }}
          >
            Run {cfg.title}
          </button>
        ))}
        <button
          onClick={() => download("trustlens-eval.json", JSON.stringify({ generatedAt: new Date().toISOString(), rules: rulesState, results }, null, 2), "application/json")}
          disabled={Object.keys(results).length === 0}
          style={{ padding: "8px 14px", borderRadius: 6, fontSize: 12, background: "transparent", border: "1px solid #334155", color: "#94a3b8", cursor: "pointer" }}
        >
          Export JSON
        </button>
        <button
          onClick={() => download("trustlens-eval.md", toMarkdown(results), "text/markdown")}
          disabled={Object.keys(results).length === 0}
          style={{ padding: "8px 14px", borderRadius: 6, fontSize: 12, background: "transparent", border: "1px solid #334155", color: "#94a3b8", cursor: "pointer" }}
        >
          Export Markdown
        </button>
      </div>

      {running && (
        <div style={{ fontSize: 12, color: "#06b6d4", marginBottom: 12 }}>
          {progress.label}: {progress.done}/{progress.total} — {Math.round((progress.done / Math.max(1, progress.total)) * 100)}%
        </div>
      )}

      {CONFIGS.map((cfg) => {
        const r = results[cfg.key];
        if (!r) return null;
        const m = metrics(r);
        return (
          <section key={cfg.key} style={{ border: "1px solid #1e293b", borderRadius: 8, padding: 12, marginBottom: 10 }}>
            <div
              onClick={() => setExpanded(expanded === cfg.key ? null : cfg.key)}
              style={{ cursor: "pointer", fontSize: 13, fontWeight: 700, color: "#e2e8f0", marginBottom: 6 }}
            >
              {cfg.title} — TP {m.tp} · FN {m.fn} · FP {m.fp} · TN {m.tn} · P {m.precision} · R {m.recall} · FNR {m.fnr} · FPR {m.fpr}
            </div>
            {expanded === cfg.key && (
              <div style={{ maxHeight: 260, overflowY: "auto", fontFamily: "monospace", fontSize: 11 }}>
                {r.map((row) => {
                  const wrong = (row.label === "scam") !== row.flagged;
                  return (
                    <div key={row.id} style={{ color: wrong ? "#fda4af" : "#64748b", padding: "1px 0" }}>
                      {wrong ? "✖" : "·"} {row.id} {row.label} → {row.outcome} ({row.source}
                      {row.cloudModel ? `/${row.cloudModel}` : ""}, {row.durationMs}ms) {row.signals || "no signals"}
                      {row.error ? ` ⚠ ${row.error}` : ""}
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        );
      })}

      {log.length > 0 && (
        <pre style={{ background: "#080c16", border: "1px solid #1e293b", borderRadius: 6, padding: 10, fontSize: 11, color: "#64748b", whiteSpace: "pre-wrap" }}>
          {log.join("\n")}
        </pre>
      )}

      <p style={{ fontSize: 11, color: "#475569" }}>
        Gemini Nano and cloud numbers are machine-specific; run this in Chrome 138+ to measure them.
        Nothing on this page is estimated.
      </p>
    </div>
  );
}
