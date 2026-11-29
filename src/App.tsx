import { useState, useEffect, useCallback } from "react";
import {
  checkGeminiNanoReadiness,
  triggerModelDownload,
  type NanoReadinessReport
} from "./firebase.ts";
import {
  runDetectionPipeline,
  type DetectionResult,
  type PrivacyMode,
  type RiskOutcome
} from "./pipeline.ts";

// ---------------------------------------------------------------------------
// Sample messages
// ---------------------------------------------------------------------------

const SAMPLE_MESSAGES = [
  {
    label: "🚨 OTP Trap (High Risk)",
    text: "Dear customer, your SBI NetBanking profile is locked. Please share the 6-digit OTP received on your mobile to verify your identity and unfreeze account immediately."
  },
  {
    label: "⚡ Urgent Threat (Electricity Cut)",
    text: "URGENT NOTICE: Your electricity connection will be disconnected tonight at 9:30 PM due to unpaid bill. Update KYC immediately or call officer at 9876543210."
  },
  {
    label: "✅ Benign Message",
    text: "Hey! Let's meet tomorrow at 4 PM for coffee at Starbucks near the metro station. Let me know if that works for you."
  }
];

// ---------------------------------------------------------------------------
// Colour helpers
// ---------------------------------------------------------------------------

const OUTCOME_STYLES: Record<
  RiskOutcome,
  { bg: string; border: string; text: string; badge: string }
> = {
  HIGH_RISK: {
    bg: "rgba(244,63,94,0.12)",
    border: "rgba(244,63,94,0.5)",
    text: "#fda4af",
    badge: "#f43f5e"
  },
  SUSPICIOUS: {
    bg: "rgba(245,158,11,0.12)",
    border: "rgba(245,158,11,0.5)",
    text: "#fcd34d",
    badge: "#f59e0b"
  },
  LOW_INDICATORS: {
    bg: "rgba(16,185,129,0.12)",
    border: "rgba(16,185,129,0.4)",
    text: "#6ee7b7",
    badge: "#10b981"
  },
  CANT_TELL: {
    bg: "rgba(100,116,139,0.12)",
    border: "rgba(100,116,139,0.4)",
    text: "#94a3b8",
    badge: "#64748b"
  }
};

const SEVERITY_COLOR: Record<string, string> = {
  critical: "#f43f5e",
  high: "#f59e0b",
  medium: "#06b6d4",
  low: "#64748b"
};

function statusIcon(status: string) {
  if (status === "success")  return "●";
  if (status === "warning")  return "▲";
  if (status === "error")    return "✖";
  if (status === "skipped")  return "○";
  return "○";
}
function statusColor(status: string) {
  if (status === "success")  return "var(--accent-emerald, #10b981)";
  if (status === "warning")  return "var(--accent-amber, #f59e0b)";
  if (status === "error")    return "var(--accent-rose, #f43f5e)";
  if (status === "skipped")  return "var(--text-muted, #64748b)";
  return "var(--text-muted, #64748b)";
}

// ---------------------------------------------------------------------------
// App
// ---------------------------------------------------------------------------

export default function App() {
  const [inputText, setInputText]     = useState("");
  const [privacyMode, setPrivacyMode] = useState<PrivacyMode>("local-only");
  const [readiness, setReadiness]     = useState<NanoReadinessReport | null>(null);
  const [isCheckingReadiness, setIsCheckingReadiness] = useState(false);
  const [isDownloading, setIsDownloading] = useState(false);

  // Analysis state
  const [isAnalyzing, setIsAnalyzing]           = useState(false);
  const [result, setResult]                     = useState<DetectionResult | null>(null);
  const [errorMsg, setErrorMsg]                 = useState<string | null>(null);
  const [consentPending, setConsentPending]     = useState(false);
  const [consentResolve, setConsentResolve]     = useState<((v: boolean) => void) | null>(null);

  useEffect(() => { refreshReadiness(); }, []);

  async function refreshReadiness() {
    setIsCheckingReadiness(true);
    try {
      setReadiness(await checkGeminiNanoReadiness());
    } catch (err: any) {
      setReadiness({ status: "unavailable", apiFound: null, message: err?.message || String(err) });
    } finally {
      setIsCheckingReadiness(false);
    }
  }

  async function handleTriggerDownload() {
    setIsDownloading(true);
    try {
      const msg = await triggerModelDownload();
      alert(`Download trigger sent: ${msg}`);
      await refreshReadiness();
    } catch (err: any) {
      alert(`Model download error: ${err.message || String(err)}`);
    } finally {
      setIsDownloading(false);
    }
  }

  // Consent gate: show an in-UI prompt; resolve when user clicks Yes/No
  const requestCloudConsent = useCallback((): Promise<boolean> => {
    return new Promise((resolve) => {
      setConsentPending(true);
      setConsentResolve(() => (v: boolean) => {
        setConsentPending(false);
        setConsentResolve(null);
        resolve(v);
      });
    });
  }, []);

  async function runPipeline(opts: { forceCloud?: boolean } = {}) {
    if (!inputText.trim()) {
      setErrorMsg("Please enter or select a message to analyse.");
      return;
    }
    setIsAnalyzing(true);
    setResult(null);
    setErrorMsg(null);

    try {
      const detResult = await runDetectionPipeline(inputText, {
        privacyMode,
        requestCloudConsent: privacyMode === "balanced" ? requestCloudConsent : undefined,
        forceCloud: opts.forceCloud ?? false
      });
      setResult(detResult);
      if (detResult.error) setErrorMsg(detResult.error);
    } catch (err: any) {
      setErrorMsg(err?.message || String(err));
    } finally {
      setIsAnalyzing(false);
    }
  }

  // ---------------------------------------------------------------------------
  // Readiness banner
  // ---------------------------------------------------------------------------

  const nanoColor =
    readiness?.status === "available"   ? "#10b981" :
    readiness?.status === "downloadable"? "#f59e0b" :
    readiness?.status === "downloading" ? "#06b6d4" :
    "#f43f5e";

  // ---------------------------------------------------------------------------
  // Render
  // ---------------------------------------------------------------------------

  return (
    <div style={{ maxWidth: 740, margin: "0 auto", padding: "24px 16px", fontFamily: "inherit" }}>
      {/* Header */}
      <header style={{ textAlign: "center", marginBottom: 24 }}>
        <div style={{ display: "inline-flex", alignItems: "center", gap: 8, marginBottom: 6 }}>
          <span style={{ fontSize: 28 }}>🛡️</span>
          <h1 style={{ fontSize: 24, fontWeight: 700, letterSpacing: "-0.02em" }}>
            TrustLens AI
          </h1>
          <span style={{
            fontSize: 11, fontWeight: 600,
            background: "rgba(6,182,212,0.15)", color: "#06b6d4",
            padding: "2px 8px", borderRadius: 12, border: "1px solid rgba(6,182,212,0.3)"
          }}>
            PoC v0.2
          </span>
        </div>
        <p style={{ color: "#64748b", fontSize: 14 }}>
          Understand suspicious messages without compromising your privacy.
        </p>
      </header>

      {/* Gemini Nano status */}
      <section style={{
        background: "rgba(15,23,42,0.6)", border: "1px solid #1e293b",
        borderRadius: 8, padding: "12px 16px", marginBottom: 20,
        display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12
      }}>
        <div>
          <span style={{ fontSize: 12, color: "#64748b" }}>Gemini Nano (On-Device):</span>{" "}
          <span style={{ fontWeight: 600, color: nanoColor }}>
            {readiness ? readiness.status.toUpperCase() : "CHECKING…"}
          </span>
          {readiness && (
            <p style={{ fontSize: 12, color: "#64748b", margin: "2px 0 0" }}>
              {readiness.message}
            </p>
          )}
        </div>
        <div style={{ display: "flex", gap: 8, flexShrink: 0 }}>
          {readiness?.status === "downloadable" && (
            <button
              onClick={handleTriggerDownload}
              disabled={isDownloading}
              style={{ fontSize: 11, padding: "4px 10px", borderRadius: 6,
                background: "rgba(245,158,11,0.15)", border: "1px solid rgba(245,158,11,0.4)",
                color: "#fcd34d", cursor: "pointer" }}
            >
              {isDownloading ? "Triggering…" : "⬇ Download Model"}
            </button>
          )}
          <button
            onClick={refreshReadiness}
            disabled={isCheckingReadiness}
            style={{ fontSize: 11, padding: "4px 10px", borderRadius: 6,
              background: "transparent", border: "1px solid #334155",
              color: "#64748b", cursor: "pointer" }}
          >
            {isCheckingReadiness ? "…" : "Re-check"}
          </button>
        </div>
      </section>

      {/* Privacy mode selector */}
      <section style={{ marginBottom: 20 }}>
        <div style={{ fontSize: 12, color: "#64748b", marginBottom: 8, fontWeight: 600 }}>
          PRIVACY MODE:
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          {(["local-only", "balanced", "cloud-assisted"] as PrivacyMode[]).map((mode) => {
            const labels: Record<PrivacyMode, string> = {
              "local-only":      "🔒 Local-Only (Nano)",
              "balanced":        "⚖️ Balanced",
              "cloud-assisted":  "☁️ Cloud-Assisted"
            };
            const active = privacyMode === mode;
            return (
              <button
                key={mode}
                onClick={() => setPrivacyMode(mode)}
                style={{
                  fontSize: 12, fontWeight: active ? 700 : 400,
                  padding: "5px 14px", borderRadius: 20,
                  background: active ? "rgba(6,182,212,0.2)" : "transparent",
                  border: active ? "1px solid rgba(6,182,212,0.6)" : "1px solid #1e293b",
                  color: active ? "#06b6d4" : "#64748b", cursor: "pointer"
                }}
              >
                {labels[mode]}
              </button>
            );
          })}
        </div>
        <div style={{ fontSize: 11, color: "#475569", marginTop: 6 }}>
          {privacyMode === "local-only"     && "Rules + Gemini Nano only. No data leaves your device."}
          {privacyMode === "balanced"       && "Local first; cloud only after your explicit consent. PII is redacted before any cloud call."}
          {privacyMode === "cloud-assisted" && "Skips Nano and goes straight to cloud Gemini (after consent). PII always redacted."}
        </div>
      </section>

      {/* Input */}
      <section style={{ marginBottom: 16 }}>
        <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 6 }}>
          <label style={{ fontSize: 13, color: "#94a3b8", fontWeight: 600 }}>
            Suspicious message text:
          </label>
          <span style={{ fontSize: 12, color: "#475569" }}>{inputText.length} characters</span>
        </div>
        <textarea
          value={inputText}
          onChange={(e) => setInputText(e.target.value)}
          placeholder="Paste or type a suspicious message…"
          rows={4}
          style={{
            width: "100%", boxSizing: "border-box",
            background: "#0f172a", border: "1px solid #1e293b",
            borderRadius: 8, padding: "12px 14px",
            color: "#e2e8f0", fontSize: 14, lineHeight: 1.6,
            resize: "vertical", outline: "none"
          }}
        />
        <div style={{ marginTop: 8, display: "flex", gap: 8, flexWrap: "wrap" }}>
          <span style={{ fontSize: 12, color: "#475569", alignSelf: "center" }}>Presets:</span>
          {SAMPLE_MESSAGES.map((s) => (
            <button
              key={s.label}
              onClick={() => setInputText(s.text)}
              style={{
                fontSize: 11, padding: "3px 10px", borderRadius: 20,
                background: "rgba(30,41,59,0.8)", border: "1px solid #334155",
                color: "#94a3b8", cursor: "pointer"
              }}
            >
              {s.label}
            </button>
          ))}
        </div>
      </section>

      {/* Action buttons */}
      <section style={{ display: "flex", gap: 12, marginBottom: 20 }}>
        <button
          onClick={() => runPipeline({ forceCloud: false })}
          disabled={isAnalyzing}
          style={{
            flex: 1, padding: "12px 0", borderRadius: 8, fontWeight: 700, fontSize: 14,
            background: isAnalyzing ? "rgba(16,185,129,0.4)" : "rgba(16,185,129,0.85)",
            border: "none", color: "#fff", cursor: isAnalyzing ? "not-allowed" : "pointer"
          }}
        >
          {isAnalyzing && privacyMode === "local-only"  ? "Analysing…" : "🔒 Analyse Message"}
        </button>
        <button
          onClick={() => runPipeline({ forceCloud: true })}
          disabled={isAnalyzing}
          style={{
            flex: 1, padding: "12px 0", borderRadius: 8, fontWeight: 700, fontSize: 14,
            background: isAnalyzing ? "rgba(59,130,246,0.4)" : "rgba(59,130,246,0.85)",
            border: "none", color: "#fff", cursor: isAnalyzing ? "not-allowed" : "pointer"
          }}
        >
          ☁️ Test Cloud Inference
        </button>
      </section>

      {/* Cloud consent dialog */}
      {consentPending && (
        <div style={{
          background: "rgba(15,23,42,0.95)", border: "1px solid rgba(6,182,212,0.4)",
          borderRadius: 10, padding: 20, marginBottom: 20
        }}>
          <div style={{ fontWeight: 700, color: "#e2e8f0", marginBottom: 8 }}>
            ☁️ Cloud inference requested
          </div>
          <p style={{ fontSize: 13, color: "#94a3b8", marginBottom: 16 }}>
            On-device analysis was inconclusive. Sending to Gemini in the cloud would improve accuracy.{" "}
            <strong>All PII will be redacted before the message leaves your device.</strong>{" "}
            Do you consent?
          </p>
          <div style={{ display: "flex", gap: 10 }}>
            <button
              onClick={() => consentResolve?.(true)}
              style={{ padding: "8px 20px", borderRadius: 6, fontWeight: 700,
                background: "rgba(6,182,212,0.2)", border: "1px solid rgba(6,182,212,0.5)",
                color: "#06b6d4", cursor: "pointer" }}
            >
              Yes, send (redacted)
            </button>
            <button
              onClick={() => consentResolve?.(false)}
              style={{ padding: "8px 20px", borderRadius: 6,
                background: "transparent", border: "1px solid #334155",
                color: "#64748b", cursor: "pointer" }}
            >
              No, local result only
            </button>
          </div>
        </div>
      )}

      {/* Error banner */}
      {errorMsg && (
        <div style={{
          background: "rgba(244,63,94,0.12)", border: "1px solid rgba(244,63,94,0.4)",
          color: "#fda4af", padding: "10px 14px", borderRadius: 8,
          fontSize: 13, marginBottom: 16
        }}>
          ⚠️ {errorMsg}
        </div>
      )}

      {/* Results */}
      {result && (
        <section style={{
          background: "rgba(15,23,42,0.6)", border: "1px solid #1e293b",
          borderRadius: 10, padding: 18, marginBottom: 20
        }}>
          {/* Outcome header */}
          <div style={{
            background: OUTCOME_STYLES[result.outcome].bg,
            border: `1px solid ${OUTCOME_STYLES[result.outcome].border}`,
            borderRadius: 8, padding: "14px 18px", marginBottom: 18,
            display: "flex", justifyContent: "space-between", alignItems: "center"
          }}>
            <div>
              <div style={{ fontSize: 20, fontWeight: 800, color: OUTCOME_STYLES[result.outcome].text }}>
                {result.outcomeLabel}
              </div>
              <div style={{ fontSize: 12, color: "#64748b", marginTop: 2 }}>
                Source: {result.inferenceSource} &nbsp;·&nbsp; {result.durationMs} ms
                {result.piiRedacted && " · PII redacted before cloud call"}
              </div>
            </div>
            {result.piiDetected.length > 0 && (
              <div style={{
                fontSize: 11, background: "rgba(245,158,11,0.15)",
                border: "1px solid rgba(245,158,11,0.3)",
                color: "#fcd34d", borderRadius: 6, padding: "4px 10px"
              }}>
                🔍 PII: {result.piiDetected.join(", ")}
              </div>
            )}
          </div>

          {/* AI Summary */}
          {result.aiSummary && (
            <div style={{ marginBottom: 18 }}>
              <div style={{ fontSize: 12, fontWeight: 600, color: "#64748b", marginBottom: 6 }}>
                AI ANALYSIS:
              </div>
              <div style={{
                background: "rgba(6,182,212,0.07)", borderLeft: "3px solid #06b6d4",
                borderRadius: 6, padding: "10px 14px",
                fontSize: 13, lineHeight: 1.65, color: "#cbd5e1"
              }}>
                {result.aiSummary}
              </div>
            </div>
          )}

          {/* Detected signals */}
          {result.signals.length > 0 && (
            <div style={{ marginBottom: 18 }}>
              <div style={{ fontSize: 12, fontWeight: 600, color: "#64748b", marginBottom: 8 }}>
                DETECTED SIGNALS ({result.signals.length}):
              </div>
              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                {result.signals.map((sig) => (
                  <div
                    key={sig.id}
                    style={{
                      background: "rgba(15,23,42,0.8)",
                      border: `1px solid ${SEVERITY_COLOR[sig.severity]}40`,
                      borderLeft: `3px solid ${SEVERITY_COLOR[sig.severity]}`,
                      borderRadius: 6, padding: "10px 14px"
                    }}
                  >
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
                      <span style={{ fontWeight: 700, fontSize: 13, color: SEVERITY_COLOR[sig.severity] }}>
                        {sig.name}
                      </span>
                      <span style={{
                        fontSize: 10, fontWeight: 700, textTransform: "uppercase",
                        background: `${SEVERITY_COLOR[sig.severity]}20`,
                        color: SEVERITY_COLOR[sig.severity],
                        padding: "1px 7px", borderRadius: 10
                      }}>
                        {sig.severity}
                      </span>
                    </div>
                    <div style={{ fontSize: 12, color: "#94a3b8", marginBottom: 6 }}>
                      {sig.description}
                    </div>
                    <div style={{ fontSize: 11, color: "#06b6d4" }}>
                      Evidence: {sig.evidence.slice(0, 3).join(" | ")}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* No signals detected */}
          {result.signals.length === 0 && (
            <div style={{
              background: "rgba(16,185,129,0.1)", border: "1px solid rgba(16,185,129,0.25)",
              color: "#6ee7b7", padding: "8px 14px", borderRadius: 6,
              fontSize: 12, marginBottom: 18
            }}>
              ✅ No deterministic scam signals detected.
            </div>
          )}

          {/* Recommendations */}
          {result.recommendations.length > 0 && (
            <div style={{ marginBottom: 18 }}>
              <div style={{ fontSize: 12, fontWeight: 600, color: "#64748b", marginBottom: 8 }}>
                RECOMMENDED ACTIONS:
              </div>
              <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                {result.recommendations.map((rec, i) => (
                  <div key={i} style={{ display: "flex", gap: 8, fontSize: 13, color: "#cbd5e1" }}>
                    <span style={{ color: "#06b6d4", fontWeight: 700, flexShrink: 0 }}>→</span>
                    <span>{rec}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Routing trace */}
          <div>
            <div style={{ fontSize: 12, fontWeight: 600, color: "#64748b", marginBottom: 8 }}>
              DYNAMIC ROUTING TRACE:
            </div>
            <div style={{
              fontFamily: "monospace", fontSize: 11.5,
              background: "#080c16", padding: "12px 14px",
              borderRadius: 6, border: "1px solid #1e293b"
            }}>
              {result.trace.map((item, idx) => (
                <div key={idx} style={{ display: "flex", gap: 8, marginBottom: 4 }}>
                  <span style={{ color: statusColor(item.status), flexShrink: 0 }}>
                    {statusIcon(item.status)}
                  </span>
                  <span style={{ fontWeight: 700, color: "#cbd5e1", minWidth: 180, flexShrink: 0 }}>
                    {item.step}:
                  </span>
                  <span style={{ color: "#64748b" }}>{item.detail}</span>
                </div>
              ))}
            </div>
          </div>
        </section>
      )}

      {/* Footer */}
      <footer style={{
        textAlign: "center", fontSize: 11, color: "#475569",
        borderTop: "1px solid #1e293b", paddingTop: 12
      }}>
        🔒 Privacy Guarantee: Local-only mode executes strictly via on-device Gemini Nano. PII is redacted before any cloud call.
        No message text is stored or used for training.
      </footer>
    </div>
  );
}
