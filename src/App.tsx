import { useState, useEffect } from "react";
import {
  checkGeminiNanoReadiness,
  triggerModelDownload,
  getLocalGenerativeModel,
  getCloudGenerativeModel,
  type NanoReadinessReport
} from "./firebase.ts";
import { evaluateBasicRules, type RuleEvaluationResult } from "./rules.ts";

interface RoutingTraceStep {
  step: string;
  detail: string;
  status: "success" | "warning" | "skipped" | "error" | "info";
}

interface AnalysisResult {
  source: string;
  aiText: string;
  durationMs: number;
  rulesResult: RuleEvaluationResult;
  trace: RoutingTraceStep[];
}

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

export default function App() {
  const [inputText, setInputText] = useState("");
  const [readiness, setReadiness] = useState<NanoReadinessReport | null>(null);
  const [isCheckingReadiness, setIsCheckingReadiness] = useState(false);
  const [isDownloading, setIsDownloading] = useState(false);

  // Analysis State
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [activeMode, setActiveMode] = useState<"LOCAL" | "CLOUD" | null>(null);
  const [analysisResult, setAnalysisResult] = useState<AnalysisResult | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Check Nano readiness on mount
  useEffect(() => {
    refreshReadiness();
  }, []);

  async function refreshReadiness() {
    setIsCheckingReadiness(true);
    try {
      const report = await checkGeminiNanoReadiness();
      setReadiness(report);
    } catch (err: any) {
      setReadiness({
        status: "unavailable",
        apiFound: null,
        message: err?.message || String(err)
      });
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

  async function handleAnalyzeLocally() {
    if (!inputText.trim()) {
      setErrorMsg("Please enter or select a message to analyze.");
      return;
    }

    setIsAnalyzing(true);
    setActiveMode("LOCAL");
    setErrorMsg(null);
    setAnalysisResult(null);

    const startTime = performance.now();
    const trace: RoutingTraceStep[] = [
      {
        step: "Input Preprocessing",
        detail: `Message received (${inputText.trim().length} characters)`,
        status: "info"
      }
    ];

    // 1. Evaluate deterministic rules
    const rules = evaluateBasicRules(inputText);
    if (rules.matchedSignals.length > 0) {
      trace.push({
        step: "Deterministic Rules",
        detail: `Matched ${rules.matchedSignals.length} red flag(s): ${rules.matchedSignals.map((s) => s.name).join(", ")}`,
        status: "warning"
      });
    } else {
      trace.push({
        step: "Deterministic Rules",
        detail: "No urgent credential or panic patterns matched.",
        status: "success"
      });
    }

    try {
      trace.push({
        step: "Gemini Nano Check",
        detail: `Checking on-device model status (reported: ${readiness?.status || "unknown"})...`,
        status: "info"
      });

      // 2. Invoke Firebase AI Logic in ONLY_ON_DEVICE mode
      const localModel = getLocalGenerativeModel();

      const prompt = `You are a privacy-first scam analysis assistant. 
Analyze this message for fraud indicators:
"""
${inputText.trim()}
"""
Answer in 2 concise sentences: 
1. Risk assessment (High Risk, Suspicious, or Low Indicators).
2. Key reason and immediate recommendation.`;

      const result = await localModel.generateContent(prompt);
      const endTime = performance.now();
      const durationMs = Math.round(endTime - startTime);

      // Extract actual inferenceSource from response
      const inferenceSource = (result.response as any)?.inferenceSource || "ON_DEVICE (Assumed)";

      trace.push({
        step: "Local On-Device Inference",
        detail: `Completed locally via Gemini Nano in ${durationMs}ms (Source: ${inferenceSource})`,
        status: "success"
      });

      trace.push({
        step: "Cloud Fallback",
        detail: "Not used. Local-only mode enforced zero cloud egress.",
        status: "skipped"
      });

      setAnalysisResult({
        source: String(inferenceSource).toUpperCase(),
        aiText: result.response.text(),
        durationMs,
        rulesResult: rules,
        trace
      });
    } catch (err: any) {
      const endTime = performance.now();
      const durationMs = Math.round(endTime - startTime);

      trace.push({
        step: "Local On-Device Inference",
        detail: `Failed: ${err?.message || String(err)}`,
        status: "error"
      });

      trace.push({
        step: "Cloud Fallback",
        detail: "Blocked. Local-only policy strictly forbids silent cloud fallback.",
        status: "skipped"
      });

      setErrorMsg(
        `On-device inference failed: ${err?.message || String(err)}. ` +
          (readiness?.status !== "available"
            ? "Gemini Nano is not ready on this browser. Try testing cloud inference or enable Chrome flags."
            : "")
      );

      setAnalysisResult({
        source: "LOCAL_FAILED",
        aiText: "",
        durationMs,
        rulesResult: rules,
        trace
      });
    } finally {
      setIsAnalyzing(false);
      setActiveMode(null);
    }
  }

  async function handleTestCloud() {
    if (!inputText.trim()) {
      setErrorMsg("Please enter or select a message to analyze.");
      return;
    }

    setIsAnalyzing(true);
    setActiveMode("CLOUD");
    setErrorMsg(null);
    setAnalysisResult(null);

    const startTime = performance.now();
    const trace: RoutingTraceStep[] = [
      {
        step: "Input Preprocessing",
        detail: `Message received (${inputText.trim().length} characters)`,
        status: "info"
      }
    ];

    // 1. Evaluate deterministic rules
    const rules = evaluateBasicRules(inputText);
    if (rules.matchedSignals.length > 0) {
      trace.push({
        step: "Deterministic Rules",
        detail: `Matched ${rules.matchedSignals.length} red flag(s): ${rules.matchedSignals.map((s) => s.name).join(", ")}`,
        status: "warning"
      });
    } else {
      trace.push({
        step: "Deterministic Rules",
        detail: "No urgent credential or panic patterns matched.",
        status: "success"
      });
    }

    trace.push({
      step: "Local Inference",
      detail: "Skipped (Cloud test explicitly selected by user).",
      status: "skipped"
    });

    // Helper: sleep for ms milliseconds
    const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

    // Model cascade: try lighter models first, fall back to heavier ones.
    // Each is tried up to maxAttempts times before moving to the next.
    const MODEL_CASCADE = ["gemini-2.0-flash-lite", "gemini-2.0-flash", "gemini-3.8-flash"];

    // Helper: retry generateContent on transient errors (5xx / timeout / demand)
    async function generateWithRetry(
      modelName: string,
      prompt: string,
      maxAttempts = 2
    ) {
      let lastErr: any;
      for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        try {
          const model = getCloudGenerativeModel(modelName);
          return await model.generateContent(prompt);
        } catch (err: any) {
          lastErr = err;
          const msg: string = err?.message || String(err);
          const isTransient =
            msg.includes("500") ||
            msg.includes("503") ||
            msg.includes("high demand") ||
            msg.includes("try again") ||
            msg.toLowerCase().includes("timeout") ||
            msg.includes("Timeout");
          if (isTransient && attempt < maxAttempts) {
            const backoff = attempt * 4000; // 4s between retries
            trace.push({
              step: `Cloud Inference (Attempt ${attempt}/${maxAttempts})`,
              detail: `Transient error on ${modelName} — retrying in ${backoff / 1000}s…`,
              status: "warning"
            });
            setAnalysisResult((prev) =>
              prev ? { ...prev, trace: [...trace] } : null
            );
            await sleep(backoff);
          } else {
            throw err;
          }
        }
      }
      throw lastErr;
    }

    // Try each model in the cascade until one succeeds
    async function generateWithCascade(prompt: string) {
      let lastErr: any;
      for (const modelName of MODEL_CASCADE) {
        try {
          trace.push({
            step: "Cloud Inference (Gemini Developer API)",
            detail: `Sending request to cloud model (${modelName})…`,
            status: "info"
          });
          setAnalysisResult((prev) =>
            prev ? { ...prev, trace: [...trace] } : null
          );
          return { result: await generateWithRetry(modelName, prompt, 2), modelName };
        } catch (err: any) {
          lastErr = err;
          const msg: string = err?.message || String(err);
          // Only cascade on transient / overload errors; hard errors (401, 404) stop immediately
          const shouldCascade =
            msg.includes("500") ||
            msg.includes("503") ||
            msg.toLowerCase().includes("timeout") ||
            msg.includes("high demand") ||
            msg.includes("try again");
          if (!shouldCascade) throw err;
          trace.push({
            step: `Model ${modelName} unavailable`,
            detail: `Cascading to next available model…`,
            status: "warning"
          });
          setAnalysisResult((prev) =>
            prev ? { ...prev, trace: [...trace] } : null
          );
        }
      }
      throw lastErr;
    }

    try {
      const prompt = `You are a privacy-first scam analysis assistant. 
Analyze this message for fraud indicators:
"""
${inputText.trim()}
"""
Answer in 2 concise sentences: 
1. Risk assessment (High Risk, Suspicious, or Low Indicators).
2. Key reason and immediate recommendation.`;

      // Try models in cascade: gemini-2.0-flash-lite → gemini-2.0-flash → gemini-3.8-flash
      const { result, modelName: usedModel } = await generateWithCascade(prompt);
      const endTime = performance.now();
      const durationMs = Math.round(endTime - startTime);

      // Extract actual inferenceSource from response
      const inferenceSource = (result.response as any)?.inferenceSource || "IN_CLOUD";

      trace.push({
        step: "Cloud Inference Complete",
        detail: `Completed via ${usedModel} in ${durationMs}ms (Source: ${inferenceSource})`,
        status: "success"
      });

      setAnalysisResult({
        source: String(inferenceSource).toUpperCase(),
        aiText: result.response.text(),
        durationMs,
        rulesResult: rules,
        trace
      });
    } catch (err: any) {
      const endTime = performance.now();
      const durationMs = Math.round(endTime - startTime);

      trace.push({
        step: "Cloud Inference",
        detail: `Failed: ${err?.message || String(err)}`,
        status: "error"
      });

      let userFriendlyError = `Cloud inference failed: ${err?.message || String(err)}`;
      if (userFriendlyError.includes("App Check token is invalid") || userFriendlyError.includes("401")) {
        userFriendlyError = `Cloud inference blocked by Firebase App Check. Your project has App Check enforcement enabled. To authorize localhost: Open browser console (F12) to copy the logged 'Firebase App Check debug token', then paste it into Firebase Console > App Check > Apps > Manage debug tokens (or switch Vertex AI enforcement to 'Monitoring' during development).`;
      }

      setErrorMsg(userFriendlyError);

      setAnalysisResult({
        source: "CLOUD_FAILED",
        aiText: "",
        durationMs,
        rulesResult: rules,
        trace
      });
    } finally {
      setIsAnalyzing(false);
      setActiveMode(null);
    }
  }

  return (
    <div style={{ maxWidth: 720, margin: "0 auto", padding: "24px 16px" }}>
      {/* Header */}
      <header style={{ marginBottom: 20, textAlign: "center" }}>
        <div style={{ display: "inline-flex", alignItems: "center", gap: 8, marginBottom: 6 }}>
          <span style={{ fontSize: 28 }}>🛡️</span>
          <h1 style={{ fontSize: 24, fontWeight: 700, letterSpacing: "-0.02em" }}>
            TrustLens AI
          </h1>
          <span
            style={{
              fontSize: 11,
              fontWeight: 600,
              background: "rgba(6,182,212,0.15)",
              color: "var(--accent-cyan)",
              padding: "2px 8px",
              borderRadius: 12,
              border: "1px solid rgba(6,182,212,0.3)"
            }}
          >
            PoC v0.1
          </span>
        </div>
        <p style={{ color: "var(--text-muted)", fontSize: 14 }}>
          Understand suspicious messages without compromising your privacy.
        </p>
      </header>

      {/* Nano Readiness Banner */}
      <section
        style={{
          background: "var(--bg-card)",
          border: "1px solid var(--border-color)",
          borderRadius: 8,
          padding: "12px 16px",
          marginBottom: 20
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <span style={{ fontSize: 13, fontWeight: 600, color: "var(--text-muted)" }}>
              Gemini Nano (On-Device):
            </span>
            <span
              style={{
                fontSize: 12,
                fontWeight: 600,
                padding: "2px 8px",
                borderRadius: 4,
                textTransform: "uppercase",
                background:
                  readiness?.status === "available"
                    ? "rgba(16,185,129,0.2)"
                    : readiness?.status === "downloadable" || readiness?.status === "downloading"
                    ? "rgba(245,158,11,0.2)"
                    : "rgba(244,63,94,0.2)",
                color:
                  readiness?.status === "available"
                    ? "var(--accent-emerald)"
                    : readiness?.status === "downloadable" || readiness?.status === "downloading"
                    ? "var(--accent-amber)"
                    : "var(--accent-rose)"
              }}
            >
              {isCheckingReadiness ? "Checking..." : readiness?.status || "Unknown"}
            </span>
          </div>
          <button
            onClick={refreshReadiness}
            disabled={isCheckingReadiness}
            style={{
              background: "transparent",
              border: "none",
              color: "var(--accent-cyan)",
              fontSize: 12,
              textDecoration: "underline"
            }}
          >
            Re-check
          </button>
        </div>
        <p style={{ fontSize: 12, color: "var(--text-muted)", margin: 0 }}>
          {readiness?.message}
        </p>
        {readiness?.status === "downloadable" && (
          <div style={{ marginTop: 8 }}>
            <button
              onClick={handleTriggerDownload}
              disabled={isDownloading}
              style={{
                background: "var(--accent-amber)",
                color: "#000",
                fontWeight: 600,
                fontSize: 12,
                padding: "4px 12px",
                borderRadius: 4,
                border: "none"
              }}
            >
              {isDownloading ? "Triggering..." : "Download Gemini Nano Model"}
            </button>
          </div>
        )}
      </section>

      {/* Input Message Area */}
      <section style={{ marginBottom: 20 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
          <label htmlFor="scan-input" style={{ fontSize: 13, fontWeight: 600, color: "var(--text-muted)" }}>
            Suspicious message text:
          </label>
          <span style={{ fontSize: 12, color: "var(--text-muted)" }}>
            {inputText.length} characters
          </span>
        </div>
        <textarea
          id="scan-input"
          value={inputText}
          onChange={(e) => setInputText(e.target.value)}
          placeholder="Paste an SMS, WhatsApp alert, or email text here..."
          rows={4}
          style={{
            width: "100%",
            background: "var(--bg-card)",
            border: "1px solid var(--border-color)",
            borderRadius: 8,
            color: "var(--text-main)",
            padding: "12px",
            fontSize: 14,
            resize: "vertical"
          }}
        />

        {/* Quick sample pills */}
        <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginTop: 8 }}>
          <span style={{ fontSize: 12, color: "var(--text-muted)", alignSelf: "center" }}>
            Presets:
          </span>
          {SAMPLE_MESSAGES.map((sample, idx) => (
            <button
              key={idx}
              onClick={() => setInputText(sample.text)}
              style={{
                background: "var(--bg-card-subtle)",
                border: "1px solid var(--border-color)",
                color: "var(--text-main)",
                fontSize: 12,
                padding: "4px 10px",
                borderRadius: 16
              }}
            >
              {sample.label}
            </button>
          ))}
        </div>
      </section>

      {/* Action Buttons */}
      <section style={{ display: "flex", gap: 12, marginBottom: 24 }}>
        <button
          onClick={handleAnalyzeLocally}
          disabled={isAnalyzing}
          style={{
            flex: 1,
            background: "linear-gradient(135deg, #059669, #10b981)",
            color: "#fff",
            fontWeight: 600,
            fontSize: 14,
            padding: "12px 16px",
            borderRadius: 8,
            border: "none",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            gap: 8,
            boxShadow: "0 2px 8px rgba(16,185,129,0.25)",
            opacity: isAnalyzing && activeMode !== "LOCAL" ? 0.6 : 1
          }}
        >
          <span>🔒</span>
          {isAnalyzing && activeMode === "LOCAL" ? "Analyzing on-device..." : "Analyze Locally (Nano)"}
        </button>

        <button
          onClick={handleTestCloud}
          disabled={isAnalyzing}
          style={{
            flex: 1,
            background: "linear-gradient(135deg, #2563eb, #3b82f6)",
            color: "#fff",
            fontWeight: 600,
            fontSize: 14,
            padding: "12px 16px",
            borderRadius: 8,
            border: "none",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            gap: 8,
            boxShadow: "0 2px 8px rgba(59,130,246,0.25)",
            opacity: isAnalyzing && activeMode !== "CLOUD" ? 0.6 : 1
          }}
        >
          <span>☁️</span>
          {isAnalyzing && activeMode === "CLOUD" ? "Calling Cloud Gemini..." : "Test Cloud Inference"}
        </button>
      </section>

      {/* Error alert */}
      {errorMsg && (
        <div
          style={{
            background: "rgba(244,63,94,0.15)",
            border: "1px solid rgba(244,63,94,0.4)",
            color: "#fda4af",
            padding: "12px 16px",
            borderRadius: 8,
            fontSize: 13,
            marginBottom: 20
          }}
        >
          ⚠️ {errorMsg}
        </div>
      )}

      {/* Analysis Result Section */}
      {analysisResult && (
        <section
          style={{
            background: "var(--bg-card)",
            border: "1px solid var(--border-color)",
            borderRadius: 8,
            padding: 16,
            marginBottom: 20
          }}
        >
          {/* Inference Header */}
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              borderBottom: "1px solid var(--border-color)",
              paddingBottom: 10,
              marginBottom: 14
            }}
          >
            <div>
              <span style={{ fontSize: 12, color: "var(--text-muted)", display: "block" }}>
                INFERENCE SOURCE:
              </span>
              <span
                style={{
                  fontSize: 15,
                  fontWeight: 700,
                  color:
                    analysisResult.source.includes("ON_DEVICE")
                      ? "var(--accent-emerald)"
                      : analysisResult.source.includes("CLOUD")
                      ? "var(--accent-blue)"
                      : "var(--accent-rose)"
                }}
              >
                {analysisResult.source}
              </span>
            </div>
            <span style={{ fontSize: 12, color: "var(--text-muted)" }}>
              Latency: {analysisResult.durationMs}ms
            </span>
          </div>

          {/* Deterministic Rules Output */}
          <div style={{ marginBottom: 16 }}>
            <h3 style={{ fontSize: 13, fontWeight: 600, color: "var(--text-muted)", marginBottom: 6 }}>
              DETERMINISTIC SIGNALS (STEP 5):
            </h3>
            {analysisResult.rulesResult.matchedSignals.length > 0 ? (
              <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                {analysisResult.rulesResult.matchedSignals.map((signal) => (
                  <div
                    key={signal.id}
                    style={{
                      background: "rgba(245,158,11,0.1)",
                      border: "1px solid rgba(245,158,11,0.3)",
                      borderRadius: 6,
                      padding: "8px 12px"
                    }}
                  >
                    <div style={{ fontWeight: 600, fontSize: 13, color: "var(--accent-amber)" }}>
                      ⚠️ {signal.name}
                    </div>
                    <div style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 2 }}>
                      {signal.description}
                    </div>
                    <div style={{ fontSize: 11, color: "var(--accent-cyan)", marginTop: 4 }}>
                      Evidence: {signal.evidence.join(" | ")}
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div
                style={{
                  background: "rgba(16,185,129,0.1)",
                  border: "1px solid rgba(16,185,129,0.2)",
                  color: "var(--accent-emerald)",
                  padding: "6px 12px",
                  borderRadius: 6,
                  fontSize: 12
                }}
              >
                ✅ No basic OTP/Urgency patterns detected.
              </div>
            )}
          </div>

          {/* AI Response Output */}
          {analysisResult.aiText && (
            <div style={{ marginBottom: 16 }}>
              <h3 style={{ fontSize: 13, fontWeight: 600, color: "var(--text-muted)", marginBottom: 6 }}>
                AI MODEL EVALUATION:
              </h3>
              <div
                style={{
                  background: "var(--bg-card-subtle)",
                  borderRadius: 6,
                  padding: "10px 14px",
                  fontSize: 13,
                  lineHeight: 1.6,
                  whiteSpace: "pre-wrap",
                  borderLeft: "3px solid var(--accent-cyan)"
                }}
              >
                {analysisResult.aiText}
              </div>
            </div>
          )}

          {/* Routing Trace */}
          <div>
            <h3 style={{ fontSize: 13, fontWeight: 600, color: "var(--text-muted)", marginBottom: 8 }}>
              DYNAMIC ROUTING TRACE:
            </h3>
            <div
              style={{
                fontFamily: "monospace",
                fontSize: 12,
                background: "#080c16",
                padding: "12px 14px",
                borderRadius: 6,
                border: "1px solid var(--border-color)"
              }}
            >
              {analysisResult.trace.map((item, idx) => (
                <div key={idx} style={{ display: "flex", gap: 8, marginBottom: 4 }}>
                  <span
                    style={{
                      color:
                        item.status === "success"
                          ? "var(--accent-emerald)"
                          : item.status === "warning"
                          ? "var(--accent-amber)"
                          : item.status === "error"
                          ? "var(--accent-rose)"
                          : "var(--text-muted)"
                    }}
                  >
                    {item.status === "success"
                      ? "●"
                      : item.status === "warning"
                      ? "▲"
                      : item.status === "error"
                      ? "✖"
                      : "○"}
                  </span>
                  <span style={{ fontWeight: 600, color: "#cbd5e1", minWidth: 160 }}>
                    {item.step}:
                  </span>
                  <span style={{ color: "var(--text-muted)" }}>{item.detail}</span>
                </div>
              ))}
            </div>
          </div>
        </section>
      )}

      {/* Footer / Privacy Guarantee */}
      <footer
        style={{
          textAlign: "center",
          fontSize: 11,
          color: "var(--text-muted)",
          borderTop: "1px solid var(--border-color)",
          paddingTop: 12
        }}
      >
        🔒 Privacy Guarantee: Local scans execute strictly via on-device Gemini Nano. No text leaves your browser without explicit consent.
      </footer>
    </div>
  );
}
