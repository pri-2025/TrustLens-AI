# TrustLens AI — Phase 0 Technical Verification & Architecture Notes

**Document Status:** Complete & Verified  
**Date:** November 2026  
**Hackathon Target:** #BuildHybridAI 2026 (Firebase AI Logic Hybrid Inference)  
**Remaining Time:** ~30 Hours  

---

## 1. Verified Technical Findings

### 1.1 Firebase JavaScript SDK & AI Logic
- **Package:** `firebase` (which pulls in `@firebase/ai` under the hood).
- **Minimum Version:** `v12.5.0` (Hybrid on-device web support was introduced in Firebase JS SDK v12.5.0).
- **Recommended Installation:** `npm install firebase@latest` (or `^12.5.0`).
- **Official Documentation:**
  - Hybrid Inference: [firebase.google.com/docs/ai-logic/hybrid](https://firebase.google.com/docs/ai-logic/hybrid)
  - Web Get Started: [firebase.google.com/docs/ai-logic/hybrid/web/get-started](https://firebase.google.com/docs/ai-logic/hybrid/web/get-started)
  - Chrome Built-in AI Guide: [developer.chrome.com/docs/ai/firebase-ai-logic](https://developer.chrome.com/docs/ai/firebase-ai-logic)
  - Production Checklist: [firebase.google.com/docs/ai-logic/production-checklist](https://firebase.google.com/docs/ai-logic/production-checklist)

### 1.2 Exact Imports & Initialization Code (Gemini Developer API)
```typescript
import { initializeApp } from "firebase/app";
import { 
  getAI, 
  GoogleAIBackend, 
  getGenerativeModel, 
  InferenceMode 
} from "firebase/ai";

// Standard Firebase web configuration
const firebaseConfig = {
  apiKey: import.meta.env.VITE_FIREBASE_API_KEY,
  authDomain: import.meta.env.VITE_FIREBASE_AUTH_DOMAIN,
  projectId: import.meta.env.VITE_FIREBASE_PROJECT_ID,
  storageBucket: import.meta.env.VITE_FIREBASE_STORAGE_BUCKET,
  messagingSenderId: import.meta.env.VITE_FIREBASE_MESSAGING_SENDER_ID,
  appId: import.meta.env.VITE_FIREBASE_APP_ID
};

const app = initializeApp(firebaseConfig);

// Initialize AI Logic with Gemini Developer API backend
const ai = getAI(app, { backend: new GoogleAIBackend() });

// Create Generative Model with hybrid inference mode
const model = getGenerativeModel(ai, {
  model: "gemini-1.5-flash", // Cloud fallback target
  mode: "prefer_on_device"   // or InferenceMode.PREFER_ON_DEVICE
});
```

### 1.3 Hybrid Inference Modes
Firebase AI Logic supports 4 inference modes:
1. `prefer_on_device` (`InferenceMode.PREFER_ON_DEVICE`): Attempts local on-device inference (Gemini Nano) first. If unsupported, offline, or unavailable, automatically routes to cloud Gemini.
2. `only_on_device` (`InferenceMode.ONLY_ON_DEVICE`): Forces execution strictly on local hardware. Throws an exception if the local model is missing or unsupported. Zero data leaves the client.
3. `prefer_in_cloud` (`InferenceMode.PREFER_IN_CLOUD`): Uses cloud Gemini first; falls back to on-device if offline or cloud unavailable.
4. `only_in_cloud` (`InferenceMode.ONLY_IN_CLOUD`): Restricts execution strictly to the cloud backend.

### 1.4 Detecting On-Device Gemini Nano Readiness
1. **At SDK Level:** The Firebase AI Logic SDK handles internal detection automatically when executing in `prefer_on_device`.
2. **At Browser API Level (Direct Pre-Flight Check):** Chrome provides the W3C Prompt API:
   ```typescript
   // Availability check
   const availability = await (window as any).LanguageModel?.availability?.();
   // Returns: "available" | "downloadable" | "downloading" | "unavailable"
   ```
3. **Application State Mapping:**
   - `"available"`: Model is cached on disk and ready for immediate sub-second local inference.
   - `"downloadable"`: Hardware meets requirements, but model weights (~1.5GB-3GB) must be downloaded.
   - `"downloading"`: Model download is currently in progress.
   - `"unavailable"` / `undefined`: Device hardware, browser version, or flags do not support on-device Gemini Nano.

### 1.5 Model Download & Initialization Behavior
- When calling `model.generateContent()` with `prefer_on_device` on a machine where the model is `"downloadable"`, Chrome triggers a background download.
- **Latency Impact:** Initial download can take 2–10 minutes depending on network bandwidth. If triggered synchronously during a user scan, the request will hang or time out.
- **Best Practice for TrustLens AI:** Perform a pre-flight readiness check during app launch. If `"downloadable"`, present an explicit user notice: *"Gemini Nano model download available for private local scans"*, allowing the user to initiate the download or opt for cloud fallback with consent.

### 1.6 Determining Response Origin (`inferenceSource`)
Every response returned by `model.generateContent()` includes an `inferenceSource` property on `result.response`:
```typescript
const result = await model.generateContent(prompt);
const source = result.response.inferenceSource; // "ON_DEVICE" | "IN_CLOUD"
```
This enables the TrustLens AI **Routing Trace UI** (e.g. `Rules: 2 signals → Gemini Nano: Suspicious (on-device) → Cloud: skipped`).

### 1.7 Browser, Hardware & Origin Requirements
- **Browser:** Google Chrome Desktop v138+ (v139+ recommended for stable W3C Prompt API).
- **OS:** Windows 10/11, macOS 13+ (Ventura), Linux, ChromeOS Plus.
- **Hardware:**
  - Dedicated or integrated GPU with >4 GB VRAM OR 16 GB+ system RAM with 4+ CPU cores.
  - Storage: ≥22 GB free disk space on the partition containing the Chrome user profile (Chrome purges model files if free disk space falls below 10 GB).
- **Network:** Unmetered connection for initial model weight download (~1.5 GB - 3 GB).
- **Origin / Flags for Local Development:**
  - Works natively on `http://localhost:5173` (localhost is treated as a secure origin).
  - Chrome flags for forcing enablement:
    - `chrome://flags/#prompt-api-for-gemini-nano` -> `Enabled`
    - `chrome://flags/#optimization-guide-on-device-model` -> `Enabled BypassPerfRequirement`
  - In `chrome://components`, verify "Optimization Guide On Device Model" is present and up to date.

### 1.8 App Check Configuration (superseded, see §5)

> The snippet below is the Phase 0 sketch. The implemented contract is the explicit
> `VITE_APPCHECK_MODE` in §5.1 — there is no implicit debug fallback.

#### Original Phase 0 sketch
- **Package:** `firebase/app-check`.
- **Local Development / Debug Tokens:**
  ```typescript
  import { initializeAppCheck, ReCaptchaEnterpriseProvider, CustomProvider } from "firebase/app-check";

  if (import.meta.env.DEV) {
    // Provide a static UUID debug token in dev to avoid generating a new one per reload
    (self as any).FIREBASE_APPCHECK_DEBUG_TOKEN = import.meta.env.VITE_FIREBASE_APPCHECK_DEBUG_TOKEN || true;
  }

  const appCheck = initializeAppCheck(app, {
    provider: new ReCaptchaEnterpriseProvider(import.meta.env.VITE_RECAPTCHA_SITE_KEY),
    isTokenAutoRefreshEnabled: true
  });
  ```
- **Console Registration:** The token generated in the browser console (or configured in `.env.local`) must be registered in the Firebase Console under **App Check > Apps > Manage debug tokens**.
- **Production Web:** Enforced via reCAPTCHA Enterprise with the registered production domain (e.g., `trustlens-ai.web.app`).

---

## 2. Chrome Extension (MV3) Compatibility Investigation

| Execution Context | Prompt API / Gemini Nano | Firebase AI Logic | App Check Support | Recommendation |
| :--- | :--- | :--- | :--- | :--- |
| **Vite Web App** (`localhost` / Web Hosting) | ✅ Fully Supported (Chrome 139+) | ✅ Fully Supported (`prefer_on_device`) | ✅ Fully Supported (Debug token & reCAPTCHA Enterprise) | **Primary baseline platform** |
| **MV3 Side Panel** (`sidepanel.html`) | ✅ Supported (Chrome 138+, has window/DOM) | ✅ Supported (Runs in standard window context) | ⚠️ Partial (reCAPTCHA fails on `chrome-extension://`; requires debug token or custom provider) | **Supported secondary target** |
| **MV3 Service Worker** (`background.js`) | ⚠️ Partial (Prompt API available in Chrome 138+, but no DOM, ephemeral lifecycle) | ❌ Not recommended (Ephemeral lifecycle breaks long connections/SDK state) | ❌ Incompatible (No DOM for reCAPTCHA) | **Avoid for inference; use only for context menus** |

### Extension Specific Constraints & Risks
1. **App Check Origin Mismatch:** Google reCAPTCHA Enterprise explicitly restricts domains to `http://` and `https://`. Calls originating from `chrome-extension://<id>` fail reCAPTCHA attestation. For local hackathon development, setting `self.FIREBASE_APPCHECK_DEBUG_TOKEN = "<UUID>"` bypasses this restriction.
2. **Content Security Policy (CSP):** Chrome MV3 forbids loading any remote scripts (`script-src` must not contain external URLs). All Firebase SDK code, UI components, and rules must be bundled locally by Vite.
3. **No Dynamic Code Evaluation:** `eval()` or `new Function()` are prohibited in MV3.

---

## 3. GO / NO-GO Recommendation

### **Recommendation: GO with Dual-Target Architecture (Web-First Core + MV3 Side Panel Shell)**

- **Target 1 (Primary - 100% Guaranteed Hackathon Deliverable):** Vite + React + TypeScript Web Application hosted on Firebase Hosting. Fully compliant with all hackathon judging criteria, Firebase AI Logic hybrid inference, and App Check with zero environment restrictions.
- **Target 2 (Extension Polish):** Chrome MV3 Side Panel that embeds the same Vite application bundle via `sidepanel.html`, complemented by a background service worker that adds a right-click context menu (*"Check with TrustLens"*).
- **Risk Mitigation:** If any Chrome extension security boundary or App Check policy creates blockers during evaluation, the Web version remains 100% operational and verifiable.

---

## 4. Architecture Plan

```
┌─────────────────────────────────────────────────────────────┐
│                      User Interface                         │
│   (Vite + React + Tailwind + Lucide — Side-Panel Responsive)│
└──────────────────────────────┬──────────────────────────────┘
                               │
┌──────────────────────────────▼──────────────────────────────┐
│                    TrustLens Core Pipeline                  │
│                                                             │
│  1. Preprocessing: Normalization, PII Redaction, URL Parser │
│  2. Deterministic Rules Engine (JSON Data-Driven)           │
│  3. Intent / Category Routing Gate                          │
└──────────────┬───────────────────────────────┬──────────────┘
               │ (Deterministic Conclusive)    │ (Inconclusive / Needs Reasoning)
               │                               │
               ▼                               ▼
       [Instant Result]          [Privacy-Gated Inference]
                                 ├── Local Only: Gemini Nano
                                 ├── Balanced: Nano → Consent → Cloud
                                 └── Cloud Assisted: Cloud Gemini
                                               │
                                 ┌─────────────▼──────────────┐
                                 │    Firebase AI Logic SDK   │
                                 │  (mode: prefer_on_device)  │
                                 │                            │
                                 │  [result.response.         │
                                 │       inferenceSource]     │
                                 └─────────────┬──────────────┘
                                               │
┌──────────────────────────────────────────────▼──────────────┐
│                     Result & Trace UI                       │
│  - Category: High Risk / Suspicious / Low / Can't Tell      │
│  - Evidence List & Redacted Snippets                        │
│  - Live Routing Trace (Rules → Nano → Cloud)                │
│  - India-Aware Actionable Safety Advice                     │
└─────────────────────────────────────────────────────────────┘
```

---

## 5. Phase 3 Addendum (30 November 2026)

### 5.1 Model availability (checked against firebase.google.com/docs/ai-logic/models)

The whole `gemini-2.0-*` family was **shut down on 1 June 2026**, and `gemini-2.5-flash` requests are
auto-routed to newer models from 1 December 2026. A cascade built on `gemini-2.0-flash-lite` /
`gemini-2.0-flash` therefore cannot work. Current, billing-free, text models used by TrustLens AI:

| Role | Model | Notes |
|---|---|---|
| Primary | `gemini-3.5-flash-lite` | stable, general use |
| Fallback | `gemini-3.8-flash` | stable, stronger, slower |

`CLOUD_MODEL_CASCADE`, `CLOUD_TIMEOUT_MS` (10s/attempt) and `MAX_CLOUD_INPUT_CHARS` (2000) live in
`src/firebase.ts` so the pipeline, UI and tests cannot drift apart.

### 5.2 App Check contract

`VITE_APPCHECK_MODE` is required and has exactly two values:

| Mode | Provider | Used by | Debug global |
|---|---|---|---|
| `debug` | `ReCaptchaEnterpriseProvider` + debug-token interception | `npm run dev` (localhost) and `build:extension` | `self.FIREBASE_APPCHECK_DEBUG_TOKEN` set from `VITE_FIREBASE_APPCHECK_DEBUG_TOKEN`, assigned immediately before `initializeAppCheck()` |
| `recaptcha` | `ReCaptchaEnterpriseProvider` with `VITE_RECAPTCHA_SITE_KEY` | `build:web` (Firebase Hosting) | deleted |

Missing mode, missing/placeholder key, or an empty debug token ⇒ `status: "error"` and cloud is
**blocked** (local rules still answer). There is no silent fallback and no way for the app to skip
App Check. `ensureAppCheckToken()` awaits `getToken()` and records only `acquired` + an error code;
no token value is stored in state, logged, or rendered.

MV3 cannot load remote scripts, so reCAPTCHA is impossible on `chrome-extension://`; the extension
target therefore forces `debug`. This is a documented platform limitation, not a bug.

### 5.3 Build targets

| Command | Mode file | Output | base |
|---|---|---|---|
| `npm run build:web` | `.env.web` (`recaptcha`) | `dist-web/` | `/` |
| `npm run build:extension` | `.env.extension` (`debug`) | `dist-extension/` | `./` |

MV3 files (`manifest.json`, `background.js`) live in `public-extension/` and are copied only into the
extension build. The web build has no public dir and is served by `firebase.json`.

### 5.4 Test harness

`npm test` → `tests/run-tests.mjs` bundles the real sources with esbuild, aliasing the four `firebase/*`
packages to `tests/mocks/firebase-sdk.mjs` and replacing `import.meta.env` with a static dev config.
The former `patch-test-dist.mjs` / committed `.test-dist/` workflow (and `tests/synthetic-eval.mjs`,
which re-implemented the PII/rules logic instead of importing it) has been removed.

---

## 6. Step 3 addendum — Remote Config, build config, evaluation

### 6.1 Build config is reproducible from a clone
`.env.web` (`VITE_APPCHECK_MODE=recaptcha`) and `.env.extension` (`VITE_APPCHECK_MODE=debug`) are
**tracked** files, allow-listed in `.gitignore` (`!.env.web`, `!.env.extension`). Vite loads them by mode,
so `npm run build:web` / `npm run build:extension` never depend on a developer's `.env.local`.
Secrets stay in `.env.local` only.

### 6.2 Remote Config contract
- Resolution is `remote → cached (localStorage) → bundled defaults`; if all fail the app still classifies
  with the bundled rules. Firebase is **dynamically imported**, so the rules engine and the Node eval
  never need the SDK.
- "remote" is only claimed when `Value.getSource() === "remote"`; the SDK's own `defaultConfig` is not
  mistaken for a published template.
- A payload that fails ANY check is rejected whole (previous rules stay) and surfaced as
  `REMOTE_PAYLOAD_REJECTED` in `ActiveRulesState.lastError`, the UI badge and the routing trace.
- Real-time `onConfigUpdate` (SDK 0.9.2 via firebase 12.19.0) is feature-detected; stream errors are
  non-fatal and logged without leaking data.
- Rule sets: bundled `1.0.0` = 6 rules; demo push `remote-config/scam_rules_v1.json` = `1.1.0` = 7 rules
  (adds `RULE_DIGITAL_ARREST`, which feeds the non-override HIGH_RISK path).

### 6.3 Evaluation harness
- `eval/dataset.json` — 46 synthetic messages, 22 legit (47.8%), RFC 2606 domains and fake numbers only.
- `npm run eval` (tsx) runs rules-only against the real `src/rules.ts` + `src/classify.ts` and writes
  `eval/RESULTS.md` (confusion matrix, precision/recall/FNR/FPR/accuracy, per-category, every miss).
- `src/classify.ts` was extracted from `pipeline.ts` precisely so the harness runs without Firebase or a
  browser; `pipeline.ts` re-exports the same functions, so behaviour is unchanged.
- `#/eval` in the web app runs three configs (rules / rules+Nano / rules+Nano+cloud) with one up-front
  consent, the real cap, App Check and `cloud_enabled`; exports JSON and Markdown. Nano and cloud numbers
  are machine-specific and are never pre-filled.

---

## 7. Step 4 addendum — documentation and submission

### 7.1 What the docs claim, and where each claim comes from
- `README.md` is written from the code, not from intent: inference modes and model constants from
  `src/firebase.ts` (lines 40-44, 276-293), call sites from `src/pipeline.ts` (222, 292, 463), PII patterns
  from `src/pii.ts`, App Check modes from `src/firebase.ts` (133, 165, 196), Remote Config from
  `src/remoteConfig.ts` (312-334), hosting headers from `firebase.json`.
- The evaluation section is copied from `eval/RESULTS.md` (rules-only). No Nano or cloud row estimates are
  pre-filled; those are machine-specific and filled in from `#/eval`.
- The "no rule fires" behaviour is documented as the limitation it is: without Nano or cloud, an
  English/Hinglish message with zero signals reads **Low Indicators**; unsupported scripts read **Can't Tell**.
  *(Superseded in Phase 4: the rules-only fallback now returns Can't Tell whenever no model ran, so
  Low Indicators is only reachable with a model result — see README, "What happens when no rule fires".)*

### 7.2 Assets added
- `DEMO.md` — 3-minute script (problem 20 s / local 40 s / airplane 30 s / cloud 30 s / Remote Config 30 s
  / eval 30 s) with a recording checklist, Nano-unavailable fallback wording and a voice-over script.
- `docs/SUBMISSION_CHECKLIST.md` — requirement-by-requirement evidence, Devpost description draft, tagline,
  "Built with" list, and the exact GitHub About description + topics.
- `scripts/zip-extension.mjs` (`npm run zip:extension`) — dependency-free STORED-method ZIP of
  `dist-extension/` for a GitHub Release attachment. Verified by extracting it with PowerShell and reading
  the manifest back.
- `docs/screenshots/*.png` — four generated placeholders (1200x675) so README image links resolve; they are
  deliberately flat colour until real captures replace them.

### 7.3 Link hygiene
A script checked every relative link in `README.md`, `DEMO.md` and `docs/SUBMISSION_CHECKLIST.md`: all
resolve except the two intentional `TODO_YOUTUBE_LINK` / `TODO_HOSTING_LINK` placeholders.
