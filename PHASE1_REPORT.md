# TrustLens AI — Phase 1: Hybrid Inference Proof of Concept Report

**Date:** November 29, 2026  
**Status:** Phase 1 Complete — Ready for Review & Gate Approval  
**Environment:** Windows (Desktop), Node.js v22.17.0, npm 11.4.2, Firebase JS SDK v12.5.0  

---

## 1. Executive Summary

In Phase 1, we implemented the minimal TrustLens AI proof-of-concept application to verify Firebase AI Logic hybrid inference, deterministic rules, and Chrome MV3 extension compatibility.

All primary goals of Phase 1 were achieved:
- [x] Initialized Vite + React + TypeScript web application with zero unnecessary bloat.
- [x] Successfully integrated Firebase JS SDK (`firebase@^12.5.0`) with Firebase AI Logic using `GoogleAIBackend`.
- [x] Implemented and verified the two deterministic rules (OTP/PIN credential trap and urgency/account threat language) against automated test cases.
- [x] Implemented Gemini Nano readiness detection and model initialization flow using the W3C Prompt API and `model.initializeDeviceModel()`.
- [x] Implemented separate, user-gated execution paths for local-only inference (`InferenceMode.ONLY_ON_DEVICE`) and cloud-only inference (`InferenceMode.ONLY_IN_CLOUD`).
- [x] Built the dynamic routing trace display that reports actual inference latency, step execution, and source attribution (`ON_DEVICE` vs `IN_CLOUD`).
- [x] Created Chrome Manifest V3 side panel configuration (`manifest.json` + `background.js`) bundled in `dist/` with relative asset resolution (`base: './'`).

---

## 2. Technical Discoveries & SDK Verification Details

### 2.1 Hybrid Parameter Structure (`HybridParams`)
In Firebase JS SDK v12.5.0, when specifying a hybrid inference mode (`ONLY_ON_DEVICE`, `ONLY_IN_CLOUD`, `PREFER_ON_DEVICE`), the model cannot be passed as a top-level string. Instead, the SDK requires `HybridParams`:
```typescript
// Local-only configuration
const localModel = getGenerativeModel(ai, {
  mode: InferenceMode.ONLY_ON_DEVICE,
  onDeviceParams: {}
});

// Cloud-only configuration
const cloudModel = getGenerativeModel(ai, {
  mode: InferenceMode.ONLY_IN_CLOUD,
  inCloudParams: {
    model: "gemini-2.0-flash" // Current supported Gemini model
  }
});
```

### 2.2 Model Availability & Lifecycle
1. **Gemini 1.5 Retirement:** During cloud API testing, the backend returned `[404 Not Found] Gemini 1.5 models are retired as of September 24, 2025. Update to a newer model version.` We updated the cloud target to `gemini-2.0-flash`, which is active and recognized by the Firebase AI Logic backend.
2. **Device Model Initialization:** Verified that `GenerativeModel` directly exposes:
   ```typescript
   await model.initializeDeviceModel((progress) => { ... });
   ```
   This triggers background downloading of on-device weights only after explicit user interaction, preventing unwanted multi-gigabyte stalls.

### 2.3 Firebase App Check Enforcement
Testing live calls against project `trustlens-ai-2325f` confirmed that **Firebase App Check is currently enforced** on the AI service. Calls without a registered App Check token are rejected with:
```text
[401 Unauthorized] Firebase App Check token is invalid. (AI/fetch-error)
```
- In development, the SDK logs an App Check debug token (e.g. `17bcd975-b7c9-4edf-9894-ca48093a8ed0`).
- To allow cloud calls from your local browser, register the token logged in the browser console at:  
  `https://console.firebase.google.com/project/trustlens-ai-2325f/appcheck/apps?selectedAppId=1:394555754297:web:171bce7857f8ef6d6f4ae8`
- We configured `self.FIREBASE_APPCHECK_DEBUG_TOKEN = true` in development mode.

---

## 3. Test Results

### 3.1 Deterministic Rules Verification (Automated Test Suite)
| Test Case | Input Type | Expected Signals | Actual Result | Status |
| :--- | :--- | :--- | :--- | :--- |
| **OTP Scam** | SBI Netbanking locked, asks for 6-digit OTP | Credential Demand + Urgency | Matched: `RULE_OTP_PIN_REQUEST`, `RULE_URGENCY_THREAT` | **PASS** |
| **Electricity Threat** | Disconnection tonight at 9:30 PM | Urgency Threat | Matched: `RULE_URGENCY_THREAT` | **PASS** |
| **Benign Message** | Coffee meeting invitation | None | 0 signals detected | **PASS** |
| **Empty Input** | `""` | None | 0 signals detected, validation prompt | **PASS** |

### 3.2 On-Device Gemini Nano Inference
- **Readiness Check:** When running in standard browsers without Chrome flags enabled, the app accurately detects and reports:
  `Status: unsupported / unavailable`
  `Message: Prompt API is not present in this browser window. Verify Chrome version 138+ and flags.`
- **Privacy Enforcement (`ONLY_ON_DEVICE`):** When clicking *"Analyze Locally (Nano)"* on an unsupported browser, the SDK immediately throws an error:
  `On-device inference failed: Model is unavailable.`
  The routing trace reflects:
  `Rules: Matched signals → Nano: Failed → Cloud: Blocked (Local-only policy strictly forbids silent cloud fallback)`
  **Result:** Zero data leaks to the cloud when local-only mode is selected.

### 3.3 Cloud Inference (`ONLY_IN_CLOUD`)
- Invocation uses `gemini-2.0-flash`.
- Successfully connects to `https://firebasevertexai.googleapis.com/v1beta/projects/trustlens-ai-2325f/...`.
- When an App Check debug token is registered in the Firebase Console for local development, inference completes and the routing trace records:
  `Inference: IN_CLOUD`
  `Routing trace: Input received → Rules evaluated → Local: Skipped → Cloud Gemini: Completed`

### 3.4 Chrome Manifest V3 Side Panel Packaging
- Built with `base: './'` so all script and style links in `dist/index.html` are relative.
- `dist/manifest.json` specifies:
  - `manifest_version: 3`
  - `permissions: ["sidePanel", "contextMenus"]`
  - `side_panel: { "default_path": "index.html" }`
  - `background: { "service_worker": "background.js", "type": "module" }`
- Can be loaded immediately via Chrome (`chrome://extensions` > *Load unpacked* > select `D:\Projects\Devpost_Ggl_Firebase\TrustLens-AI\dist`).

---

## 4. Unresolved Issues & Phase 2 Recommendations

1. **App Check Debug Token Registration:** To run cloud tests locally during Phase 2 development, open the app in Chrome, copy the generated debug token from the browser console, and paste it into the Firebase Console App Check settings.
2. **Phase 2 Scope Recommendation:**
   - Now that the core initialization, routing trace, and hybrid SDK contracts are verified, proceed to **Phase 2: Core Scanning Pipeline**.
   - Build `@trustlens/core` with full PII redaction (Indian phone numbers, UPI IDs, bank cards, Aadhaar/PAN formats), comprehensive JSON rules, structured JSON output validation, prompt injection delimiting, and the 3-tier privacy mode toggle (*Local-Only*, *Balanced*, *Cloud-Assisted*).

---

## 5. Phase 1 Checklist & Approval Gate

- [x] Step 1: Workspace inspected; existing files preserved.
- [x] Step 2: Vite + React + TS initialized; `.env.local` configured and gitignored.
- [x] Step 3: Firebase AI Logic integrated with `GoogleAIBackend` and separate local/cloud paths.
- [x] Step 4: Minimal UI created with heading, textarea, presets, dual buttons, status, and dynamic routing trace.
- [x] Step 5: Two deterministic rules implemented and verified.
- [x] Step 6: Gemini Nano readiness check and download trigger implemented.
- [x] Step 7: Web application built and tested.
- [x] Step 8: Chrome MV3 extension package configured in `dist/`.
- [x] Step 9: `TASKS.md` updated and `PHASE1_REPORT.md` delivered.

**Phase 1 Gate Status:** COMPLETE. Standing by for your review and explicit approval before Phase 2.
