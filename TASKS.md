# TrustLens AI — Phased Implementation Tasks

**Hackathon:** #BuildHybridAI 2026 (Firebase AI Logic Hybrid Inference)  
**Remaining Time:** ~30 hours  
**Status Key:**
- [x] Completed
- [/] In Progress
- [ ] Pending
- [!] Blocked / Gate

---

## Phase 0: Research & Verification (Current)
- [x] Inspect workspace and check initial git repository state.
- [x] Verify Firebase JS SDK minimum version for AI Logic (`firebase@^12.5.0`).
- [x] Verify exact imports and initialization for Gemini Developer API backend.
- [x] Verify inference modes (`prefer_on_device`, `only_on_device`, `prefer_in_cloud`, `only_in_cloud`).
- [x] Verify on-device model availability detection via W3C Prompt API (`LanguageModel.availability()`).
- [x] Verify response origin detection (`result.response.inferenceSource`).
- [x] Verify browser, hardware, and flag prerequisites for Gemini Nano.
- [x] Verify App Check web and debug token setup.
- [x] Investigate Chrome MV3 Extension (side panel vs service worker) compatibility and constraints.
- [x] Deliver `NOTES.md` and `TASKS.md`.
- [!] **PHASE 0 GATE:** Wait for explicit user review & approval before any code implementation.

---

## Phase 1: Minimal Proof of Concept (PoC) [x]
- [x] Initialize Vite + React + TypeScript project with minimal CSS.
- [x] Install dependencies: `firebase@latest`.
- [x] Configure environment variables in `.env.local` (verified gitignored).
- [x] Implement Firebase initialization with `GoogleAIBackend`.
- [x] Implement two deterministic rules (OTP/PIN/CVV and Urgency).
- [x] Implement Gemini Nano readiness check (Prompt API) & `initializeDeviceModel()`.
- [x] Implement local-only inference (`InferenceMode.ONLY_ON_DEVICE`).
- [x] Implement cloud-only inference (`InferenceMode.ONLY_IN_CLOUD`).
- [x] Build PoC UI with separate buttons, status indicator, presets, and dynamic routing trace.
- [x] Test PoC build on web (`localhost`).
- [x] Build minimal extension manifest (`manifest.json`) and service worker in `dist/`.
- [x] Test PoC bundling for Chrome Extension Side Panel.
- [x] Create `PHASE1_REPORT.md` documenting results across web and extension.
- [!] **PHASE 1 GATE:** Complete. Awaiting user review & explicit approval before Phase 2.

---

## Phase 2: Core Scanning Pipeline (Zero-Dependency Engine)
- [ ] Build `@trustlens/core` pipeline decoupled from UI:
  - [ ] **Preprocessor:** Unicode normalization, whitespace trimming, URL extraction.
  - [ ] **PII Redaction Engine:** Regex-based masking for Indian phone numbers (+91), Aadhaar/PAN formats, UPI IDs (`user@okhdfcbank`), credit/debit card patterns, OTP tokens, and email addresses.
  - [ ] **Deterministic Rules Engine:** JSON-driven rules for:
    - URL shorteners (bit.ly, tinyurl, etc.).
    - IP address hosts.
    - Punycode & brand lookalike domains (SBI, HDFC, ICICI, Paytm, Google Pay, Netflix).
    - Suspicious TLDs (.top, .xyz, .click, .loan, .apk download links).
    - High-urgency threats ("account blocked", "electricity cut tonight", "SIM deactivated").
    - Payment/UPI traps ("Enter PIN to receive money", "Scan QR to claim prize").
    - Fake KYC, tax refunds, lottery, and job scam patterns.
  - [ ] **Gemini Nano Structured Analysis:**
    - Delimited prompt structure (defends against prompt injection).
    - Low temperature setting (0.1–0.2).
    - Strict JSON output schema: `{ category, confidence, risk_indicators[], reasoning, safety_recommendation }`.
    - Single-turn JSON validator & 1-shot retry fallback.
  - [ ] **Hybrid Routing & Privacy Controller:**
    - Local-Only Mode (strictly `only_on_device`, zero cloud egress).
    - Balanced Mode (default: deterministic + Nano; explicit user consent prompt before cloud).
    - Cloud-Assisted Mode (`prefer_on_device` with automated fallback on redacted text).
    - Complete Routing Trace builder (`Rules → Nano → Cloud`).
- [ ] Build UI components:
  - [ ] Privacy Mode Toggle (Local Only / Balanced / Cloud Assisted).
  - [ ] Categorical Risk Banner (High Risk / Suspicious / Low Indicators / Can't Tell).
  - [ ] Evidence Breakdown (detected URLs, red flags, matched rules).
  - [ ] Interactive Routing Trace (shows exact latency, on-device vs cloud tag, redacting status).
  - [ ] Actionable Safety Advice (India-specific: Cybercrime 1930, Sanchar Saathi, bank contact rules).
  - [ ] Synthetic Test Message Selector (quick 1-click presets for demo).
- [!] **PHASE 2 GATE:** Test core pipeline against representative scams. Await approval.

---

## Phase 3: Firebase Platform Integration
- [ ] Configure Firebase App Check:
  - [ ] Set up development debug token provider via `self.FIREBASE_APPCHECK_DEBUG_TOKEN`.
  - [ ] Add reCAPTCHA Enterprise provider configuration for production deployment.
  - [ ] Verify error handling when App Check attestation is pending or rejected.
- [ ] Integrate Firebase Remote Config:
  - [ ] Load detection-rules JSON from Remote Config with local bundled fallback.
  - [ ] Display active rules version and last updated timestamp in UI.
- [ ] (Optional Scope) Anonymous Feedback:
  - [ ] Anonymous Firebase Auth + Firestore feedback collection (storing user ratings, never raw scanned text).
- [!] **PHASE 3 GATE:** Verify App Check and Remote Config behavior. Await approval.

---

## Phase 4: Evaluation & Benchmarking
- [ ] Construct comprehensive synthetic evaluation dataset (40 messages):
  - [ ] Obvious Indian financial scams (fake UPI QR, lottery, electricity disconnection).
  - [ ] Subtle scams (fake refund link, job scam, delivery reschedule).
  - [ ] Hinglish / bilingual scam variations.
  - [ ] Legitimate transactional alerts (real bank debit SMS, real delivery OTP, legitimate urgent notices).
  - [ ] Prompt injection test cases (attempts to override scam detector via injected instructions).
- [ ] Run benchmark evaluation comparing:
  - Mode A: Rules only.
  - Mode B: Rules + Gemini Nano (on-device).
  - Mode C: Rules + Gemini Cloud.
- [ ] Calculate & record Precision, Recall, False Positive Rate, False Negative Rate.
- [ ] Document limitations and edge cases in `EVALUATION.md`.
- [!] **PHASE 4 GATE:** Review evaluation metrics. Await approval.

---

## Phase 5: Chrome Extension Polish & Final Submission
- [ ] Package Chrome Manifest V3 Extension:
  - [ ] `manifest.json` with `side_panel`, `contextMenus`, and minimal permissions.
  - [ ] Background service worker registering right-click *"Check with TrustLens"*.
  - [ ] Message passing to automatically populate side panel with highlighted text.
  - [ ] Strict MV3 Content Security Policy compliance.
- [ ] Deploy Web version to Firebase Hosting (`firebase deploy`).
- [ ] Project Submission Deliverables:
  - [ ] Open Source `LICENSE` (Apache-2.0).
  - [ ] `.env.example` documenting all configuration keys.
  - [ ] Production-ready `README.md` (value proposition, architecture diagram, security disclosures, demo script).
  - [ ] Record 3-minute demo video covering:
    - Privacy principle & on-device Gemini Nano execution (`ON_DEVICE` trace).
    - UPI fraud / fake KYC detection with actionable advice.
    - Consent-gated cloud fallback with PII redaction.
    - Chrome extension side-panel workflow with right-click scan.
- [!] **FINAL SUBMISSION CHECKLIST:** Verify all hackathon requirements are met.
