# TrustLens AI — Project Implementation Tasks

**Hackathon:** #BuildHybridAI 2026 (Firebase AI Logic Hybrid Inference)  
**Status Key:**
- [x] Completed
- [/] In Progress
- [ ] Pending
- [!] Blocked / Gate

---

## Phase 0: Research & Verification [x]
- [x] Inspect workspace and check initial git repository state.
- [x] Verify Firebase JS SDK minimum version for AI Logic (`firebase@^12.5.0`).
- [x] Verify exact imports and initialization for Gemini Developer API backend.
- [x] Verify hybrid inference modes (`prefer_on_device`, `only_on_device`, `prefer_in_cloud`, `only_in_cloud`).
- [x] Verify on-device model availability detection via W3C Prompt API (`LanguageModel.availability()`).
- [x] Verify response origin detection (`result.response.inferenceSource`).
- [x] Verify browser, hardware, and flag prerequisites for Gemini Nano.
- [x] Verify App Check web and debug token setup.
- [x] Investigate Chrome MV3 Extension (side panel vs service worker) compatibility and constraints.
- [x] Deliver `docs/NOTES.md` and initial architecture plan.

---

## Phase 1: Minimal Proof of Concept (PoC) [x]
- [x] Initialize Vite + React + TypeScript project with minimal CSS.
- [x] Configure environment variables in `.env.local` (gitignored).
- [x] Implement Firebase initialization with `GoogleAIBackend`.
- [x] Implement deterministic rules and Gemini Nano readiness check.
- [x] Implement local-only and cloud-only inference handlers.
- [x] Build PoC UI with routing trace and status indicators.
- [x] Bundle minimal Chrome MV3 extension manifest in `dist/`.
- [x] Deliver `docs/PHASE1_REPORT.md`.

---

## Phase 2: Core Scam Detection Engine (Hardening) [/]
- [x] PII detection & redaction engine (`src/pii.ts`): Indian phone numbers, UPI IDs, emails, Aadhaar, PAN, bank accounts, IFSC, OTP tokens.
- [x] Enhanced deterministic rules (`src/rules.ts`): Urgency, credentials, rewards, impersonation, links/APKs, payment requests.
- [x] Language detection: English, Hinglish heuristics, unsupported script detection.
- [x] Context-aware rules: Negation handling (e.g. "do not share OTP"), multi-signal non-override requirements.
- [x] Prompt injection defense: `<MESSAGE>` delimiters, structured JSON parsing, grounding validation.
- [x] Hybrid routing pipeline (`src/pipeline.ts`): Local-only, Balanced (with consent gate), Cloud-assisted.
- [x] Cloud safety: Session request cap, message length truncation notice, dual-model cascade with fast timeouts.
- [x] Comprehensive synthetic test suite (`tests/`): Every rule, legit messages, tricky PII, injection attempts, language tests.
- [x] Updated UI (`src/App.tsx`): 12+ synthetic sample dropdown, Force Local / Force Cloud / Auto toggle, instant rules feedback, redacted preview in consent modal.
- [x] Deliver `docs/PHASE2_REPORT.md`.

---

## Phase 3: Firebase Platform Integration [ ]
- [ ] Firebase Remote Config integration:
  - [ ] Fetch scam-pattern rule updates dynamically from Remote Config.
  - [ ] Fall back gracefully to local bundled rules if offline or fetch fails.
  - [ ] Display active rules version in UI.
- [ ] App Check production validation:
  - [ ] Verify reCAPTCHA Enterprise provider on hosted domain.
- [ ] Anonymous Feedback (Optional Scope):
  - [ ] Anonymous Auth + Firestore feedback rating (Helpful / Incorrect / Unsure).
  - [ ] Zero message text storage guarantee.
- [!] **PHASE 3 GATE:** Remote Config and feedback verification.

---

## Phase 4: Evaluation & Benchmarking [ ]
- [ ] Build standalone evaluation script with synthetic test dataset (scams, Hinglish, legit notices, injection).
- [ ] Benchmark latency, accuracy, and false-positive / false-negative rates across:
  - Rules-only mode
  - Rules + Gemini Nano mode
  - Full hybrid pipeline
- [ ] Document evaluation results in `docs/EVALUATION.md`.
- [!] **PHASE 4 GATE:** Evaluation benchmark review.

---

## Phase 5: Production Build, Extension & Deployment [ ]
- [ ] Production build optimization (`npm run build`).
- [ ] Chrome MV3 Extension testing in unpacked developer mode.
- [ ] Deploy web version to Firebase Hosting (`firebase deploy`).
- [ ] Final README.md polish with demo video link and hosting URL.
