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
- [x] Bundle minimal Chrome MV3 extension manifest.
- [x] Deliver `docs/PHASE1_REPORT.md`.

---

## Phase 2: Core Scam Detection Engine (Hardening) [x]
- [x] PII detection & redaction engine (`src/pii.ts`): Indian phone numbers, UPI IDs, emails, Aadhaar, PAN, bank accounts, IFSC, OTP tokens.
- [x] Enhanced deterministic rules (`src/rules.ts`): Urgency, credentials, rewards, impersonation, links/APKs, payment requests.
- [x] Language detection: English, Hinglish heuristics, unsupported script detection.
- [x] Context-aware rules: Negation handling (e.g. "do not share OTP"), multi-signal non-override requirements.
- [x] Prompt injection defense: `<MESSAGE>` delimiters, structured JSON parsing, grounding validation.
- [x] Hybrid routing pipeline (`src/pipeline.ts`): Local-only, Balanced (with consent gate), Cloud-assisted.
- [x] Cloud safety: Session request cap, message length truncation notice, dual-model cascade with fast timeouts.
- [x] Synthetic test suites (`tests/`): every rule, legit messages, tricky PII, injection attempts, language tests.
- [x] Updated UI (`src/App.tsx`): 12 synthetic sample dropdown, Force Local / Force Cloud / Auto toggle, instant rules feedback, redacted preview in consent modal.
- [x] Deliver `docs/PHASE2_REPORT.md`.

---

## Phase 3: Firebase Platform Integration [/]
- [x] App Check: explicit `VITE_APPCHECK_MODE=debug|recaptcha`, no silent fallback, blocked cloud on misconfiguration.
- [x] App Check: token (`getToken`) awaited before the first cloud request; diagnostic shows mode / token / error code / answering model.
- [x] Cloud cascade rebuilt on live models (`gemini-3.5-flash-lite` → `gemini-3.8-flash`); 404 skips without retry, 10s per attempt.
- [x] Consent gate now covers balanced, cloud-assisted and forced cloud; cloud payload is redacted text capped at 2000 chars.
- [x] Verified pipeline behaviour with a mocked network layer (`npm test`, 44 + 33 assertions).
- [x] Dual build targets: `build:web` (`dist-web/`, recaptcha) and `build:extension` (`dist-extension/`, debug, MV3 CSP).
- [x] `firebase.json` for Firebase Hosting (SPA rewrite + CSP and security headers).
- [x] Apache-2.0 `LICENSE` repaired (previously MIT/Babel text); repo freed of committed build output.
- [ ] Remote Config integration verified end-to-end (code exists in `src/remoteConfig.ts`; console setup and fetch not yet run).
  - [ ] Publish `scam_rules_v1`, `cloud_enabled`, `cloud_request_cap` in the console.
  - [ ] Confirm remote → cache → bundled fallback order in a browser.
- [ ] reCAPTCHA Enterprise provider verified on the hosted domain.
- [!] **PHASE 3 GATE:** Remote Config verification + first successful hosted cloud scan.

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

## Phase 5: Production Build, Extension & Deployment [/]
- [x] Production build split into web and extension targets.
- [ ] Chrome MV3 Extension verified by loading `dist-extension/` unpacked (manual: Chrome needed).
- [ ] Deploy web version to Firebase Hosting (`firebase deploy --only hosting`).
- [ ] README.md rewrite (still describes the Phase 1 project: 2 privacy modes, 3-model cascade, 15s timeouts).
- [ ] Demo script + ≤3 minute public YouTube video.
- [ ] Submission checklist: LICENSE visible in About, App Check enforcement, Firebase AI Logic called at runtime, hosting URL, text description, video link.
