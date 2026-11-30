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
- [x] Remote Config: `remote → cached → bundled` resolution, whole-payload rejection, truthful source badge (`Value.getSource()`), rule count + `updatedAt`, "Refresh rules", real-time `onConfigUpdate` (feature-detected).
- [x] Remote Config verified against the real module + mocked SDK (45 assertions: fetch failure, invalid JSON, invalid regex, oversized payload, ReDoS, kill switch, cap, cached fallback, bundled fallback, recovery).
- [x] Pipeline consumes the loaded rules and reports version/source/count/`updatedAt` in the routing trace; config warnings surface in the trace and the badge.
- [x] `remote-config/scam_rules_v1.json` demo push (v1.1.0, adds `RULE_DIGITAL_ARREST`) + `docs/REMOTE_CONFIG_DEMO.md` with console steps and rollback.
- [ ] Publish `scam_rules_v1` / `cloud_enabled` / `cloud_request_cap` in the Firebase console and see the badge flip to `remote` (manual, needs your project).
- [ ] Remote Config confirmed inside the unpacked extension build (same code path; not yet run in Chrome).
- [x] reCAPTCHA Enterprise provider verified on the hosted domain (`TL-AI-Web` key: App Check `Ready (recaptcha)`, token acquired, consented cloud scan returned `Cloud model (consented)`).
- [x] **PHASE 3 GATE:** Remote Config verification + first successful hosted cloud scan.

---

## Phase 4: Evaluation & Benchmarking [/]
- [x] Standalone evaluation script with a synthetic dataset (`eval/dataset.json`: 46 messages, 22 legit = 47.8%).
- [x] Rules-only benchmark: `npm run eval` → `eval/RESULTS.md` (confusion matrix, precision, recall, FNR, FPR, per-category, every misclassification with reason).
- [x] `#/eval` in-app harness for three configs (rules / rules + Nano / rules + Nano + cloud) with one up-front consent, JSON + Markdown export.
- [x] Phase 4 recall pass: bundled rules broadened to 12 rules (v1.2.0) covering fake customer care, job/task fees, guaranteed-return and double-your-money schemes, courier/resale delivery fees, lottery co-ordinators and QR/cashback traps, English + Hinglish. Remote demo push bumped to v1.3.0 (13 rules incl. `RULE_DIGITAL_ARREST`) so a push is still newer than the bundled set.
- [x] Rules-only fallback now returns `CANT_TELL` ("Not enough evidence; this is not a safety check") when no rule fired and no model ran; `LOW_INDICATORS` only with a model result.
- [x] Held-out set `eval/holdout.json` (30 messages, 15 legit) written **before** the rule changes; `npm run eval` reports both tables and every misclassification.
- [x] Held-out misses (6/15 scams) reported and deliberately **not** tuned away: rules-only recall 0.958 original / 0.600 held-out, FPR 0.045 / 0.000.
- [x] `npm test` grown to 154 assertions (adds Phase 4 rule and fallback checks).
- [ ] Record Rules + Gemini Nano numbers in a real Chrome profile.
- [ ] Record full hybrid (cloud) numbers, with App Check healthy.
- [ ] Threshold tuning based on measured misses (out of scope until Nano/cloud numbers exist).
- [!] **PHASE 4 GATE:** Evaluation benchmark review.

---

## Phase 5: Production Build, Extension & Deployment [/]
- [x] Production build split into web and extension targets.
- [x] README.md rewritten from the code (pitch, outcomes, Mermaid pipeline, AI Logic explanation with file:line citations, privacy modes, Firebase products, safety claims, evaluation, setup, extension, test-every-path, limitations, structure).
- [x] `DEMO.md`: 3-minute script with timings, recording checklist and voice-over.
- [x] `docs/SUBMISSION_CHECKLIST.md`: requirement-by-requirement evidence, Devpost description draft, tagline, "Built with" list, GitHub About text and topics.
- [x] `npm run zip:extension` (dependency-free ZIP of `dist-extension/`, gitignored) for a GitHub Release asset.
- [x] Screenshot placeholders at `docs/screenshots/` so README image links resolve.
- [ ] Replace `TODO_YOUTUBE_LINK` / `TODO_HOSTING_LINK` in README (manual).
- [ ] Capture real screenshots over the four placeholders (manual).
- [ ] Fill the Nano and cloud rows of the README evaluation table from `#/eval` (manual).
- [ ] Chrome MV3 Extension verified by loading `dist-extension/` unpacked (manual: Chrome needed).
- [ ] Deploy web version to Firebase Hosting (`firebase deploy --only hosting`).
- [ ] Record and publish the ≤ 3 minute YouTube video; after that, final Devpost submission.
