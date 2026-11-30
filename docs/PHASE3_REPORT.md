# Phase 3 Report — App Check, Cloud Correctness, Hosting Readiness

**Date:** 30 November 2026
**Scope completed:** Step 0 (audit/sync), Step 1 (App Check + cloud inference), Step 2 (hosting readiness)
**Not in scope yet:** Remote Config verification, evaluation harness, README rewrite, demo video, submission checklist.

---

## 1. What Phase 3 actually was before this pass (audit result)

An earlier pass had committed `src/remoteConfig.ts`, App Check mode constants in `src/firebase.ts`, a
`.test-dist/` build output **committed to git**, a `patch-test-dist.mjs` hack that rewrote built files
before testing, and `tests/phase3-eval.mjs` that tested a *simulated* copy of the routing logic instead
of the real pipeline. Nothing was unpushed (local `main` == `origin/main` at `5a67405`).

Three real defects were found and fixed:

| # | Defect | Effect |
|---|--------|--------|
| 1 | `LICENSE` contained the **MIT text with Babel's copyright** | GitHub would not detect Apache-2.0 → submission requirement failure |
| 2 | Cloud cascade used `gemini-2.0-flash-lite` / `gemini-2.0-flash` | Both **shut down on 1 June 2026** → every cloud call would 404 |
| 3 | App Check mode silently defaulted to `"debug"`, token was never awaited, and `balanced`/forced-cloud could reach the network with no consent gate for `cloud-assisted` | Silent App Check fallback + privacy promise not enforced in code |

---

## 2. Changes in this pass

### 2.1 App Check (`src/firebase.ts`)

- `VITE_APPCHECK_MODE` must be exactly `debug` or `recaptcha`. **No default, no silent fallback.**
  Missing/invalid mode → `status: "error"` with `APPCHECK_MODE_MISSING` / `INVALID_APPCHECK_MODE`.
- `debug` → `ReCaptchaEnterpriseProvider` + `self.FIREBASE_APPCHECK_DEBUG_TOKEN` assigned **immediately
  before** `initializeAppCheck()`. Empty debug token → `DEBUG_TOKEN_MISSING` (blocked).
- `recaptcha` → requires a non-placeholder `VITE_RECAPTCHA_SITE_KEY`; deletes any debug-token global;
  missing key → `RECAPTCHA_KEY_MISSING` (blocked).
- New `ensureAppCheckToken()`: **awaits `getToken()`** and records only `acquired: true/false` plus an
  error code. No token value is stored, logged, or rendered.
- `ensureAppCheckInitialized()` is called from `getFirebaseApp()`, i.e. before the first AI Logic call.
- `CLOUD_MODEL_CASCADE = ["gemini-3.5-flash-lite", "gemini-3.8-flash"]`, `CLOUD_TIMEOUT_MS = 10_000`,
  `MAX_CLOUD_INPUT_CHARS = 2000` are now single-source constants exported from `firebase.ts`.

### 2.2 Pipeline (`src/pipeline.ts`)

- Order for every cloud path: quota → App Check status → **await token** → redact/truncate → **consent** → request.
- Consent is required for `balanced`, `cloud-assisted` **and** forced cloud. No consent handler or a
  declined consent ⇒ `RULES_ONLY`, zero network calls.
- `classifyCloudError()` splits failures into `model-missing` (404 / not found) → **skip to next model,
  no retry**, `auth` (401/403/App Check) → stop and report clearly, `transient` (429/5xx/timeout) → one
  2s retry then cascade, `fatal` → next model.
- `DetectionResult.cloudModel` records which model answered; trace names the model per attempt.

### 2.3 UI (`src/App.tsx`)

- Diagnostic line now shows: App Check mode + ready/error, **Token: Yes/No**, last error code, and
  **Cloud model** that answered. No token values anywhere.
- Startup acquires a token so that line is truthful before the first scan.
- Pre-flight block now applies to every non-local privacy mode (it previously only covered
  Force Cloud / cloud-assisted).

### 2.4 Build targets & hosting

- `npm run build:web` → `--mode web` → `dist-web/`, `base: "/"`, `VITE_APPCHECK_MODE=recaptcha` (`.env.web`).
- `npm run build:extension` → `--mode extension` → `dist-extension/`, `base: "./"`,
  `VITE_APPCHECK_MODE=debug` (`.env.extension`), MV3 files from `public-extension/`.
- `public/` is no longer copied into the web build (`publicDir: false` for web).
- `firebase.json`: SPA rewrite, CSP (Firebase AI Logic / App Check / Remote Config + reCAPTCHA domains),
  `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`, `Permissions-Policy`, cache headers.
- `public-extension/manifest.json`: minimal permissions (`sidePanel`, `contextMenus`) plus a strict
  `extension_pages` CSP (`script-src 'self'`, explicit `connect-src`, `object-src 'self'`).
- `dist` and `.test-dist` are gitignored; the committed `.test-dist/` and the patch script are gone.

### 2.5 Tests (`npm test`)

`tests/run-tests.mjs` bundles the **real** sources with esbuild, aliasing the four `firebase/*` packages
to `tests/mocks/firebase-sdk.mjs`, so privacy/consent/quota/cascade assertions exercise product code.
No patching of build output. `tests/synthetic-eval.mjs` (which re-implemented PII and rules inline and
therefore could pass while the app was broken) was deleted; its coverage already exists in Stage B.

---

## 3. Verification status

| Item | Status | Evidence |
|---|---|---|
| `tsc --noEmit` | **VERIFIED** | exit 0 |
| `npm test` — Stage B suite (33 assertions) | **VERIFIED** | 33 passed, 0 failed |
| `npm test` total | **VERIFIED** | 75 assertions, 0 failures, exit 0 |
| `npm test` — Phase 3 suite (42 assertions) | **VERIFIED** | 42 passed, 0 failed |
| `npm run build:web` | **VERIFIED** | dist-web/index.html + 2 assets, base `/` |
| `npm run build:extension` | **VERIFIED** | dist-extension with `./assets/…`, manifest, background.js |
| Local-only/consent/quota/2000-char cap, mocked network | **VERIFIED** | Phase 3 suite |
| 404 cascade + `classifyCloudError` | **VERIFIED** | Phase 3 suite |
| LICENSE is canonical Apache-2.0 | **VERIFIED (text)** | full 201-line Apache text, appendix retained |
| GitHub renders the license in the About section | **UNVERIFIED** | needs a GitHub push + page reload |
| Chrome loads the unpacked extension | **UNVERIFIED** | no Chrome in the build environment |
| Gemini Nano on-device inference in a real browser | **UNVERIFIED** | requires Chrome 138+ with Prompt API + model |
| Cloud inference returns 200 with `X-Firebase-AppCheck` | **UNVERIFIED** | requires a real debug token + App Check registration |
| App Check debug token registered in Firebase console | **UNVERIFIED** | manual console step |
| reCAPTCHA Enterprise key for the Hosting domain | **UNVERIFIED** | manual console step |
| Remote Config fetch/activate in the console | **UNVERIFIED** | deliberately out of scope for this pass |
| Firebase Hosting deploy | **UNVERIFIED** | needs `firebase login` (manual) |

No secret was found in the working tree or in any commit: no `AIza…` API key, no UUID debug token,
no committed `.env*`, no reCAPTCHA key (only `.env.example` placeholders). Nothing to rotate.

---

## 4. Manual verification: cloud request carries App Check

1. In `.env.local` set `VITE_FIREBASE_APPCHECK_DEBUG_TOKEN` to the UUID registered under
   **Firebase console → App Check → Apps → Manage debug tokens** (do not put it in git).
   `.env.local` also needs `VITE_APPCHECK_MODE=debug` for `npm run dev`.
2. `npm run dev` → open `http://127.0.0.1:5173`.
3. Diagnostic bar should read `App Check: Ready (debug)` and `Token: Yes`.
4. Paste a message, choose **Balanced**, click **Force Cloud**, then **Scan** and accept the consent modal.
5. DevTools → Network → filter `firebasevertexai`:
   - `POST https://firebasevertexai.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent…`
   - **Request Headers** must include `X-Firebase-AppCheck: <jwt>`
   - Response **200** with JSON containing `"outcome"`.
6. Expected console output: exactly one `[TrustLens]` log line for Remote Config (or a Remote Config
   notice) — and **no** App Check debug token printed by our code (the Firebase SDK itself prints the
   debug token on first run; copy it from there into the console step above).

Failure signatures:

| Symptom | Meaning |
|---|---|
| `402/403` with `X-Firebase-AppCheck` present | token invalid for this project (wrong project, token deleted) |
| `401` with no `X-Firebase-AppCheck` header | App Check never initialized — check `VITE_APPCHECK_MODE` and the token |
| `404` in the trace for both models | AI Logic not enabled / model not available to this project |
| `PERMISSION_DENIED` mentioning App Check | App Check enforcement is on but the token is unregistered |

---

## 5. Console checklist (the earlier 401)

1. **Register the debug token:** Firebase console → **App Check → Apps → (your web app) → Manage debug
   tokens → Add debug token** — paste the UUID, give it a name, save. Without this the debug token is
   rejected and the AI Logic call returns 401/403.
2. **Enforcement:** **App Check → APIs → Firebase AI Logic → Enforce** (enforcement on is the correct
   end state; it is what produces 401 when the token is missing).
3. **API key restrictions:** Google Cloud console → **APIs & Services → Credentials → (browser key)** →
   Application restrictions = *Websites*, and under *API restrictions* allow **Firebase App Check API**,
   **Firebase AI Logic API / Generative Language API**. A key restricted to unrelated APIs blocks the call.
4. **reCAPTCHA Enterprise key:** Google Cloud console → **Security → reCAPTCHA Enterprise → Create key**
   → platform *Website* → add domains `localhost` **and** `<project>.web.app` (and
   `<project>.firebaseapp.com`) → copy the **site key** into `VITE_RECAPTCHA_SITE_KEY`. reCAPTCHA keys
   are domain-restricted, so a key without the Hosting domain fails on production only.
5. **AI Logic enabled with the Gemini Developer API:** Firebase console → **Build → AI Logic → Get
   started** → *Gemini Developer API* backend (this is what `GoogleAIBackend` in `src/firebase.ts` uses).
6. **App Check registration for the Hosting site:** **App Check → Apps** must list the web app whose
   `appId` is in `.env.local` (a different project's appId is a common cause of 401).
7. **Wait ~5 minutes** after changing App Check enforcement/settings; the console caches.

---

## 6. Manual deploy (web)

```bash
# 1. Production env: .env.local must contain VITE_RECAPTCHA_SITE_KEY=<recaptcha enterprise site key>
#    (.env.web already forces VITE_APPCHECK_MODE=recaptcha for the web build)
npm run build:web                 # -> dist-web/
npx firebase-tools login          # interactive, one time
npx firebase-tools use <your-project-id>
npx firebase-tools deploy --only hosting
```

Then open `https://<project>.web.app`, and re-check the diagnostic bar: `Ready (recaptcha)`, `Token: Yes`.
Add `<project>.web.app` to the reCAPTCHA Enterprise key's allowed domains **before** deploying, otherwise
the first production scan fails App Check.

Chrome extension (not deployed anywhere — loaded unpacked):

```bash
npm run build:extension           # -> dist-extension/
# chrome://extensions -> Developer mode -> Load unpacked -> select dist-extension/
```

---

## 7. Extension: what works and what does not

| Capability | Status |
|---|---|
| Side panel UI, context-menu "Check with TrustLens AI" | **Expected to work** (not run here — UNVERIFIED) |
| Gemini Nano on-device via Firebase AI Logic | **Expected to work** in Chrome 138+ (UNVERIFIED) |
| Cloud inference via App Check **debug** provider | **Expected to work** if the debug token UUID is registered (UNVERIFIED) |
| Cloud inference via reCAPTCHA Enterprise | **Not possible** — MV3 forbids remote scripts, so reCAPTCHA cannot load on `chrome-extension://` |
| Any `eval`/remote script | **Not possible** — strict `extension_pages` CSP |

This is an honest platform limitation, not an app bug: the extension build forces
`VITE_APPCHECK_MODE=debug`, the hosted web build forces `recaptcha`.

---

## 8. Step 3 — build config, Remote Config, evaluation (30 Nov 2026)

### 8.1 Build config from a clean clone

`.env.web` and `.env.extension` are **tracked** (allow-listed as `!.env.web`, `!.env.extension`), so the
mode is not left to a developer's `.env.local`. Verified with a fresh clone + `npm ci` + both builds;
see §3 of the final report for the exact commands and exit codes.

### 8.2 Remote Config — what changed and why

| Area | Before | Now |
|---|---|---|
| SDK loading | static import, Firebase required to evaluate rules | **dynamic import** inside `initRemoteConfig`; rules engine and Node eval need no Firebase |
| Source label | anything non-cache was called "remote" (including the SDK's own defaults) | `remote` only when `Value.getSource() === "remote"` |
| Bad payload | kept previous rules but no UI signal | `lastError = REMOTE_PAYLOAD_REJECTED`, shown in the badge and the routing trace |
| Validation | no duplicate-id check | duplicates rejected; whole payload rejected on any failure |
| UI | version + source | version, source, rule count, `updatedAt`, warning, **Refresh rules** |
| Real-time | unguarded attempt | feature-detected `onConfigUpdate` (firebase 12.19.0 / @firebase/remote-config 0.9.2); stream failure non-fatal |

Tests: `tests/remote-config-eval.mjs`, 45 assertions, real module + mocked SDK.

### 8.3 Evaluation

`npm run eval` (tsx) over `eval/dataset.json`:
precision 0.933 · recall 0.583 · false-negative rate 0.417 · false-positive rate 0.045 · accuracy 0.761
(46 messages, 22 legit). Ten scams missed — listed individually in `eval/RESULTS.md`.

---

## 9. Verification status — Steps 3a/3b/3c

| Item | Status | Evidence |
|---|---|---|
| `.env.web` / `.env.extension` tracked | **VERIFIED** | `git ls-files`, `git check-ignore` |
| Fresh clone + `npm ci` + both builds | **VERIFIED** | see final report (exit codes) |
| Remote Config suite (45 assertions) | **VERIFIED** | `npm test` |
| Full test suite | **VERIFIED** | 120 assertions, 0 failures |
| Rules-only evaluation | **VERIFIED** | `npm run eval` → `eval/RESULTS.md` |
| `#/eval` page renders with dataset + consent gate | **VERIFIED** | rendered in the preview browser |
| `#/eval` full run in-browser (metrics/export) | **UNVERIFIED** | page render only; the run button was not executed to completion |
| Remote Config published template applied in a browser | **UNVERIFIED** | needs console publish |
| Remote Config inside unpacked extension | **UNVERIFIED** | needs Chrome |

---

## 10. Documentation and submission pass (30 Nov 2026)

| Item | Status | Evidence |
|---|---|---|
| `README.md` rewritten from the code (pitch, outcomes, Mermaid pipeline, AI Logic explanation, modes, Firebase products, safety claims, evaluation, setup, extension, test-every-path, limitations, structure) | **VERIFIED** | every relative link resolves except the two requested TODO placeholders |
| Firebase AI Logic citations in README | **VERIFIED** | `src/firebase.ts:272` (ONLY_ON_DEVICE), `:284` (ONLY_IN_CLOUD), `src/pipeline.ts:222/368/379` (`generateContent`) |
| Evaluation table matches `eval/RESULTS.md` | **VERIFIED** | 0.933 / 0.583 / 0.417 / 0.045 / 0.761; Nano+cloud cells left as TODO |
| `DEMO.md` 3-minute script + checklist + voice-over | **VERIFIED (text)** | timings total 180 s |
| `docs/SUBMISSION_CHECKLIST.md` + Devpost description draft | **VERIFIED (text)** | requirements mapped to file:line evidence |
| `npm run zip:extension` produces a valid archive | **VERIFIED** | extracted with PowerShell; manifest parses (v0.1.0, sidePanel+contextMenus, CSP present) |
| Screenshot placeholders resolve | **VERIFIED** | 4 PNGs at `docs/screenshots/` |
| README setup commands in a fresh clone | **VERIFIED** | see final report |
| Real screenshots, YouTube link, Hosting URL, eval Nano/cloud rows, GitHub About text | **UNVERIFIED / manual** | listed in the checklist |
| License detection on GitHub's About panel | **UNVERIFIED** | needs a page reload; text is canonical Apache-2.0 |

---

## 11. Phase 4 recall pass (30 Nov 2026)

| Item | Status | Evidence |
|---|---|---|
| Rules-only fallback returns `CANT_TELL` when no rule fired and no model ran | **VERIFIED** | `src/classify.ts` `classifyRulesOnly`; `src/pipeline.ts` imports it on every rules-only path (8 call sites, incl. the cloud-unparsable fallback) |
| `LOW_INDICATORS` only reachable with a model result | **VERIFIED** | `tests/phase4-eval.mjs` §4 (mock Nano returns LOW_INDICATORS) vs §3 (no model → CANT_TELL) |
| Bundled rules broadened to 12 rules / v1.2.0 | **VERIFIED** | `npm run eval`, `tests/phase4-eval.mjs` §5, `tests/remote-config-eval.mjs` |
| Remote Config demo push is newer than bundled | **VERIFIED** | `remote-config/scam_rules_v1.json` v1.3.0, 13 rules (`RULE_DIGITAL_ARREST` stays remote-only and is asserted to change behaviour) |
| Original dataset metrics improved | **VERIFIED** | 0.933/0.583/0.417/0.045/0.761 → 0.958/0.958/0.042/0.045/0.957 (1 FN, 1 FP) |
| Held-out set independent of the new patterns | **VERIFIED (process)** | `eval/holdout.json` written before the rule edits; its 6 misses are documented and left unfixed |
| Held-out metrics | **VERIFIED** | 1.000 precision / 0.600 recall / 0.400 FNR / 0.000 FPR / 0.800 accuracy (9 TP, 6 FN, 0 FP, 15 TN; 21 CANT_TELL) |
| `npm test` after the changes | **VERIFIED** | 154 assertions, all suites pass |
| Nano / cloud rows of the README table | **UNVERIFIED / manual** | still TODO_FILL_FROM_EVAL_PAGE; needs Chrome + App Check |
