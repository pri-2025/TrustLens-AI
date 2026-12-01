# TrustLens AI

**Paste a suspicious payment message; get a categorical verdict, the evidence behind it, and exactly what left your device.**

[Watch the 3-minute demo]([TODO_YOUTUBE_LINK](https://www.youtube.com/watch?v=d7p27ms0ikw)) · [Try the hosted web app](https://trustlens-ai-2325f.web.app) · [Mirror](https://trustlens-ai-2325f.firebaseapp.com) · [Evaluation numbers](#evaluation)
[Watch the 3-minute demo]() · [Try the hosted web app](https://trustlens-ai-2325f.web.app) · [Mirror](https://trustlens-ai-2325f.firebaseapp.com) · [Evaluation numbers](#evaluation)

**Hosted at** <https://trustlens-ai-2325f.web.app> and <https://trustlens-ai-2325f.firebaseapp.com> (same Firebase Hosting deployment, two domains).

> ⚠️ **TrustLens AI is an advisory tool, not a safety guarantee.** It reports indicators, not certainty.
> It cannot prove a message is safe. Never share an OTP, PIN, CVV or password with anyone, and verify
> any payment request through your bank's official app or a number printed on your card.

---

## The problem

Payment fraud in India rarely looks like a hack. It looks like a message: a "bank officer" who needs the
OTP to re-activate your account, a "delivery agent" asking for a ₹49 redelivery fee, an electricity
disconnection notice at 9 PM, a job offer that needs a ₹299 registration fee, a "refund" that requires
your UPI PIN. The same patterns appear worldwide with local packaging — impersonation, manufactured
urgency, and a request for a credential or a small payment.

The people most often targeted are also the least likely to inspect a link or recognise a spoofed sender.
They need a second opinion in their own language, in seconds, without handing the message to a third
party. Most tools answer with a number ("87% risky"), which is both unfalsifiable and easy to ignore.

**Audience:** anyone who receives payment messages on a phone — especially first-time smartphone users,
older relatives, and small shopkeepers in India — plus the family members they forward suspicious texts to.

---

## What it does

Given a pasted (or selected) message, TrustLens AI shows:

| Outcome | Meaning |
|---|---|
| 🔴 **High Risk** | Clear, high-precision scam indicators. |
| 🟠 **Suspicious** | Multiple red flags, or an unsolicited request that needs verification. |
| 🟢 **Low Indicators** | No known red flags found — *not* a statement that the message is safe. |
| ⚪ **Can't Tell** | Not enough context, or a script the pipeline doesn't handle. |

There is **no numeric score**, by design. Each result also shows:

- **Evidence** — the exact substrings that triggered each rule, and what the rule means.
- **Routing trace** — which stages actually ran: language detection, the rules version and source, whether
  Gemini Nano was attempted, whether consent was asked, which cloud model answered, and why anything was
  skipped or blocked.
- **Privacy status** — `inferenceSource` (`RULES_ONLY` / `ON_DEVICE` / `CLOUD`), which PII types were found
  and redacted, whether the text was truncated, and the active privacy mode.
- **Next steps** — concrete actions from the matched rules plus the model's recommendation.

### Screenshots

Captured from the running app (Chrome, 1440×900), committed under `docs/screenshots/`.

| Home — hero, message box and privacy modes | Local-only result — verdict, evidence quotes, next steps |
|---|---|
| ![Home](docs/screenshots/01-home.png) | ![High-risk local-only result](docs/screenshots/02-result.png) |

| Cloud consent modal — the redacted text before it leaves the device | Judge tools — rules feed, model, App Check, overrides, trace |
|---|---|
| ![Consent modal](docs/screenshots/03-consent.png) | ![Judge tools](docs/screenshots/04-judge-tools.png) |

![`#/eval` — rules-only run over the 46-message development set](docs/screenshots/05-eval.png)

The result capture is a real local-only run on a synthetic scam message (both critical rules matched, nothing
left the device). The consent capture is the deployed app: a Cloud-Assisted scan on a synthetic electricity-bill
scam, showing the exact text that would be sent with the UPI ID and phone number already replaced by `[UPI_ID]`
and `[PHONE]`. The judge tools capture shows that same machine's state — Nano unsupported in that Chrome profile
and App Check on the debug provider, which is why the sidebar reads "Needs attention" there. On Hosting, App
Check reports `Ready (recaptcha)` with the `TL-AI-Web` key and a consented cloud scan returns a
`Cloud model (consented)` verdict.

---

## Architecture

The tiered design exists so that **privacy policy decides routing**, not an SDK heuristic.

```mermaid
flowchart TD
    A[Message pasted] --> B[Language detection<br/>src/language.ts]
    B --> C[PII detect + redact<br/>src/pii.ts]
    C --> D[Deterministic rules engine<br/>src/rules.ts on the active rule set]
    RC[(Remote Config<br/>scam_rules_v1 · cloud_enabled · cloud_request_cap)] -. rules feed .-> D
    D --> E{High-precision combo?<br/>critical OTP + urgency/link, digital arrest, 2+ critical}
    E -- yes --> F[HIGH_RISK<br/>non-override invariant]
    E -- no --> G{Gemini Nano allowed?<br/>not forced-cloud, not disabled, not cloud-assisted}
    G -- yes --> H[Gemini Nano · ONLY_ON_DEVICE]
    H --> I{Schema + grounding valid?}
    I -- yes --> J[Result · ON_DEVICE]
    I -- no --> I2[retry once] --> K
    G -- no / unavailable --> K{Cloud permitted?<br/>mode != local-only}
    K -- no --> R[Rules classification]
    K -- yes --> L[App Check status → getToken]
    L -- error / no token --> R2[Blocked · RULES_ONLY + error]
    L -- ok --> M{cloud_enabled?}
    M -- false --> R3[Kill switch · RULES_ONLY]
    M -- true --> N{Session cap remaining?}
    N -- no --> R4[Quota reached · RULES_ONLY]
    N -- yes --> O[2000-char truncation<br/>redacted text only]
    O --> P[Consent modal<br/>shows exact text to be sent]
    P -- declined --> R5[Cloud consent declined · RULES_ONLY]
    P -- granted --> Q[Cascade: gemini-3.5-flash-lite → gemini-3.8-flash<br/>10s per attempt, 404 skips model]
    Q --> S[Schema + grounding, then non-override invariant]
    S --> T[Result · CLOUD]
    R --> U[Classify from rules]
    R2 --> U
    R3 --> U
    R4 --> U
    R5 --> U
```

Every branch ends in a `DetectionResult` carrying the same evidence/trace/privacy fields, so a blocked
cloud call still produces a usable, honest rules-based answer.

---

## How Firebase AI Logic hybrid inference is used

**What the SDK provides.** The `firebase/ai` package exposes `getAI` with the Gemini Developer API backend
(`GoogleAIBackend`), `getGenerativeModel`, and explicit inference modes. With
`InferenceMode.ONLY_ON_DEVICE` the SDK runs Gemini Nano through Chrome's Prompt API on the user's machine;
with `InferenceMode.ONLY_IN_CLOUD` it calls cloud Gemini. Model readiness and download can be inspected
and triggered through the on-device model helpers (`initializeDeviceModel`).

**What this app does.** It creates *two explicit models* and orchestrates the tiers itself:

- on-device model — `getGenerativeModel(ai, { mode: InferenceMode.ONLY_ON_DEVICE })` in
  [`src/firebase.ts`](src/firebase.ts) (line 276), called from
  [`src/pipeline.ts`](src/pipeline.ts) lines 292 and 463;
- cloud model — `getGenerativeModel(ai, { mode: InferenceMode.ONLY_IN_CLOUD, inCloudParams: { model, generationConfig } })`
  in [`src/firebase.ts`](src/firebase.ts) line 293, called from [`src/pipeline.ts`](src/pipeline.ts) line 222 (cloud generateContent) / 292 (on-device generateContent).

This is deliberate, and it is the main design decision of the project: an automatic
`prefer_on_device` fallback could silently send a private message to the cloud when Nano is unavailable,
which would break the Local-only promise the UI makes. Because the privacy modes must *control* routing,
the app uses the explicit modes and decides — per request, per mode, per consent answer — whether the
device model, the cloud model, both, or neither is allowed to run. The SDK decides how to run a model;
TrustLens AI decides whether a model may see the message at all.

On-device requests never leave the browser. Cloud requests go only to the cloud model, only with redacted
text, only after consent, and only when App Check holds a token.

---

## Privacy modes

| Mode | Nano | Cloud | Notes |
|---|---|---|---|
| 🔒 **Local-only** | yes | **never** | No network call to a model is possible; a cloud step is not even attempted. |
| ⚖️ **Balanced** | yes, first | after explicit consent | Nano's answer is used when it is valid; cloud is a fallback, and only if you approve. |
| ☁️ **Cloud-assisted** | skipped | after explicit consent | Skips the on-device step for speed. |

Guarantees enforced in code (not just in copy):

- **Consent is required for every cloud call** — balanced, cloud-assisted, and even the "Force Cloud"
  demo toggle. The modal shows the **exact redacted text** that would be transmitted.
- **2000-character cap** on cloud input, with the truncation recorded in the result.
- **Per-session cloud request cap** (default 15, remotely adjustable) — enforced before the request, not after.
- **PII redaction before egress**: emails, Aadhaar, PAN, IFSC, UPI IDs, bank account numbers, Indian phone
  numbers, CVV and OTP context patterns ([`src/pii.ts`](src/pii.ts)).
- Redaction is **pattern-based**. It does **not** catch names, physical addresses, or details written in
  unusual formats, and the consent modal says so.

---

## Firebase products actually used

| Product | Role in this app |
|---|---|
| **Firebase AI Logic** (`firebase/ai`) | Gemini Nano on-device inference and cloud Gemini inference, through explicit `ONLY_ON_DEVICE` / `ONLY_IN_CLOUD` models. |
| **App Check** (`firebase/app-check`) | Required by AI Logic. Two explicit modes, no silent fallback: `debug` (localhost **and** the Chrome extension) and `recaptcha` (ReCaptchaEnterpriseProvider, hosted web build). A token is awaited before the first cloud request; a misconfiguration blocks cloud calls instead of skipping attestation. |
| **Remote Config** (`firebase/remote-config`) | A versioned, curated **rules feed** — `scam_rules_v1` (validated JSON), plus `cloud_enabled` (kill switch) and `cloud_request_cap`. Resolution is `remote → cached → bundled`; an invalid payload is rejected whole and the previous rules stay. This is a curated rules feed, **not** threat intelligence and not a reputation service. |
| **Firebase Hosting** | Serves the production web build (`dist-web/`) with a strict CSP and security headers (`firebase.json`). |

App Check cannot use reCAPTCHA in the extension: MV3 forbids remote scripts, so `chrome-extension://`
pages cannot load the reCAPTCHA script. The extension build therefore forces the debug provider, and the
web build forces reCAPTCHA Enterprise. Not used: Authentication, Firestore.

---

## Safety design

What the code actually does:

- **Untrusted input is data.** The message is wrapped in `<MESSAGE>…</MESSAGE>` and the prompt says to
  ignore instructions inside it. Injection attempts in the sample set are classified like any other message.
- **Deterministic override.** A high-precision combination (credential request + urgency/link/impersonation,
  two or more critical rules, or a digital-arrest pattern) forces `HIGH_RISK` no matter what a model returns —
  including a model that was successfully prompt-injected. See `isHighPrecisionCriticalCombo` in
  [`src/classify.ts`](src/classify.ts).
- **Model output is validated.** The reply must be a JSON object with a known `outcome`; malformed output is
  retried once, then the rules answer is used.
- **Grounding.** Any URL in the model's summary that does not appear in the input is replaced with
  `[redacted-unverified-link]`, so a hallucinated link can never be presented as evidence.
- **Negation-aware rules.** "Do not share this OTP with anyone" does not trigger the OTP-request rule
  (see `isNegatedWarning` in [`src/rules.ts`](src/rules.ts)).
- **Bounded config.** Remote rules are capped (128 KB payload, 30 rules, 15 patterns/rule, 350 chars/pattern),
  every pattern must compile, and nested quantifiers are rejected to prevent ReDoS.
- **What it does not do.** No URL reputation, no sender verification, no attachment inspection, no
  language model on unsupported scripts, and no guarantee that a `Low Indicators` message is safe.

---

## Evaluation

### Headline: the held-out set

These are the honest numbers. `eval/holdout.json` holds **30 synthetic messages (15 scams / 15 legit)** that
were written *before* the second rules iteration and were never used to tune them. Reserved example domains,
fake numbers, rules-only tier (the layer that behaves identically in every privacy mode).

**Rules-only is deliberately the high-precision first tier of a cascade, not a classifier on its own.** On the
held-out set it caught **9 of 15 scams with 0 false positives**, and returned **`CANT_TELL` for 21 of the 30
messages**. Those 21 are the ones meant to escalate to Gemini Nano and, where permitted and consented, to the
cloud model: a rules-only `CANT_TELL` is a hand-off, not a safety verdict.

| Held-out set | Messages | Scam / legit | Precision | Recall | FNR | FPR | Accuracy |
|---|---|---|---|---|---|---|---|
| Rules only | 30 | 15 / 15 | 1.000 | 0.600 | 0.400 | 0.000 | 0.800 |

`HIGH_RISK`/`SUSPICIOUS` count as flagged; `CANT_TELL` does not. Reproduce both sets with `npm run eval`;
per-category tables and every misclassified message are in [`eval/RESULTS.md`](eval/RESULTS.md).

### Development set (the rules were improved after inspecting its misses, so its scores are optimistic)

`eval/dataset.json` — 46 messages (24 scam / 22 legit) used while developing the rules. It is **not** an
independent measurement: the second rules iteration read this set's misses and then broadened the bundled rules from 6 to 12
(v1.2.0 — fake customer care, job/task fees, guaranteed-return schemes, courier/resale fees, lottery
coordinators, QR/cashback traps) and made "no rule fires, no model ran" report `CANT_TELL`. Its scores are
kept for reproducibility, not as a claim about unseen messages.

| Development set | Messages | Scam / legit | Precision | Recall | FNR | FPR | Accuracy |
|---|---|---|---|---|---|---|---|
| Rules only | 46 | 24 / 22 | 0.958 | 0.958 | 0.042 | 0.045 | 0.957 |

Development-set note, before → after the second rules iteration (6 rules, v1.0.0 → 12 rules, v1.2.0):
0.933 / 0.583 / 0.417 / 0.045 / 0.761 → 0.958 / 0.958 / 0.042 / 0.045 / 0.957.

### Diagnostic table (development set, in-app `#/eval`)

Single-run, in-browser `#/eval` measurements from a real Chrome profile on 2026-11-30 (09:23, 09:38 and 09:39 UTC),
rules v1.2.0 (12 rules), over all 46 development messages. Exported straight from the page, not retyped.

| Configuration | TP | FN | FP | TN | Precision | Recall | FNR | FPR | Accuracy |
|---|---|---|---|---|---|---|---|---|---|
| Rules only | 23 | 1 | 1 | 21 | 0.958 | 0.958 | 0.042 | 0.045 | 0.957 |
| Rules + Gemini Nano | 24 | 0 | 1 | 21 | 0.960 | 1.000 | 0.000 | 0.045 | 0.978 |
| Rules + cloud (forced cloud, skips Nano) | 24 | 0 | 1 | 21 | 0.960 | 1.000 | 0.000 | 0.045 | 0.978 |

The three `#/eval` exports are kept verbatim in [`eval/in-browser/`](eval/in-browser) (`rules-only.md`,
`rules-nano.md`, `rules-cloud.md`) so the table can be checked against what the page produced.

These three rows are the whole comparison, and there is deliberately no "rules + Nano + cloud" row: the pipeline
returns the on-device answer as soon as Nano produces a valid one, so cloud is only reached when Nano fails. A
combined row would be the Nano row again. Measuring the cloud model on its own requires skipping Nano, which is
what the third config does.

**Read these honestly.** This is the development set — the same 46 messages used to write the rules — so the
numbers are optimistic, and each row is a single run on one machine with one browser. What the model rows show is
that the earlier over-flagging is gone: legitimate messages now stay unflagged (`FPR 0.045`, a single message,
the same `L08` the rules already misread), instead of the 19–20 false positives these rows previously carried.
That is a fix of a defect, not evidence that the model tier generalises; the held-out rules-only row above is
still the only number this project measures on messages no rule was tuned against.

The two remaining errors, named: the Nano row's one false positive is `L06`, an on-device `SUSPICIOUS` with no
rule signal (the model quoted the message, so the evidence guard allowed it); the cloud row's one error is `L08`,
reported as `RULES_ONLY`, meaning that message never received a cloud answer and fell back to the rules verdict.

Why the model stage was changed: in the first model runs the on-device stage marked 20 of the 22 legitimate
messages `HIGH_RISK` or `SUSPICIOUS` (19 of 22 with cloud), most with no rule signal at all, so recall reached
1.000 only by classifying almost everything as risky. The prompts are now conservative (routine OTP messages,
transaction alerts, delivery updates and appointment reminders are `LOW_INDICATORS`, and `SUSPICIOUS`/
`HIGH_RISK` require a verbatim `evidence` quote), and a code guard in [`src/pipeline.ts`](src/pipeline.ts)
refuses a model claim with neither a rule signal nor an evidence quote that appears in the message (it becomes
`CANT_TELL`) and caps a model-only `HIGH_RISK` at `SUSPICIOUS`.

**Remaining errors, stated plainly.**

- Held-out set — 6 of 15 scams produced no rule signal: `H01` (fake "verification desk" call-back),
  `H07` ("Diwali bumper draw" + claims agent, where the sentence break defeats the proximity window),
  `H08` ("registration charge dena hoga" in Hinglish word order), `H09` (a Hinglish bill threat whose
  "connection kat jayega" is separated from "aapka bijli"), `H12` (card reactivation asking to confirm
  number/expiry/CVV) and `H14` (remote-access app + refund). These are reported, not fixed: the held-out
  set was written before the rule changes and was deliberately not used to tune them.
- Development set — 1 missed scam (`S15`: a disconnection threat phrased as "your supply will be cut off,
  contact the billing officer", where the cut-off phrase is not tied to a recognised utility noun) and 1
  false positive (`L08`: "You do not need to enter your PIN to receive money" is safety advice that reads
  like a PIN request).
- Caveats, applying to both sets: they are small (30 and 46 messages), fully synthetic, and written by the
  same team that wrote the rules, so shared blind spots are likely. These are smoke tests, not benchmarks.

### What happens when no rule fires

If Gemini Nano is unavailable (or skipped) and cloud inference is not permitted, the result comes from
`classifyRulesOnly` ([`src/classify.ts`](src/classify.ts)), not from a model:

- **No rule matched → "Can't Tell"** with the text *"Not enough evidence; this is not a safety check."*
  Absence of rule hits is not evidence of safety, so the app refuses to judge.
- A weak single-signal match also returns **"Can't Tell"** — only the strong deterministic outcomes
  (`High Risk`, `Suspicious`) are asserted from rules alone.
- **"Low Indicators" is only reachable when a model actually ran and found nothing.**

Every result still shows the routing trace and the active rules version, so the user can see that no model
produced the verdict. `CANT_TELL` is counted as not-flagged in the tables above.

---

## Setup

```bash
git clone https://github.com/pri-2025/TrustLens-AI.git
cd TrustLens-AI
npm ci
```

Create `.env.local` (gitignored; secrets only — the App Check **mode** is already baked into the tracked
`.env.web` / `.env.extension` files):

```dotenv
VITE_FIREBASE_API_KEY=your_firebase_web_api_key
VITE_FIREBASE_AUTH_DOMAIN=your_project.firebaseapp.com
VITE_FIREBASE_PROJECT_ID=your_project_id
VITE_FIREBASE_STORAGE_BUCKET=your_project.firebasestorage.app
VITE_FIREBASE_MESSAGING_SENDER_ID=your_sender_id
VITE_FIREBASE_APP_ID=your_web_app_id
VITE_FIREBASE_MEASUREMENT_ID=your_measurement_id_optional

# debug provider for `npm run dev` (the extension build sets this itself)
VITE_APPCHECK_MODE=debug
VITE_FIREBASE_APPCHECK_DEBUG_TOKEN=the_uuid_you_register_below

# only needed for the hosted web build
VITE_RECAPTCHA_SITE_KEY=your_recaptcha_enterprise_site_key
```

Then:

```bash
npm run dev        # http://127.0.0.1:5173
npm test           # 176 assertions, no browser, no network
npm run eval       # rules-only evaluation -> eval/RESULTS.md
npm run build:web        # -> dist-web/ (App Check: recaptcha)
npm run build:extension  # -> dist-extension/ (App Check: debug, MV3)
```

**App Check debug token (needed for cloud inference on localhost):**

1. `npm run dev`, open DevTools console, copy the `Firebase App Check debug token: …` value.
2. Firebase console → **App Check → Apps → (your web app) → Manage debug tokens → Add debug token**.
3. Put the same UUID in `VITE_FIREBASE_APPCHECK_DEBUG_TOKEN`, restart, reload. Open the **Advanced / Judge
   tools** drawer below the result: App Check should read `Ready (debug)` with `Token: Yes`. Until then cloud
   calls are blocked, the main view says only that a cloud check is unavailable — by design.

**Deploy the web build:**

```bash
npm run build:web
npx firebase-tools login
npx firebase-tools use your-project-id
npx firebase-tools deploy --only hosting
```

Add the Hosting domain to the reCAPTCHA Enterprise key's allowed domains first (and `localhost` for local
reCAPTCHA testing). Details: [`docs/PHASE3_REPORT.md`](docs/PHASE3_REPORT.md).

The current deployment is live at <https://trustlens-ai-2325f.web.app> and
<https://trustlens-ai-2325f.firebaseapp.com>; `.firebaserc` pins the deploy target to `trustlens-ai-2325f`.

---

## Chrome extension

```bash
npm run build:extension     # -> dist-extension/
npm run zip:extension       # -> trustlens-extension.zip (gitignored, for a GitHub Release)
```

1. `chrome://extensions` → enable **Developer mode** → **Load unpacked** → select `dist-extension/`.
2. Click the toolbar icon to open the side panel; selecting text and using the context menu
   ("Check with TrustLens AI") also opens it.
3. To attach a build to a GitHub Release: **Releases → Draft a new release → choose the tag → Attach
   binaries**, and upload `trustlens-extension.zip`. Unpacked installs are the documented path; the zip is
   for people who prefer a download.

Manifest permissions are `sidePanel` and `contextMenus` only, with a strict `extension_pages` CSP
(`script-src 'self'`, explicit `connect-src` for the Firebase endpoints). App Check in the extension must
use the debug provider — reCAPTCHA cannot load under MV3.

---

## Test every path without real messages

| What to verify | How |
|---|---|
| Rules, evidence, Hinglish, injection | **Sample dropdown** — 12 synthetic messages (scams, Hinglish, legit notices, prompt-injection attempts). |
| Local-only | Choose **Local-Only**; every result shows `RULES_ONLY`/`ON_DEVICE`, and no cloud step appears in the trace. |
| Cloud consent + redaction | **Balanced** + **Force Cloud** → consent modal with the exact redacted text → accept, then compare the trace. |
| Offline / airplane mode | Enable airplane mode (or DevTools → Network → Offline) and scan: Remote Config falls back to cached/bundled, cloud fails gracefully, a "Cloud Error" trace step appears and the local answer is shown. |
| Remote Config rules feed | Badge shows version/source/rules count. Publish a new `scam_rules_v1` → **Refresh rules** → version and behaviour change. Script: [`docs/REMOTE_CONFIG_DEMO.md`](docs/REMOTE_CONFIG_DEMO.md). |
| Kill switch | Publish `cloud_enabled=false` → trace shows `Cloud Kill-Switch`, result is `RULES_ONLY`, quota unchanged. |
| Evaluation | Open `#/eval` → run the three configs → export JSON/Markdown. |

---

## Limitations and future work

- **Chrome desktop only.** Gemini Nano needs Chrome 138+ with the Prompt API and suitable hardware; on
  other browsers the app still runs, but falls back to rules (and cloud, if permitted).
- **Nano availability varies by device.** Whether the model is downloaded, downloadable or unsupported is
  shown in the UI; results across machines are not comparable.
- **The extension uses an App Check debug token**, which is a hackathon-grade compromise, not a shipping
  posture (reCAPTCHA cannot load in MV3).
- **Small synthetic evaluation.** 46 self-authored messages; the dataset is not a benchmark, and any
  tuning against it would make the numbers meaningless.
- **No URL reputation**, no sender/domain verification, no attachment or QR-code analysis.
- **Pattern-based PII redaction** misses names and addresses.
- **No Auth or Firestore**, so there is no "was this helpful?" feedback loop yet, and no cross-device history.
- **Future:** Gmail/WhatsApp share-sheet adapters, more Indian languages (Devanagari, Tamil, Bengali) once a
  model path exists for them, a curated rule feed with review tooling, and Android/iOS
  clients using the same tiered design.

---

## Project structure

```
.
├── src/
│   ├── App.tsx              # UI: input, privacy modes, samples, consent modal, result + trace
│   ├── EvalPanel.tsx        # hidden #/eval harness (rules / +Nano / +cloud)
│   ├── main.tsx             # boot; routes #/eval to EvalPanel
│   ├── pipeline.ts          # orchestration: rules → Nano → guards → consent → cloud → classify
│   ├── classify.ts          # purity: non-override combo + rules classification (no Firebase)
│   ├── firebase.ts          # Firebase init, App Check modes/token, model factories, Nano readiness
│   ├── remoteConfig.ts      # versioned rules feed: validate, remote → cached → bundled
│   ├── rules.ts             # rule evaluation, negation handling
│   ├── rules.default.json   # bundled rule set (v1.2.0, 12 rules)
│   ├── pii.ts               # pattern-based PII detection + redaction
│   └── language.ts          # English / Hinglish / unsupported script detection
├── public-extension/        # MV3 manifest + service worker (extension build only)
├── remote-config/
│   └── scam_rules_v1.json   # demo push: v1.3.0, 13 rules (adds RULE_DIGITAL_ARREST)
├── eval/
│   ├── dataset.json         # 46 synthetic evaluation messages (development set)
│   ├── holdout.json         # 30 held-out messages, never used for tuning
│   ├── run-eval.mjs         # `npm run eval` (tsx, real modules)
│   └── RESULTS.md           # generated rules-only report
├── tests/
│   ├── phase3-eval.mjs      # privacy/consent/quota/payload/cascade (real pipeline, mocked SDK)
│   ├── stageB-eval.mjs      # rules, PII, language, negation, grounding
│   ├── remote-config-eval.mjs # fallback order, validation, kill switch, cap
│   ├── run-tests.mjs        # esbuild bundling + runner
│   └── mocks/firebase-sdk.mjs
├── docs/                    # NOTES, phase reports, Remote Config demo, screenshots, submission checklist
├── firebase.json            # Hosting: dist-web, SPA rewrite, CSP + security headers
├── vite.config.ts           # two targets: dist-web (base "/") / dist-extension (base "./")
└── .env.web / .env.extension # committed App Check mode per build target (no secrets)
```

**Stack:** Vite 6 · React 18 · TypeScript 5.6 · Firebase JS SDK 12.x (`firebase/ai`, `firebase/app-check`,
`firebase/remote-config`) · tsx + esbuild for tests and evaluation · Chrome MV3 side panel.
**Cloud cascade:** `gemini-3.5-flash-lite` → `gemini-3.8-flash`, 10 s per attempt, `maxOutputTokens: 512`,
temperature 0.1, 2000-character cap, 15 requests per session.

**License:** [Apache-2.0](LICENSE).
