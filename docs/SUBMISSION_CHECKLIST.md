# Devpost submission checklist — #BuildHybridAI 2026

Deadline: **30 Nov 2026, 2:00 PM PST** (1 Dec 2026, 3:30 AM IST). Verify each row yourself before submitting;
"evidence" says where to look, not that it is already done.

## Requirements

| # | Requirement | Status | Evidence / action |
|---|---|---|---|
| 1 | Public GitHub repo | ✅ | <https://github.com/pri-2025/TrustLens-AI> — open in a private window to confirm it is public. |
| 2 | Open-source license visible in the About section | ⚠️ **verify** | `LICENSE` is the full Apache-2.0 text (201 lines incl. appendix) and `package.json` says `"license": "Apache-2.0"`. GitHub must show **Apache-2.0** in About → if it still says "View license" or nothing, the detection has not refreshed; re-check after a minute, and as a last resort add `SPDX-License-Identifier: Apache-2.0` to the top of the LICENSE file. |
| 3 | Firebase AI Logic imported **and called at runtime** | ✅ | Import: `src/firebase.ts` lines 1–8 (`firebase/ai`: `getAI`, `GoogleAIBackend`, `getGenerativeModel`, `InferenceMode`) and 11 (`firebase/app-check`); Remote Config at `src/remoteConfig.ts` line 312. Calls: `getGenerativeModel(...ONLY_ON_DEVICE)` `src/firebase.ts:276`, `(...ONLY_IN_CLOUD)` `src/firebase.ts:293`, `generateContent` at `src/pipeline.ts:222` (cloud), `src/pipeline.ts:292` and `:463` (on-device). |
| 4 | App Check in use (debug tokens accepted) | ✅ / ⚠️ | Implemented with two explicit modes (`src/firebase.ts:133` debug provider, `:165` reCAPTCHA Enterprise) and a token awaited before any cloud call (`ensureAppCheckToken`, `src/firebase.ts:196`). **You must still** register a debug token in the console so a live cloud call returns 200 (see step 5 below). |
| 5 | ≤ 3-minute public YouTube demo, in English | ❌ **todo** | Script: [`DEMO.md`](../DEMO.md). Record, upload as **Public** or **Unlisted** (public is safer for judging), then replace `TODO_YOUTUBE_LINK` in the README. |
| 6 | Hosted URL (strongly encouraged) | ✅ | Live at <https://trustlens-ai-2325f.web.app> (mirror `…firebaseapp.com`), linked from the README header, redeployed with the current UI. App Check on that domain: `Ready (recaptcha)`, token acquired via the `TL-AI-Web` reCAPTCHA Enterprise key; a consented cloud scan completes. |
| 7 | Platform: Web (Chrome) with Gemini Nano via Firebase AI Logic | ✅ | Web app + Chrome MV3 side-panel extension (`public-extension/manifest.json`). |
| 8 | Text description | ✅ draft below | Paste into the Devpost form; adjust the links once 5 and 6 are done. |
| 9 | Project built during the submission period | ✅ | Single-repo history starting `Initial commit` → Phase 0 → this work; all commits dated within the hackathon window. |

## Devpost text description (~250 words)

**Tagline:** *Paste a suspicious payment message. Get a clear verdict, the evidence, and proof of what left your phone.*

> TrustLens AI is a privacy-first scam-message checker for payment fraud: fake KYC, OTP and UPI-PIN
> requests, refund and lottery bait, fake delivery fees, and "digital arrest" threats. It answers with one
> of four categorical outcomes — High Risk, Suspicious, Low Indicators, or Can't Tell — and never with a
> meaningless percentage. Every result shows the exact phrases that triggered each rule, a routing trace of
> which stages actually ran, the privacy status of the request, and concrete next steps.
>
> It is built on Firebase AI Logic hybrid inference. Gemini Nano runs on-device through Chrome's Prompt
> API for private scans, and cloud Gemini (`gemini-3.5-flash-lite`, falling back to `gemini-3.8-flash`) is
> available when the device can't run Nano. Privacy modes control routing: Local-only never touches the
> network; Balanced and Cloud-assisted ask for consent first and display the exact redacted text that would
> be sent. Because an automatic on-device-to-cloud fallback could silently leak a private message, the app
> deliberately uses explicit `ONLY_ON_DEVICE` and `ONLY_IN_CLOUD` models and orchestrates the tiers itself.
>
> Alongside AI Logic it uses App Check (debug provider for localhost and the extension, reCAPTCHA
> Enterprise for the hosted build), Remote Config as a versioned rules feed with a cloud kill switch and a
> per-session request cap, and Firebase Hosting. Scanned text is treated strictly as untrusted data, model
> output is schema-validated and grounded, and a deterministic high-risk combination can never be
> overridden by the model.
>
> On 46 synthetic messages (the development set) the rules tier reaches 0.958 precision and 0.958 recall after the rules iteration (v1.2.0); the held-out set (30 messages, never used for tuning) shows 1.000 precision at 0.600 recall with 0% FPR, and the misses are published.

**"Built with" list (Devpost tag field):**
`react` · `typescript` · `vite` · `firebase` · `firebase-ai-logic` · `gemini-nano` · `gemini` ·
`firebase-app-check` · `firebase-remote-config` · `firebase-hosting` · `chrome-extension` ·
`manifest-v3` · `privacy`

**New project statement:** *This project was created from scratch during the submission period for
#BuildHybridAI 2026; it is not a pre-existing project.*

## Manual items left for you

1. **Demo video link** — `README.md` still has `TODO_YOUTUBE_LINK` in the header. The hosting links are
   filled in with both Hosting domains (`trustlens-ai-2325f.web.app` and `trustlens-ai-2325f.firebaseapp.com`).
2. ~~Add real screenshots~~ — done: `docs/screenshots/` now holds real captures (`01-home.png`,
   `02-result.png`, `03-judge-tools.png`, `04-eval.png`).
3. ~~Fill the evaluation table~~ — done: the `#/eval` rows are measured, and the exports are kept in
   `eval/in-browser/`. Re-run `#/eval` if the rules or prompts change again.
4. **Register a debug token** (App Check → Apps → Manage debug tokens) so cloud runs return 200 instead of
   403, then confirm `Token: Yes` in the app.
5. **Publish the Remote Config parameters** (`scam_rules_v1`, `cloud_enabled`, `cloud_request_cap`) —
   see [`REMOTE_CONFIG_DEMO.md`](REMOTE_CONFIG_DEMO.md). Leave `cloud_enabled=true` for judging.
6. **Deploy to Hosting** and add the Hosting domain to the reCAPTCHA Enterprise key.
7. **GitHub repo settings → About:**
   - **Description:** `Privacy-first scam message checker: Gemini Nano on-device + Gemini cloud via Firebase AI Logic, with evidence, routing trace and a hard privacy gate.`
   - **Website:** your Hosting URL (`https://<project>.web.app`).
   - **Topics:** `firebase` `firebase-ai-logic` `gemini-nano` `gemini` `hybrid-inference` `app-check` `remote-config` `react` `typescript` `vite` `chrome-extension` `manifest-v3` `fraud-detection` `scam-detection` `privacy` `india` `upi`
8. **Submit on Devpost** with: repo URL, hosted URL, YouTube URL, the description above, the "Built with"
   list, and the platform answer *Web*.

## Judging criteria — where to point

| Criterion | What to show |
|---|---|
| **Technological implementation** | Two explicit AI Logic models (`ONLY_ON_DEVICE` / `ONLY_IN_CLOUD`) with app-controlled routing; consent + redaction gate; deterministic non-override invariant; App Check token awaited before egress; Remote Config rules feed with whole-payload rejection; 120 automated assertions. |
| **Design** | One screen: paste → verdict → evidence → trace → next steps; the trace is the product's identity; modes and caps are visible, not hidden. |
| **Potential impact** | Payment/impersonation scams hit first-time smartphone users hardest; the tool gives an explainable second opinion in Hinglish and English without uploading the message in Local-only mode. |
| **Quality of idea** | "Privacy policy decides routing, not the SDK" — the reason the app uses explicit inference modes instead of `prefer_on_device`, plus a visible attestation-based cloud gate. |
