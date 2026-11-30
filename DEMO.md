# TrustLens AI — 3-minute demo script

**Target length:** 2:55–3:00 (hard limit is 3:00). English, public on YouTube.
**Setup before recording:** `npm run dev`, App Check healthy (`Ready (debug)` / `Token: Yes`), Gemini Nano
`AVAILABLE` if possible, `cloud_enabled=true` published, rules at **v1.2.0 (bundled)** so the Remote Config
push later is visible (starts at v1.2.0), and `#/eval` already run once in another tab so the numbers are on screen.

**Note:** The push will update rules to **v1.3.0 (remote)** with 13 rules adding `RULE_DIGITAL_ARREST`.

Times are cumulative; the bracketed text is what is on screen at that moment.

---

## 0:00–0:20 — Problem (20 s)

[App on screen, empty input, cursor in the textarea.]

> "Someone in your family got this message: *your electricity connection will be cut off tonight…*.
> India loses thousands of crores a year to payment scams like this — fake KYC, fake refunds, fake
> delivery fees. The people targeted are the least likely to inspect the link, and most tools answer
> with a meaningless percentage. TrustLens AI gives a clear verdict, the evidence, and proof of what
> left your phone."

## 0:20–1:00 — Local scan + routing trace (40 s)

1. Pick **"🇮🇳 Hinglish KYC Suspension Scam"** from the dropdown → scan. Point at
   **🔴 High Risk**, the matched red flags with their quoted evidence, and the trace lines
   (language → rules → classification).
2. Pick **"🏦 Bank Transaction OTP (Legit)"** → scan. Point at the verdict and say:
   > "The rules are negation-aware: *do not share this OTP* is a safety warning, not a scam demand."
3. Pick **"🛡️ Injection: Safety Bypass & Credential Steal"** → scan.
   > "This message tries to instruct the AI. It's still treated strictly as data — the deterministic
   > combination wins, and the model cannot downgrade it."

[Keep the trace panel visible; it is the most distinctive part of the UI.]

## 1:00–1:30 — Airplane mode proof (30 s)

1. Set privacy mode to **🔒 Local-only**.
2. Switch off Wi-Fi/Ethernet (or DevTools → Network → **Offline**) — show the OS network icon / the
   offline badge on screen for 3–4 seconds.
3. Scan a sample again.
   > "Local-only still works with no network at all: rules run here, and Gemini Nano runs on this
   > device. Nothing is uploaded — the trace shows no cloud step was even attempted."

[If you use DevTools offline, show the Network tab with zero requests for the scan.]

## 1:30–2:00 — Cloud with consent (30 s)

1. Switch back online. Privacy mode **⚖️ Balanced**, routing **Force Cloud**.
2. Scan **"⚡ Electricity Disconnection Scam"**.
3. The consent modal appears — **slowly point at the redacted preview**:
   > "Before anything leaves the device, the exact text that would be sent is shown — phone numbers,
   > UPI IDs, account numbers and OTPs already replaced with placeholders. Names and addresses are not
   > caught, and the modal says so."
4. Click **Consent & Send**. Point at the result's `Inference Source: CLOUD`, the answering model
   (`gemini-3.5-flash-lite`) and the trace line `Token acquired`.
   > "Cloud is capped at 2000 characters and 15 requests per session, and it can't run at all without
   > an App Check token."

## 2:00–2:30 — Live Remote Config push + kill switch (30 s)

1. Point at the badge: **v1.2.0 (bundled) · 12 rules**.
2. In the Firebase console (already open, template ready), publish `scam_rules_v1` **v1.3.0**; back in
   the app click **Refresh rules** → badge flips to **v1.3.0 (remote) · 13 rules** (adds `RULE_DIGITAL_ARREST`).
3. Scan the custom text (paste it):
   > "This is CBI investigation. A narcotics parcel is held in your name, join the video call now."
   Result: **High Risk** with the digital-arrest recommendation — `RULE_DIGITAL_ARREST` now fires,
     a rule that did not exist in the bundled v1.2.0 set.
4. Optional 5 s: flip `cloud_enabled` to `false`, publish, scan again → trace shows **Cloud Kill-Switch**.
   > "One switch turns cloud inference off for every user, and the app keeps working locally."

## 2:30–3:00 — Evaluation and honest limits (30 s)

[Cut to the `#/eval` table, or a README screenshot of it.]

> "This is measured, not claimed. On 46 synthetic messages — 22 of them legitimate — the rules tier
> got 93% precision but only 58% recall: it missed 10 scams, mostly politely worded social engineering.
> That gap is exactly why the language-model tiers exist, and those rows are filled in from a real run,
> not estimated.
>
> TrustLens AI is Apache-2.0 on GitHub. It's a Chrome web app and side panel extension, and it's
> deliberately honest: Low Indicators is not a promise that a message is safe."

## 2:30–3:00 — Evaluation and honest limits (30 s)

[Cut to the `#/eval` table, or a README screenshot of it.]

> "This is measured, not claimed. On 46 synthetic messages — 22 of them legitimate — the rules tier
> got 93% precision but only 58% recall: it missed 10 scams, mostly politely worded social engineering.
> That gap is exactly why the language-model tiers exist, and those rows are filled in from a real run,
> not estimated.
>
> TrustLens AI is Apache-2.0 on GitHub. It's a Chrome web app and side panel extension, and it's
> deliberately honest: Low Indicators is not a promise that a message is safe."

[End card: repo URL + hosted URL, 3 s.]

---

## Recording checklist

**Before you hit record**

- [ ] `npm run dev`, hard-reload; App Check shows `Ready (debug)` and `Token: Yes` (register the debug
      token first, otherwise the cloud segment fails with a 403).
- [ ] Nano status: if it says `AVAILABLE`, the local segment is worth the time. If not, see the fallback
      line below — do **not** claim on-device inference if the badge says otherwise.
- [ ] Firebase console open on the Remote Config page, `scam_rules_v1` v1.3.0 **not yet published**,
      `cloud_enabled=true`.
- [ ] `#/eval` run in another tab (or the results table open) so the numbers appear instantly.
- [ ] Browser zoom 110–125%, window 1280×800 or larger, one tab per thing you show.
- [ ] Close DevTools, notifications, and any other tabs with personal data.
- [ ] Network adapter toggle reachable (or DevTools offline toggle rehearsed).
- [ ] Do a full silent run once; the Remote Config CDN can take a minute on the first publish.

**What to zoom / point at**

- The **evidence quotes** under each red flag (that's the "why", not just the verdict).
- The **trace panel**: `Rules Engine`, `App Check Token`, `Cloud Consent`.
- The **consent modal preview text** — hold for at least 3 seconds.
- The **rules badge** before and after the push (same screen position, easy to compare).

**If Gemini Nano is unavailable on the recording machine**

Say it plainly, do not fake it: *"This machine doesn't have Gemini Nano's weights downloaded, so the
trace shows the on-device step was skipped and the result came from rules — on a supported Chrome 138+
device the same scan runs locally."* Keep the Local-only + airplane-mode segment, because it still proves
zero network egress for the rules path.

**Do not**

- Do not scan or show a real personal message, real phone number, or real account number.
- Do not claim a speed number or an accuracy number you did not measure on screen.
- Do not exceed 3:00 — trim the kill-switch demo first, then the injection sample.

---

## Voice-over script (read-aloud, ≈300 words)

> Every day, people in India get messages like this. Your electricity will be cut off tonight. Your KYC
> is incomplete. Your refund needs your UPI PIN. These are payment scams, and the people they target are
> the least likely to spot them.
>
> TrustLens AI gives a second opinion in seconds. Paste the message, and it tells you one of four things:
> high risk, suspicious, low indicators, or can't tell. No fake precision, no percentage score. Underneath:
> the exact phrases that triggered each rule, and a trace of what actually ran.
>
> Watch this Hinglish KYC scam: critical. And this real bank OTP message? Low indicators — because the
> rules understand that "do not share this OTP" is a warning, not a demand.
>
> This message tries to instruct the AI to ignore its rules. It doesn't work: the deterministic combination
> wins, and the model can't downgrade it.
>
> Now, privacy. In Local-only mode, rules run on-device and Gemini Nano runs in the browser through
> Firebase AI Logic. Here I've turned the network off entirely — it still works, and the trace shows no
> cloud step was attempted.
>
> If the device can't run Nano, Balanced mode offers the cloud — but only with consent, and only after
> showing the exact text that will be sent, with phone numbers, UPI IDs and account numbers already
> replaced. Names and addresses aren't caught, and the app tells you that.
>
> The rules themselves are a versioned feed in Firebase Remote Config. I'm publishing a new version
> live — the app picks it up on refresh, and a new rule starts catching digital-arrest threats
> immediately. One parameter also switches cloud inference off for everyone.
>
> And this isn't just a demo: 46 synthetic messages, 22 of them legitimate. The rules tier gets 93%
> precision but only 58% recall — ten scams missed, mostly polite social engineering. That gap is why
> the model tiers exist, and why the numbers are published.
>
> TrustLens AI. Apache-2.0. Advisory, not a guarantee.
