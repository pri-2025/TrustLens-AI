# Remote Config — live demo push and rollback

Everything here is a **console** action; no code change is needed to demonstrate a rules update.
The app resolves rules as **remote → cached → bundled** and always keeps working if the fetch fails.

---

## 0. What the three parameters do

| Parameter | Type | Default | Effect |
|---|---|---|---|
| `scam_rules_v1` | String (JSON) | bundled `src/rules.default.json` | Rule definitions. Rejected **whole** if any rule fails validation; the previous rules stay active. |
| `cloud_enabled` | Boolean | `true` | Kill switch. `false` blocks every cloud call (local rules still answer). |
| `cloud_request_cap` | Number | `15` | Per-session cloud request cap. |

Validation limits (enforced in `src/remoteConfig.ts`): payload ≤ 128 KB, ≤ 30 rules, ≤ 15 patterns per
rule, ≤ 350 chars per pattern, unique rule ids, severity ∈ {critical, high, medium, low}, every pattern
must compile, and nested quantifiers (`(a+)+`, `(.*)*`) are rejected to prevent ReDoS.

---

## 1. Create the parameters (one time)

1. Open <https://console.firebase.google.com> → your project → **Build → Remote Config**.
2. Click **Add parameter** and create each one:
   - **`scam_rules_v1`** — Data type **String**; Default value: paste the whole contents of
     `remote-config/scam_rules_v1.json` (v1.2.0, 12 rules, bundled) → push **v1.3.0** (13 rules, remote, adds `RULE_DIGITAL_ARREST`).
   - **`cloud_enabled`** — Type **Boolean**; Default `true`.
   - **`cloud_request_cap`** — Type **Number**; Default `15`.
3. Click **Publish changes**.

After the first publish the rules badge in the app should read **`v1.1.0 (remote)` · 7 rules**.
Before publishing it reads **`v1.0.0 (bundled)` · 6 rules** — that difference is the demo.

> Note: the app only labels a payload `remote` when the SDK reports `Value.getSource() === "remote"`.
> If the template is not published, the badge stays `bundled`/`cached` instead of pretending.

---

## 2. Live demo push (what to click during the recording)

1. Start the app (`npm run dev`) and note the badge: `v1.0.0 (bundled)`.
2. In the app, paste this text and scan it — with the bundled rules it is classified without the new rule:
   > "This is CBI investigation. A narcotics parcel is held in your name, join the video call now."
3. In the console, edit `scam_rules_v1`, change `rulesVersion` to `1.3.0`, and **Publish changes**.
4. Back in the app, click **Refresh rules** (or wait for the real-time stream to push it).
5. Badge now shows `v1.3.0 (remote)`; the routing trace has a `Rules Engine` line naming the version,
   source, rule count and `updatedAt`. Re-scan the same text: `RULE_DIGITAL_ARREST` now fires (it is the
   13th rule, not present in the bundled v1.2.0 set) and the outcome is HIGH_RISK with the digital-arrest recommendation.

## 3. Kill-switch demo (30 seconds)

1. Set `cloud_enabled` to **false**, **Publish**.
2. In the app choose **Balanced** + **Force Cloud** and scan.
3. The trace shows `Cloud Kill-Switch`; result is `RULES_ONLY`; quota is untouched. No network call is made.
4. Set it back to **true** and publish.

## 3b. Rollback table (new)

| Goal | Do this |
|---|---|
| Undo a rules change | Remote Config → **Version history** → pick the previous version → **Roll back** → **Publish**. |
| Disable cloud instantly (safest emergency lever) | Set `cloud_enabled` = `false`, publish. Clients pick it up on next launch/refresh. |
| Force clients back to bundled rules | Delete the `scam_rules_v1` parameter (or publish JSON that fails validation) **and** have the tester clear site data — otherwise the cached copy (tier 2) stays active by design. `clearCachedRules()` is exposed for a dev console call. |
| Full local reset | DevTools → Application → Local Storage → delete `trustlens_cached_rules_v1`, reload.

## 4. Bad-payload demo (proves whole-payload rejection)

1. Publish `scam_rules_v1` with a broken pattern, e.g. replace one pattern with `"[a-z("`.
2. Click **Refresh rules**.
3. Nothing breaks: the badge keeps the previous version, shows `⚠ REMOTE_PAYLOAD_REJECTED`, and the
   trace includes `Config Warning: REMOTE_PAYLOAD_REJECTED: keeping the last valid rule set`.
4. Re-publish the good JSON.

## 5. Rollback

| Goal | Do this |
|---|---|
| Undo a rules change | Remote Config → **Version history** → pick the previous version → **Roll back** → **Publish**. |
| Disable cloud instantly (safest emergency lever) | Set `cloud_enabled` = `false`, publish. Clients pick it up on next launch/refresh. |
| Force clients back to bundled rules | Delete the `scam_rules_v1` parameter (or publish JSON that fails validation) **and** have the tester clear site data — otherwise the cached copy (tier 2) stays active by design. `clearCachedRules()` is exposed for a dev console call. |
| Full local reset | DevTools → Application → Local Storage → delete `trustlens_cached_rules_v1`, reload. |

## 6. Cache and timing facts

- Cache key: `trustlens_cached_rules_v1` in `localStorage` (extension pages use the same origin storage).
- `minimumFetchIntervalMillis` = 300000 (5 min) for normal fetches; **Refresh rules** sets it to `0`
  so it fetches immediately. Publishing does not force a client fetch — the button (or a reload) does.
- Real-time updates use `onConfigUpdate` from the installed SDK (`firebase` 12.19.0 /
  `@firebase/remote-config` 0.9.2). The stream is feature-detected and its failure is non-fatal
  (it logs `remoteconfig/stream-error` and manual refresh keeps working).
- Console template changes can take a few minutes to reach the CDN; `Refresh rules` retries the fetch.

## 7. Extension note

The extension build (`npm run build:extension`) uses the same code path. Remote Config needs
`https://firebaseremoteconfig.googleapis.com` and `https://firebaseremoteconfigrealtime.googleapis.com`
in `connect-src` — both are in `public-extension/manifest.json`. Fetch failures degrade to
cached/bundled rules, so the extension still works on a locked-down network.
