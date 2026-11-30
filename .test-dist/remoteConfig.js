import { getRemoteConfig as A, fetchAndActivate as g, getValue as u, onConfigUpdate as R } from "firebase/remote-config";
import { getFirebaseApp as S } from "./firebase";
import c from "./rules.default.json";
const _ = "trustlens_cached_rules_v1", C = 131072, E = 30, w = 15, b = 350, V = /\([^)]*[+*]\)[+*]|\([^)]*\?[+*]\)[+*]/;
let r = {
  payload: c,
  source: "bundled",
  rulesVersion: c.rulesVersion,
  updatedAt: c.updatedAt,
  cloudEnabled: !0,
  cloudRequestCap: 15
}, o = null;
const m = /* @__PURE__ */ new Set();
function d() {
  m.forEach((e) => {
    try {
      e(r);
    } catch {
    }
  });
}
function O(e) {
  return m.add(e), e(r), () => m.delete(e);
}
function q() {
  return r;
}
function f(e) {
  if (!e || typeof e != "object") return null;
  if (JSON.stringify(e).length > C)
    return console.warn("[TrustLens] Rules payload exceeds maximum allowed size (128 KB). Rejected."), null;
  const s = e;
  if (typeof s.rulesVersion != "string" || !s.rulesVersion.trim() || typeof s.updatedAt != "string" || !s.updatedAt.trim() || !Array.isArray(s.rules) || s.rules.length === 0 || s.rules.length > E) return null;
  for (const t of s.rules) {
    if (!t.id || typeof t.id != "string" || !t.name || typeof t.name != "string" || !["critical", "high", "medium", "low"].includes(t.severity) || !t.description || typeof t.description != "string" || !t.recommendation || typeof t.recommendation != "string" || !Array.isArray(t.patterns) || t.patterns.length === 0 || t.patterns.length > w)
      return null;
    for (const n of t.patterns) {
      if (typeof n != "string" || !n.trim() || n.length > b)
        return null;
      if (V.test(n))
        return console.warn(`[TrustLens] Potentially dangerous regex rejected (nested quantifiers): ${n}`), null;
      try {
        new RegExp(n, t.flags || "gi");
      } catch (l) {
        return console.warn(`[TrustLens] Regex compilation failed for pattern "${n}":`, l), null;
      }
    }
  }
  return e;
}
function T() {
  try {
    if (typeof window < "u" && window.localStorage) {
      const e = window.localStorage.getItem(_);
      if (e) {
        const a = JSON.parse(e);
        return f(a);
      }
    }
  } catch {
  }
  return null;
}
function y(e) {
  try {
    typeof window < "u" && window.localStorage && window.localStorage.setItem(_, JSON.stringify(e));
  } catch {
  }
}
async function I() {
  const e = T();
  if (e && (r = {
    payload: e,
    source: "cached",
    rulesVersion: e.rulesVersion,
    updatedAt: e.updatedAt,
    cloudEnabled: r.cloudEnabled,
    cloudRequestCap: r.cloudRequestCap
  }, d()), typeof window < "u")
    try {
      const a = S();
      o = A(a), o.settings = {
        minimumFetchIntervalMillis: 3e5,
        // 5 minutes in production
        fetchTimeoutMillis: 1e4
      }, o.defaultConfig = {
        scam_rules_v1: JSON.stringify(c),
        cloud_enabled: !0,
        cloud_request_cap: 15
      }, await g(o);
      const s = u(o, "scam_rules_v1").asString(), t = u(o, "cloud_enabled").asBoolean(), n = u(o, "cloud_request_cap").asNumber();
      let l = null;
      try {
        if (s) {
          const p = JSON.parse(s);
          l = f(p);
        }
      } catch {
      }
      l ? (y(l), r = {
        payload: l,
        source: "remote",
        rulesVersion: l.rulesVersion,
        updatedAt: l.updatedAt,
        cloudEnabled: t ?? !0,
        cloudRequestCap: n > 0 ? n : 15
      }, console.log(`[TrustLens] Remote Config loaded: rules v${l.rulesVersion}`)) : (r.cloudEnabled = t ?? !0, r.cloudRequestCap = n > 0 ? n : 15), d();
      try {
        typeof R == "function" && R(o, async () => {
          console.log("[TrustLens] Real-time Remote Config update detected."), await g(o);
          const p = u(o, "scam_rules_v1").asString();
          try {
            const h = JSON.parse(p), i = f(h);
            i && (y(i), r.payload = i, r.source = "remote", r.rulesVersion = i.rulesVersion, r.updatedAt = i.updatedAt, d());
          } catch {
          }
        });
      } catch {
      }
    } catch (a) {
      console.warn("[TrustLens] Remote Config fetch notice (using cache/bundled):", a);
    }
  return r;
}
async function J() {
  if (o)
    try {
      o.settings.minimumFetchIntervalMillis = 0, await g(o);
      const e = u(o, "scam_rules_v1").asString(), a = u(o, "cloud_enabled").asBoolean(), s = u(o, "cloud_request_cap").asNumber();
      if (e) {
        const t = JSON.parse(e), n = f(t);
        n && (y(n), r = {
          payload: n,
          source: "remote",
          rulesVersion: n.rulesVersion,
          updatedAt: n.updatedAt,
          cloudEnabled: a ?? !0,
          cloudRequestCap: s > 0 ? s : 15
        }, d());
      }
    } catch (e) {
      console.warn("[TrustLens] Manual Remote Config refresh notice:", e);
    }
  return r;
}
export {
  q as getActiveRulesState,
  I as initRemoteConfig,
  T as loadCachedConfig,
  J as refreshRemoteConfig,
  O as subscribeToRulesState,
  f as validateRulesPayload
};
