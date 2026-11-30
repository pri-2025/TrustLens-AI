/**
 * Remote Config for TrustLens AI
 *
 * Tiered rules resolution — the app always works with ZERO Remote Config dependency:
 *   1. Remote Config (`scam_rules_v1`)   -> source: "remote"
 *   2. Cached valid payload (localStorage) -> source: "cached"
 *   3. Bundled defaults (src/rules.default.json) -> source: "bundled"
 *
 * Parameters:
 *   - scam_rules_v1     (JSON string, validated before use)
 *   - cloud_enabled     (boolean kill switch, default true)
 *   - cloud_request_cap (number, default 15)
 *
 * Safety:
 *   - A remote payload that fails ANY check is rejected WHOLE; the previously active
 *     rules stay in force (never a partially applied rule set).
 *   - Payload cap 128 KB, <= 30 rules, <= 15 patterns/rule, <= 350 chars/pattern.
 *   - Every pattern must compile inside try/catch and must not contain nested quantifiers.
 *
 * The Firebase SDK is imported dynamically: the rules engine (and the Node evaluation
 * harness) must not require Firebase or a browser to run.
 */

import defaultRulesJson from "./rules.default.json";
import type { RemoteConfig } from "firebase/remote-config";

export interface SerializedRule {
  id: string;
  name: string;
  severity: "critical" | "high" | "medium" | "low";
  description: string;
  recommendation: string;
  patterns: string[];
  flags?: string;
  languages?: string[];
}

export interface RulesPayload {
  rulesVersion: string;
  updatedAt: string;
  rules: SerializedRule[];
}

export type ConfigSource = "remote" | "cached" | "bundled";

export type ConfigErrorCode =
  | "REMOTE_FETCH_FAILED"
  | "REMOTE_PAYLOAD_REJECTED"
  | "CACHE_UNREADABLE"
  | null;

export interface ActiveRulesState {
  payload: RulesPayload;
  source: ConfigSource;
  rulesVersion: string;
  updatedAt: string;
  ruleCount: number;
  cloudEnabled: boolean;
  cloudRequestCap: number;
  /** Last non-fatal configuration problem, for the UI. Never contains message text. */
  lastError: string | null;
}

const STORAGE_KEY = "trustlens_cached_rules_v1";
const MAX_PAYLOAD_SIZE = 131072; // 128 KB
const MAX_RULE_COUNT = 30;
const MAX_PATTERNS_PER_RULE = 15;
const MAX_PATTERN_LENGTH = 350;

// ReDoS prevention: nested quantifiers such as (a+)+, (.*)*, ([a-z]+)+, (a+)*
const DANGEROUS_NESTED_QUANTIFIERS = /\([^)]*[+*]\)[+*]|\([^)]*\?[+*]\)[+*]/;

const bundledPayload = defaultRulesJson as RulesPayload;

let activeConfigState: ActiveRulesState = {
  payload: bundledPayload,
  source: "bundled",
  rulesVersion: bundledPayload.rulesVersion,
  updatedAt: bundledPayload.updatedAt,
  ruleCount: bundledPayload.rules.length,
  cloudEnabled: true,
  cloudRequestCap: 15,
  lastError: null
};

let remoteConfigInstance: RemoteConfig | null = null;
let realtimeUnsubscribe: (() => void) | null = null;
const listeners = new Set<(state: ActiveRulesState) => void>();

function notifyListeners() {
  listeners.forEach((listener) => {
    try {
      listener(activeConfigState);
    } catch {
      // Listener errors must never break config handling.
    }
  });
}

export function subscribeToRulesState(listener: (state: ActiveRulesState) => void): () => void {
  listeners.add(listener);
  listener(activeConfigState);
  return () => listeners.delete(listener);
}

export function getActiveRulesState(): ActiveRulesState {
  return activeConfigState;
}

/** Applies a rules payload while keeping the current cloud flags unless overridden. */
function setRules(
  payload: RulesPayload,
  source: ConfigSource,
  flags?: { cloudEnabled?: boolean; cloudRequestCap?: number },
  lastError: string | null = null
) {
  activeConfigState = {
    payload,
    source,
    rulesVersion: payload.rulesVersion,
    updatedAt: payload.updatedAt,
    ruleCount: payload.rules.length,
    cloudEnabled: flags?.cloudEnabled ?? activeConfigState.cloudEnabled,
    cloudRequestCap: flags?.cloudRequestCap ?? activeConfigState.cloudRequestCap,
    lastError
  };
  notifyListeners();
}

function setLastError(lastError: string | null) {
  activeConfigState = { ...activeConfigState, lastError };
  notifyListeners();
}

/**
 * Validates an untrusted rules payload (remote or cached).
 * Returns the payload only if EVERY rule passes; otherwise null (reject whole).
 */
export function validateRulesPayload(raw: unknown): RulesPayload | null {
  if (!raw || typeof raw !== "object") return null;

  let serialized: string;
  try {
    serialized = JSON.stringify(raw);
  } catch {
    return null;
  }
  if (serialized.length > MAX_PAYLOAD_SIZE) {
    console.warn("[TrustLens] Rules payload exceeds the 128 KB cap. Rejected.");
    return null;
  }

  const obj = raw as Partial<RulesPayload>;
  if (typeof obj.rulesVersion !== "string" || !obj.rulesVersion.trim()) return null;
  if (typeof obj.updatedAt !== "string" || !obj.updatedAt.trim()) return null;
  if (!Array.isArray(obj.rules) || obj.rules.length === 0 || obj.rules.length > MAX_RULE_COUNT) return null;

  const seenIds = new Set<string>();

  for (const rule of obj.rules) {
    if (!rule || typeof rule !== "object") return null;
    if (!rule.id || typeof rule.id !== "string" || !rule.id.trim()) return null;
    // Duplicate ids would make evidence/trace ambiguous.
    if (seenIds.has(rule.id)) return null;
    seenIds.add(rule.id);

    if (!rule.name || typeof rule.name !== "string") return null;
    if (!["critical", "high", "medium", "low"].includes(rule.severity)) return null;
    if (!rule.description || typeof rule.description !== "string") return null;
    if (!rule.recommendation || typeof rule.recommendation !== "string") return null;

    if (!Array.isArray(rule.patterns) || rule.patterns.length === 0 || rule.patterns.length > MAX_PATTERNS_PER_RULE) {
      return null;
    }

    for (const pat of rule.patterns) {
      if (typeof pat !== "string" || !pat.trim() || pat.length > MAX_PATTERN_LENGTH) {
        return null;
      }

      if (DANGEROUS_NESTED_QUANTIFIERS.test(pat)) {
        console.warn(`[TrustLens] Rejected pattern with nested quantifiers (ReDoS risk): ${pat}`);
        return null;
      }

      try {
        // Flags are validated too: an invalid flag string would throw here.
        new RegExp(pat, rule.flags || "gi");
      } catch (compileErr) {
        console.warn(`[TrustLens] Rejected uncompilable pattern "${pat}":`, compileErr);
        return null;
      }
    }
  }

  return raw as RulesPayload;
}

function getStorage(): Storage | null {
  try {
    if (typeof window !== "undefined" && window.localStorage) return window.localStorage;
  } catch {
    // Storage access can throw in restricted contexts.
  }
  return null;
}

/** Loads a previously validated payload from the local cache. */
export function loadCachedConfig(): RulesPayload | null {
  const storage = getStorage();
  if (!storage) return null;

  try {
    const raw = storage.getItem(STORAGE_KEY);
    if (!raw) return null;
    return validateRulesPayload(JSON.parse(raw));
  } catch {
    return null;
  }
}

function saveConfigToCache(payload: RulesPayload) {
  const storage = getStorage();
  if (!storage) return;
  try {
    storage.setItem(STORAGE_KEY, JSON.stringify(payload));
  } catch {
    // Quota exceeded or storage unavailable: caching is best effort.
  }
}

function clearCache() {
  const storage = getStorage();
  if (!storage) return;
  try {
    storage.removeItem(STORAGE_KEY);
  } catch {
    // ignore
  }
}

/** Re-reads scam_rules_v1 / cloud_enabled / cloud_request_cap from an activated config. */
function applyRemoteValues(
  read: (key: string) => { asString(): string; asBoolean(): boolean; asNumber(): number; getSource?: () => string }
): boolean {
  const rulesValue = read("scam_rules_v1");
  const cloudEnabled = read("cloud_enabled").asBoolean();
  const cloudCapRaw = read("cloud_request_cap").asNumber();
  const cloudRequestCap = cloudCapRaw > 0 ? cloudCapRaw : 15;

  // Only trust the rules payload when the SDK says it came from the server.
  // Without that check, the SDK's own defaultConfig would be mislabelled as "remote".
  const fromServer = typeof rulesValue.getSource === "function"
    ? rulesValue.getSource() === "remote"
    : Boolean(rulesValue.asString());

  const flags = { cloudEnabled, cloudRequestCap };

  if (!fromServer) {
    // Not published (or fetch didn't land): keep cached/bundled rules, apply the flags.
    activeConfigState = { ...activeConfigState, cloudEnabled, cloudRequestCap, lastError: null };
    notifyListeners();
    return false;
  }

  let parsed: unknown = null;
  try {
    parsed = JSON.parse(rulesValue.asString());
  } catch {
    setLastError("REMOTE_PAYLOAD_REJECTED");
    return false;
  }

  const validated = validateRulesPayload(parsed);
  if (!validated) {
    // Reject whole payload; previous rules stay active.
    activeConfigState = { ...activeConfigState, cloudEnabled, cloudRequestCap, lastError: "REMOTE_PAYLOAD_REJECTED" };
    notifyListeners();
    return false;
  }

  saveConfigToCache(validated);
  setRules(validated, "remote", flags);
  return true;
}

type RemoteConfigSdk = typeof import("firebase/remote-config");
let sdkPromise: Promise<RemoteConfigSdk> | null = null;

function loadSdk(): Promise<RemoteConfigSdk> {
  if (!sdkPromise) sdkPromise = import("firebase/remote-config");
  return sdkPromise;
}

/**
 * Initializes Remote Config. Never throws: the app must keep working offline,
 * with no project, or with a rejected payload.
 */
export async function initRemoteConfig(): Promise<ActiveRulesState> {
  // Tier 2: cached payload is usable before any network call.
  const cached = loadCachedConfig();
  if (cached) {
    setRules(cached, "cached");
  }

  // Tier 1: fetch the remote template. Only in a browser-like runtime.
  if (typeof window === "undefined") {
    return activeConfigState;
  }

  try {
    const [{ getRemoteConfig, fetchAndActivate, getValue, onConfigUpdate }, { getFirebaseApp }] =
      await Promise.all([loadSdk(), import("./firebase")]);

    const app = getFirebaseApp();
    remoteConfigInstance = getRemoteConfig(app);
    remoteConfigInstance.settings = {
      minimumFetchIntervalMillis: 300000, // 5 minutes
      fetchTimeoutMillis: 10000
    };
    remoteConfigInstance.defaultConfig = {
      scam_rules_v1: JSON.stringify(bundledPayload),
      cloud_enabled: true,
      cloud_request_cap: 15
    };

    await fetchAndActivate(remoteConfigInstance);
    applyRemoteValues((key) => getValue(remoteConfigInstance!, key));

    // Real-time updates: supported by @firebase/remote-config 0.9.x (installed: firebase 12.19.0).
    // Guarded by feature detection; the stream erroring must not affect the app.
    try {
      if (typeof onConfigUpdate === "function" && !realtimeUnsubscribe) {
        realtimeUnsubscribe = onConfigUpdate(remoteConfigInstance, {
          next: async () => {
            try {
              if (!remoteConfigInstance) return;
              await fetchAndActivate(remoteConfigInstance);
              applyRemoteValues((key) => getValue(remoteConfigInstance!, key));
              console.log("[TrustLens] Real-time Remote Config update applied.");
            } catch {
              // Ignore: the next manual refresh will catch up.
            }
          },
          error: (err: any) => {
            // Streams need a live connection; failure is non-fatal by design.
            console.warn("[TrustLens] Remote Config real-time stream unavailable:", err?.code || "stream-error");
          },
          complete: () => {
            realtimeUnsubscribe = null;
          }
        });
      }
    } catch {
      // Real-time not supported in this environment: manual refresh still works.
    }
  } catch (err: any) {
    // Tier 3: bundled (or the cached payload already applied above) stays in force.
    setLastError(`REMOTE_FETCH_FAILED${err?.code ? `:${err.code}` : ""}`);
    console.warn("[TrustLens] Remote Config fetch failed; using cached/bundled rules.");
  }

  return activeConfigState;
}

/** Manual "Refresh rules" trigger used by the UI. Forces an immediate fetch. */
export async function refreshRemoteConfig(): Promise<ActiveRulesState> {
  if (!remoteConfigInstance) {
    return initRemoteConfig();
  }

  try {
    const { fetchAndActivate, getValue } = await loadSdk();
    remoteConfigInstance.settings.minimumFetchIntervalMillis = 0;
    await fetchAndActivate(remoteConfigInstance);
    applyRemoteValues((key) => getValue(remoteConfigInstance!, key));
  } catch (err: any) {
    setLastError(`REMOTE_FETCH_FAILED${err?.code ? `:${err.code}` : ""}`);
    console.warn("[TrustLens] Manual Remote Config refresh failed; keeping current rules.");
  }

  return activeConfigState;
}

/** Dev/demo helper: forget the cached payload so the bundled defaults are used again. */
export function clearCachedRules(): void {
  clearCache();
}
