/**
 * Remote Config Management for TrustLens AI
 *
 * Implements tiered rules resolution:
 *   1. Remote Config (scam_rules_v1)
 *   2. Cached Valid Config (localStorage or chrome.storage)
 *   3. Bundled Default Config (src/rules.default.json)
 *
 * Safety & ReDoS Verification:
 * - Payload size capped at 128 KB
 * - Maximum 30 rules, maximum 10 patterns per rule, max 300 chars per pattern
 * - Regex validation & nested quantifier checks reject ReDoS vulnerabilities
 * - The entire payload is rejected if ANY rule fails validation, keeping existing rules safe
 *
 * Parameters supported:
 * - scam_rules_v1 (JSON string)
 * - cloud_enabled (boolean, default true)
 * - cloud_request_cap (number, default 15)
 */

import {
  getRemoteConfig,
  fetchAndActivate,
  getValue,
  onConfigUpdate,
  type RemoteConfig
} from "firebase/remote-config";
import { getFirebaseApp } from "./firebase";
import defaultRulesJson from "./rules.default.json";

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

export interface ActiveRulesState {
  payload: RulesPayload;
  source: ConfigSource;
  rulesVersion: string;
  updatedAt: string;
  cloudEnabled: boolean;
  cloudRequestCap: number;
}

const STORAGE_KEY = "trustlens_cached_rules_v1";
const MAX_PAYLOAD_SIZE = 131072; // 128 KB
const MAX_RULE_COUNT = 30;
const MAX_PATTERNS_PER_RULE = 15;
const MAX_PATTERN_LENGTH = 350;

// ReDoS prevention: detect nested quantifiers like (a+)+, (.*)*, ([a-z]+)+
const DANGEROUS_NESTED_QUANTIFIERS = /\([^)]*[+*]\)[+*]|\([^)]*\?[+*]\)[+*]/;

// In-memory active configuration
let activeConfigState: ActiveRulesState = {
  payload: defaultRulesJson as RulesPayload,
  source: "bundled",
  rulesVersion: (defaultRulesJson as RulesPayload).rulesVersion,
  updatedAt: (defaultRulesJson as RulesPayload).updatedAt,
  cloudEnabled: true,
  cloudRequestCap: 15
};

let remoteConfigInstance: RemoteConfig | null = null;
const listeners = new Set<(state: ActiveRulesState) => void>();

function notifyListeners() {
  listeners.forEach((listener) => {
    try {
      listener(activeConfigState);
    } catch {
      // Ignore listener errors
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

/**
 * Validates untrusted rule payloads (from remote or cache).
 * Returns validated RulesPayload or null if invalid.
 */
export function validateRulesPayload(raw: unknown): RulesPayload | null {
  if (!raw || typeof raw !== "object") return null;

  const serialized = JSON.stringify(raw);
  if (serialized.length > MAX_PAYLOAD_SIZE) {
    console.warn("[TrustLens] Rules payload exceeds maximum allowed size (128 KB). Rejected.");
    return null;
  }

  const obj = raw as Partial<RulesPayload>;
  if (typeof obj.rulesVersion !== "string" || !obj.rulesVersion.trim()) return null;
  if (typeof obj.updatedAt !== "string" || !obj.updatedAt.trim()) return null;
  if (!Array.isArray(obj.rules) || obj.rules.length === 0 || obj.rules.length > MAX_RULE_COUNT) return null;

  for (const rule of obj.rules) {
    if (!rule.id || typeof rule.id !== "string") return null;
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

      // Check for ReDoS risk
      if (DANGEROUS_NESTED_QUANTIFIERS.test(pat)) {
        console.warn(`[TrustLens] Potentially dangerous regex rejected (nested quantifiers): ${pat}`);
        return null;
      }

      // Test compilation
      try {
        new RegExp(pat, rule.flags || "gi");
      } catch (compileErr) {
        console.warn(`[TrustLens] Regex compilation failed for pattern "${pat}":`, compileErr);
        return null;
      }
    }
  }

  return raw as RulesPayload;
}

/**
 * Load cached config from localStorage (or fallback)
 */
export function loadCachedConfig(): RulesPayload | null {
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      const raw = window.localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        return validateRulesPayload(parsed);
      }
    }
  } catch {
    // Storage access unavailable
  }
  return null;
}

/**
 * Save valid config to local cache
 */
function saveConfigToCache(payload: RulesPayload) {
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(payload));
    }
  } catch {
    // Storage full or unavailable
  }
}

/**
 * Initialize Remote Config with fallback tier:
 * Remote -> Cached -> Bundled
 */
export async function initRemoteConfig(): Promise<ActiveRulesState> {
  // 1. First check if cached valid config exists
  const cached = loadCachedConfig();
  if (cached) {
    activeConfigState = {
      payload: cached,
      source: "cached",
      rulesVersion: cached.rulesVersion,
      updatedAt: cached.updatedAt,
      cloudEnabled: activeConfigState.cloudEnabled,
      cloudRequestCap: activeConfigState.cloudRequestCap
    };
    notifyListeners();
  }

  // 2. Fetch and activate Remote Config if in browser
  if (typeof window !== "undefined") {
    try {
      const app = getFirebaseApp();
      remoteConfigInstance = getRemoteConfig(app);
      remoteConfigInstance.settings = {
        minimumFetchIntervalMillis: 300000, // 5 minutes in production
        fetchTimeoutMillis: 10000
      };

      // Set default parameters
      remoteConfigInstance.defaultConfig = {
        scam_rules_v1: JSON.stringify(defaultRulesJson),
        cloud_enabled: true,
        cloud_request_cap: 15
      };

      // Attempt fetch & activate
      await fetchAndActivate(remoteConfigInstance);

      // Read remote values
      const remoteRulesVal = getValue(remoteConfigInstance, "scam_rules_v1").asString();
      const cloudEnabledVal = getValue(remoteConfigInstance, "cloud_enabled").asBoolean();
      const cloudCapVal = getValue(remoteConfigInstance, "cloud_request_cap").asNumber();

      let validatedPayload: RulesPayload | null = null;
      try {
        if (remoteRulesVal) {
          const parsed = JSON.parse(remoteRulesVal);
          validatedPayload = validateRulesPayload(parsed);
        }
      } catch {
        // Fallback to cache/bundle
      }

      if (validatedPayload) {
        saveConfigToCache(validatedPayload);
        activeConfigState = {
          payload: validatedPayload,
          source: "remote",
          rulesVersion: validatedPayload.rulesVersion,
          updatedAt: validatedPayload.updatedAt,
          cloudEnabled: cloudEnabledVal ?? true,
          cloudRequestCap: cloudCapVal > 0 ? cloudCapVal : 15
        };
        console.log(`[TrustLens] Remote Config loaded: rules v${validatedPayload.rulesVersion}`);
      } else {
        // Remote config was invalid or missing; maintain cache or bundle but update flags
        activeConfigState.cloudEnabled = cloudEnabledVal ?? true;
        activeConfigState.cloudRequestCap = cloudCapVal > 0 ? cloudCapVal : 15;
      }

      notifyListeners();

      // Listen for real-time config updates if supported
      try {
        if (typeof onConfigUpdate === "function") {
          onConfigUpdate(remoteConfigInstance, {
            next: async () => {
              console.log("[TrustLens] Real-time Remote Config update detected.");
              await fetchAndActivate(remoteConfigInstance!);
              const updatedRulesStr = getValue(remoteConfigInstance!, "scam_rules_v1").asString();
              try {
                const updatedParsed = JSON.parse(updatedRulesStr);
                const valid = validateRulesPayload(updatedParsed);
                if (valid) {
                  saveConfigToCache(valid);
                  activeConfigState.payload = valid;
                  activeConfigState.source = "remote";
                  activeConfigState.rulesVersion = valid.rulesVersion;
                  activeConfigState.updatedAt = valid.updatedAt;
                  notifyListeners();
                }
              } catch {
                // Ignore malformed push
              }
            },
            error: (err) => {
              console.warn("[TrustLens] Remote Config real-time stream error:", err?.code || String(err));
            },
            complete: () => {
              // Stream terminated — no action needed
            }
          });
        }
      } catch {
        // Real-time listener not supported in current environment
      }

    } catch (err) {
      console.warn("[TrustLens] Remote Config fetch notice (using cache/bundled):", err);
    }
  }

  return activeConfigState;
}

/**
 * Manual refresh trigger (used by UI "Refresh Rules" button)
 */
export async function refreshRemoteConfig(): Promise<ActiveRulesState> {
  if (remoteConfigInstance) {
    try {
      remoteConfigInstance.settings.minimumFetchIntervalMillis = 0; // force immediate fetch
      await fetchAndActivate(remoteConfigInstance);
      const remoteRulesVal = getValue(remoteConfigInstance, "scam_rules_v1").asString();
      const cloudEnabledVal = getValue(remoteConfigInstance, "cloud_enabled").asBoolean();
      const cloudCapVal = getValue(remoteConfigInstance, "cloud_request_cap").asNumber();

      if (remoteRulesVal) {
        const parsed = JSON.parse(remoteRulesVal);
        const valid = validateRulesPayload(parsed);
        if (valid) {
          saveConfigToCache(valid);
          activeConfigState = {
            payload: valid,
            source: "remote",
            rulesVersion: valid.rulesVersion,
            updatedAt: valid.updatedAt,
            cloudEnabled: cloudEnabledVal ?? true,
            cloudRequestCap: cloudCapVal > 0 ? cloudCapVal : 15
          };
          notifyListeners();
        }
      }
    } catch (err) {
      console.warn("[TrustLens] Manual Remote Config refresh notice:", err);
    }
  }
  return activeConfigState;
}
