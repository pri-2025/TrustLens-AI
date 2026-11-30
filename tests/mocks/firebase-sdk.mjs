/**
 * Test-only stand-in for the Firebase SDK packages.
 *
 * tests/run-tests.mjs bundles the real application modules with esbuild, aliasing
 * "firebase/app", "firebase/ai", "firebase/app-check" and "firebase/remote-config"
 * to this file. Everything else (pipeline, rules, PII, language, remoteConfig,
 * firebase.ts App Check logic) runs unmodified, so the privacy / consent / quota
 * assertions exercise real product code.
 *
 * `mockControl` is the same module instance the application code sees (esbuild
 * dedupes it inside a single bundle), so tests can inspect and reprogram it.
 */

export const mockControl = {
  localCalls: [],
  cloudCalls: [],
  /**
   * Remote Config state for tests:
   *   fail   -> fetchAndActivate rejects
   *   values -> what the "server" returned (absent key => SDK default config)
   */
  remoteConfig: { fail: false, values: {} },
  /** @type {(model: string, prompt: string) => Promise<string>} */
  cloudImpl: async () => JSON.stringify({
    outcome: "SUSPICIOUS",
    summary: "Mocked cloud analysis.",
    recommendation: "Verify with the official app."
  }),
  /** @type {(prompt: string) => Promise<string>} */
  localImpl: async () => {
    throw new Error("Gemini Nano unavailable in test environment");
  },
  /** @type {() => Promise<{ token: string }>} */
  tokenImpl: async () => ({ token: "mock-appcheck-token" }),
  /** Set by onConfigUpdate so tests can simulate a real-time push. */
  realtimeObserver: null,
  reset() {
    this.localCalls = [];
    this.cloudCalls = [];
    this.remoteConfig = { fail: false, values: {} };
    this.cloudImpl = async () => JSON.stringify({
      outcome: "SUSPICIOUS",
      summary: "Mocked cloud analysis.",
      recommendation: "Verify with the official app."
    });
    this.localImpl = async () => {
      throw new Error("Gemini Nano unavailable in test environment");
    };
    this.tokenImpl = async () => ({ token: "mock-appcheck-token" });
  }
};

// --- firebase/app ---------------------------------------------------------
export function initializeApp(config) {
  return { name: "[DEFAULT]", options: config };
}

export function getApps() {
  return [];
}

// --- firebase/ai ----------------------------------------------------------
export const InferenceMode = {
  ONLY_ON_DEVICE: "ONLY_ON_DEVICE",
  ONLY_IN_CLOUD: "ONLY_IN_CLOUD"
};

export class GoogleAIBackend {
  constructor() {
    this.name = "googleAI";
  }
}

export function getAI() {
  return { name: "mock-ai" };
}

export function getGenerativeModel(_ai, params) {
  const mode = params?.mode;
  const modelName = params?.inCloudParams?.model;

  return {
    async generateContent(prompt) {
      if (mode === InferenceMode.ONLY_ON_DEVICE) {
        mockControl.localCalls.push(prompt);
        const text = await mockControl.localImpl(prompt);
        return { response: { text: () => text } };
      }
      if (mode === InferenceMode.ONLY_IN_CLOUD) {
        mockControl.cloudCalls.push({ model: modelName, prompt });
        const text = await mockControl.cloudImpl(modelName, prompt);
        return { response: { text: () => text } };
      }
      throw new Error(`Unexpected inference mode in mock: ${mode}`);
    }
  };
}

// --- firebase/app-check ---------------------------------------------------
export class ReCaptchaEnterpriseProvider {
  constructor(siteKey) {
    this.type = "recaptcha-enterprise";
    this.siteKey = siteKey;
  }
}

export function initializeAppCheck(_app, options) {
  return { provider: options?.provider, mock: true };
}

export async function getToken() {
  return mockControl.tokenImpl();
}

// --- firebase/remote-config ----------------------------------------------
export function getRemoteConfig() {
  return {
    settings: {},
    defaultConfig: {},
    app: {},
    fetchTimeMillis: -1,
    lastFetchStatus: "success"
  };
}

export async function fetchAndActivate() {
  if (mockControl.remoteConfig.fail) {
    const err = new Error("mock remote config fetch failed");
    err.code = "remoteconfig/fetch-failed";
    throw err;
  }
  return true;
}

/**
 * Mirrors the real Value contract, including getSource(): "remote" only when the
 * value came from the server, "default" for the SDK defaultConfig.
 */
export function getValue(rc, key) {
  const raw = mockControl.remoteConfig.values[key];
  const fromServer = raw !== undefined;
  const resolved = fromServer ? raw : rc?.defaultConfig?.[key];

  return {
    asString: () => String(resolved ?? ""),
    asBoolean: () => resolved === true || resolved === 1 || resolved === "true" || resolved === "1",
    asNumber: () => Number(resolved ?? 0) || 0,
    getSource: () => (fromServer ? "remote" : "default")
  };
}

export function onConfigUpdate(_rc, observer) {
  mockControl.remoteConfig.realtimeObserver = observer;
  return () => {
    mockControl.remoteConfig.realtimeObserver = null;
  };
}
