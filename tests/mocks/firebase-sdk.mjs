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
  reset() {
    this.localCalls = [];
    this.cloudCalls = [];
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
    defaultConfig: {}
  };
}

export async function fetchAndActivate() {
  return false;
}

export function getValue(_rc, key) {
  return {
    asString: () => "",
    asBoolean: () => true,
    asNumber: () => (key === "cloud_request_cap" ? 15 : 0)
  };
}

export function onConfigUpdate() {
  return () => {};
}
