import { initializeApp, getApps, type FirebaseApp } from "firebase/app";
import {
  getAI,
  GoogleAIBackend,
  getGenerativeModel,
  InferenceMode,
  type AI,
  type GenerativeModel
} from "firebase/ai";
import {
  initializeAppCheck,
  ReCaptchaEnterpriseProvider,
  getToken,
  type AppCheck
} from "firebase/app-check";

/**
 * App Check is configured by an EXPLICIT mode. There is no silent fallback:
 *  - "debug"     -> debug provider (App Check debug-token interception). Localhost dev + MV3 extension.
 *                   MV3 blocks remote scripts, so reCAPTCHA cannot load on chrome-extension://.
 *  - "recaptcha" -> ReCaptchaEnterpriseProvider with VITE_RECAPTCHA_SITE_KEY. Hosted web build.
 * If the mode or its key is missing/placeholder, cloud inference is blocked (never skipped).
 *
 * IMPORTANT: no token value is ever stored in the diagnostic state or logged.
 */
export type AppCheckMode = "debug" | "recaptcha";

export interface AppCheckDiagnostic {
  status: "ready" | "error" | "unconfigured";
  mode: AppCheckMode | "unknown";
  /** true only after an App Check token was actually obtained from the SDK */
  acquired: boolean;
  errorCode: string | null;
  message: string;
  /** name of the last cloud model that successfully answered (null until then) */
  cloudModel: string | null;
}

/** Cloud cascade: at most two models, both verified against the AI Logic model table (Nov 2026). */
export const CLOUD_MODEL_CASCADE = ["gemini-3.5-flash-lite", "gemini-3.8-flash"] as const;
/** Per-attempt timeout for cloud inference. */
export const CLOUD_TIMEOUT_MS = 10_000;
/** Max characters of redacted text ever sent to the cloud. */
export const MAX_CLOUD_INPUT_CHARS = 2000;

// Placeholder key for the debug provider: the SDK's debug-token interception swaps
// the reCAPTCHA exchange for a debug-token exchange, so this key is never used for attestation.
const DEBUG_PLACEHOLDER_SITE_KEY = "debug-placeholder-key";

let appCheckDiagnostic: AppCheckDiagnostic = {
  status: "unconfigured",
  mode: "unknown",
  acquired: false,
  errorCode: null,
  message: "App Check not initialized yet",
  cloudModel: null
};

const firebaseConfig = {
  apiKey: import.meta.env.VITE_FIREBASE_API_KEY,
  authDomain: import.meta.env.VITE_FIREBASE_AUTH_DOMAIN,
  projectId: import.meta.env.VITE_FIREBASE_PROJECT_ID,
  storageBucket: import.meta.env.VITE_FIREBASE_STORAGE_BUCKET,
  messagingSenderId: import.meta.env.VITE_FIREBASE_MESSAGING_SENDER_ID,
  appId: import.meta.env.VITE_FIREBASE_APP_ID,
  measurementId: import.meta.env.VITE_FIREBASE_MEASUREMENT_ID
};

let appInstance: FirebaseApp | null = null;
let aiInstance: AI | null = null;
let appCheckInstance: AppCheck | null = null;

export function getAppCheckDiagnostic(): AppCheckDiagnostic {
  return appCheckDiagnostic;
}

export function setCloudModelUsed(modelName: string): void {
  appCheckDiagnostic = { ...appCheckDiagnostic, cloudModel: modelName };
}

/** Reads the configured mode without applying any default. */
export function getConfiguredAppCheckMode(): string {
  return String(import.meta.env.VITE_APPCHECK_MODE || "").trim().toLowerCase();
}

/**
 * Initializes App Check exactly once. Returns the resulting diagnostic; never throws.
 * Must run before any AI Logic call (getFirebaseApp() calls it).
 */
export function ensureAppCheckInitialized(app: FirebaseApp): AppCheckDiagnostic {
  if (appCheckInstance) return appCheckDiagnostic;

  const mode = getConfiguredAppCheckMode();

  if (mode !== "debug" && mode !== "recaptcha") {
    appCheckDiagnostic = {
      ...appCheckDiagnostic,
      status: "error",
      mode: "unknown",
      acquired: false,
      errorCode: mode ? "INVALID_APPCHECK_MODE" : "APPCHECK_MODE_MISSING",
      message: mode
        ? `VITE_APPCHECK_MODE="${mode}" is invalid. Use "debug" (localhost / extension) or "recaptcha" (hosted web).`
        : `VITE_APPCHECK_MODE is not set. Use "debug" (localhost / extension) or "recaptcha" (hosted web). Cloud inference is blocked until App Check is configured.`
    };
    return appCheckDiagnostic;
  }

  try {
    if (mode === "debug") {
      const configuredToken = String(
        import.meta.env.VITE_FIREBASE_APPCHECK_DEBUG_TOKEN || ""
      ).trim();

      // Without a registered debug token the SDK cannot attest. Do not continue.
      if (!configuredToken) {
        appCheckDiagnostic = {
          ...appCheckDiagnostic,
          status: "error",
          mode: "debug",
          acquired: false,
          errorCode: "DEBUG_TOKEN_MISSING",
          message:
            "App Check mode is \"debug\" but VITE_FIREBASE_APPCHECK_DEBUG_TOKEN is empty. Put the debug token UUID registered under App Check > Apps > Manage debug tokens in .env.local."
        };
        return appCheckDiagnostic;
      }

      // The global must be assigned BEFORE initializeAppCheck() runs.
      (self as any).FIREBASE_APPCHECK_DEBUG_TOKEN =
        configuredToken === "true" ? true : configuredToken;

      appCheckInstance = initializeAppCheck(app, {
        provider: new ReCaptchaEnterpriseProvider(DEBUG_PLACEHOLDER_SITE_KEY),
        isTokenAutoRefreshEnabled: true
      });

      appCheckDiagnostic = {
        ...appCheckDiagnostic,
        status: "ready",
        mode: "debug",
        errorCode: null,
        message:
          "Debug provider initialized. The debug token is exchanged for an App Check JWT (it must be registered in the Firebase console)."
      };
    } else {
      const recaptchaKey = String(import.meta.env.VITE_RECAPTCHA_SITE_KEY || "").trim();

      if (!recaptchaKey || /your_recaptcha|placeholder/i.test(recaptchaKey)) {
        appCheckDiagnostic = {
          ...appCheckDiagnostic,
          status: "error",
          mode: "recaptcha",
          acquired: false,
          errorCode: "RECAPTCHA_KEY_MISSING",
          message:
            "App Check mode is \"recaptcha\" but VITE_RECAPTCHA_SITE_KEY is missing or still a placeholder. Set the reCAPTCHA Enterprise site key for the Hosting domain."
        };
        return appCheckDiagnostic;
      }

      // Make sure no stale debug token can hijack the real provider.
      delete (self as any).FIREBASE_APPCHECK_DEBUG_TOKEN;

      appCheckInstance = initializeAppCheck(app, {
        provider: new ReCaptchaEnterpriseProvider(recaptchaKey),
        isTokenAutoRefreshEnabled: true
      });

      appCheckDiagnostic = {
        ...appCheckDiagnostic,
        status: "ready",
        mode: "recaptcha",
        errorCode: null,
        message: "reCAPTCHA Enterprise provider initialized."
      };
    }
  } catch (err: any) {
    appCheckDiagnostic = {
      ...appCheckDiagnostic,
      status: "error",
      mode: mode as AppCheckMode,
      acquired: false,
      errorCode: err?.code ? `APPCHECK_INIT_FAILED:${err.code}` : "APPCHECK_INIT_FAILED",
      message: `initializeAppCheck() threw: ${err?.message || String(err)}`
    };
  }

  return appCheckDiagnostic;
}

/**
 * Awaits an actual App Check token before the first cloud request.
 * Updates (never logs) the diagnostic with "acquired" + an error code only.
 */
export async function ensureAppCheckToken(): Promise<AppCheckDiagnostic> {
  let app: FirebaseApp;
  try {
    app = getFirebaseApp();
  } catch (err: any) {
    appCheckDiagnostic = {
      ...appCheckDiagnostic,
      status: "error",
      acquired: false,
      errorCode: "FIREBASE_INIT_FAILED",
      message: err?.message || String(err)
    };
    return appCheckDiagnostic;
  }

  ensureAppCheckInitialized(app);

  if (appCheckDiagnostic.status === "error" || !appCheckInstance) {
    return appCheckDiagnostic;
  }

  try {
    const result = await getToken(appCheckInstance, false);
    const token = String(result?.token || "");
    appCheckDiagnostic = token
      ? {
          ...appCheckDiagnostic,
          status: "ready",
          acquired: true,
          errorCode: null
        }
      : {
          ...appCheckDiagnostic,
          acquired: false,
          errorCode: "APPCHECK_TOKEN_EMPTY",
          message: "App Check returned an empty token."
        };
  } catch (err: any) {
    appCheckDiagnostic = {
      ...appCheckDiagnostic,
      acquired: false,
      errorCode: err?.code ? `APPCHECK_TOKEN_FAILED:${err.code}` : "APPCHECK_TOKEN_FAILED",
      message: `App Check token exchange failed: ${err?.message || String(err)}`
    };
  }

  return appCheckDiagnostic;
}

export function getFirebaseApp(): FirebaseApp {
  if (!appInstance) {
    const existingApps = getApps();
    if (existingApps.length > 0) {
      appInstance = existingApps[0];
    } else {
      if (!firebaseConfig.apiKey) {
        throw new Error("Firebase API key is missing. Check your .env.local configuration.");
      }
      appInstance = initializeApp(firebaseConfig);
    }
    // App Check must be initialized before the first AI Logic call.
    ensureAppCheckInitialized(appInstance);
  }
  return appInstance;
}

export function getAIService(): AI {
  if (!aiInstance) {
    const app = getFirebaseApp();
    aiInstance = getAI(app, { backend: new GoogleAIBackend() });
  }
  return aiInstance;
}

export function getLocalGenerativeModel(): GenerativeModel {
  const ai = getAIService();
  // Chrome's Prompt API asks for the expected I/O languages on session creation;
  // without them it warns that it cannot attest output safety. The pipeline only
  // sends UTF-8 text (English, plus Hinglish which is English/Latin script) and
  // expects a JSON text answer, so declare exactly that.
  return getGenerativeModel(ai, {
    mode: InferenceMode.ONLY_ON_DEVICE,
    onDeviceParams: {
      createOptions: {
        expectedInputs: [{ type: "text", languages: ["en"] }],
        expectedOutputs: [{ type: "text", languages: ["en"] }]
      }
    }
  });
}

/**
 * Cloud generative model. Only the models in CLOUD_MODEL_CASCADE are used
 * (see src/pipeline.ts). maxOutputTokens 512 keeps the JSON answer short.
 */
export function getCloudGenerativeModel(modelName: string = CLOUD_MODEL_CASCADE[0]): GenerativeModel {
  const ai = getAIService();
  return getGenerativeModel(
    ai,
    {
      mode: InferenceMode.ONLY_IN_CLOUD,
      inCloudParams: {
        model: modelName,
        generationConfig: {
          maxOutputTokens: 512,
          temperature: 0.1
        }
      }
    },
    {
      timeout: CLOUD_TIMEOUT_MS
    }
  );
}

export type NanoReadinessStatus =
  | "available"
  | "downloadable"
  | "downloading"
  | "unavailable"
  | "unsupported";

export interface NanoReadinessReport {
  status: NanoReadinessStatus;
  apiFound: string | null;
  message: string;
}

export async function checkGeminiNanoReadiness(): Promise<NanoReadinessReport> {
  const win = window as any;

  try {
    if (typeof win.LanguageModel !== "undefined" && typeof win.LanguageModel.availability === "function") {
      const availability = await win.LanguageModel.availability();
      const status = String(availability).toLowerCase() as NanoReadinessStatus;
      return {
        status: normalizeAvailability(status),
        apiFound: "window.LanguageModel",
        message: getReadinessDescription(normalizeAvailability(status))
      };
    }

    if (win.ai && win.ai.languageModel && typeof win.ai.languageModel.availability === "function") {
      const availability = await win.ai.languageModel.availability();
      const status = String(availability).toLowerCase() as NanoReadinessStatus;
      return {
        status: normalizeAvailability(status),
        apiFound: "window.ai.languageModel",
        message: getReadinessDescription(normalizeAvailability(status))
      };
    }

    if (win.ai && typeof win.ai.canCreateTextSession === "function") {
      const canCreate = await win.ai.canCreateTextSession();
      const status = canCreate === "readily" ? "available" : canCreate === "after-download" ? "downloadable" : "unavailable";
      return {
        status,
        apiFound: "window.ai.canCreateTextSession",
        message: getReadinessDescription(status)
      };
    }

    return {
      status: "unsupported",
      apiFound: null,
      message: "Chrome Prompt API not detected in this browser/environment. Requires Chrome 138+ with flags enabled."
    };
  } catch (err: any) {
    return {
      status: "unavailable",
      apiFound: null,
      message: `Error inspecting readiness: ${err?.message || String(err)}`
    };
  }
}

export async function triggerModelDownload(onProgress?: (progress: number) => void): Promise<string> {
  try {
    const localModel = getLocalGenerativeModel();
    if (typeof localModel.initializeDeviceModel === "function") {
      await localModel.initializeDeviceModel(onProgress);
      return "Initialized via Firebase AI Logic initializeDeviceModel()";
    }
  } catch (sdkErr: any) {
    console.warn("initializeDeviceModel fallback to direct API:", sdkErr);
  }

  const win = window as any;
  if (typeof win.LanguageModel !== "undefined" && typeof win.LanguageModel.create === "function") {
    const session = await win.LanguageModel.create();
    if (session && typeof session.destroy === "function") {
      session.destroy();
    }
    return "Download/session initialization triggered via window.LanguageModel";
  }

  if (win.ai && win.ai.languageModel && typeof win.ai.languageModel.create === "function") {
    const session = await win.ai.languageModel.create();
    if (session && typeof session.destroy === "function") {
      session.destroy();
    }
    return "Download/session initialization triggered via window.ai.languageModel";
  }

  throw new Error("Cannot trigger download: Prompt API is unsupported on this browser.");
}

function normalizeAvailability(val: string): NanoReadinessStatus {
  if (val === "available" || val === "readily") return "available";
  if (val === "downloadable" || val === "after-download") return "downloadable";
  if (val === "downloading") return "downloading";
  if (val === "unavailable" || val === "no") return "unavailable";
  return "unsupported";
}

function getReadinessDescription(status: NanoReadinessStatus): string {
  switch (status) {
    case "available":
      return "Gemini Nano is downloaded and ready for sub-second, private on-device inference.";
    case "downloadable":
      return "Device hardware is capable, but Gemini Nano weights (~1.5GB) require downloading.";
    case "downloading":
      return "Gemini Nano model download is currently in progress in Chrome.";
    case "unavailable":
      return "Model is unavailable. Hardware requirements or Chrome flags not met.";
    case "unsupported":
      return "Prompt API is not present in this browser window. Verify Chrome version 138+ and flags.";
  }
}
