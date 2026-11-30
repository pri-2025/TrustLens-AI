import { initializeApp, getApps, type FirebaseApp } from "firebase/app";
import {
  getAI,
  GoogleAIBackend,
  getGenerativeModel,
  InferenceMode,
  type AI,
  type GenerativeModel
} from "firebase/ai";
import { initializeAppCheck, ReCaptchaEnterpriseProvider } from "firebase/app-check";

export type AppCheckMode = "debug" | "recaptcha";

export interface AppCheckDiagnostic {
  status: "ready" | "error" | "unconfigured";
  mode: AppCheckMode | "unknown";
  acquired: boolean;
  errorCode: string | null;
  message: string;
}

// Global App Check Diagnostic State (Safe: contains no token values)
let appCheckDiagnostic: AppCheckDiagnostic = {
  status: "unconfigured",
  mode: "unknown",
  acquired: false,
  errorCode: null,
  message: "App Check not yet initialized"
};

// Configure App Check debug token BEFORE any App Check initialization
// Debug provider automatically intercepts token calls when self.FIREBASE_APPCHECK_DEBUG_TOKEN is active.
const appCheckMode = (import.meta.env.VITE_APPCHECK_MODE || "debug").toLowerCase() as AppCheckMode;

if (typeof self !== "undefined") {
  if (appCheckMode === "debug") {
    const configuredToken = import.meta.env.VITE_FIREBASE_APPCHECK_DEBUG_TOKEN;
    // Set boolean true or registered string UUID before initializeAppCheck runs
    (self as any).FIREBASE_APPCHECK_DEBUG_TOKEN =
      configuredToken && configuredToken !== "true" ? configuredToken : true;
  } else {
    // Ensure debug token is explicitly cleared in recaptcha mode
    delete (self as any).FIREBASE_APPCHECK_DEBUG_TOKEN;
  }
}

// Read Firebase Web configuration from Vite environment variables
const firebaseConfig = {
  apiKey: import.meta.env.VITE_FIREBASE_API_KEY,
  authDomain: import.meta.env.VITE_FIREBASE_AUTH_DOMAIN,
  projectId: import.meta.env.VITE_FIREBASE_PROJECT_ID,
  storageBucket: import.meta.env.VITE_FIREBASE_STORAGE_BUCKET,
  messagingSenderId: import.meta.env.VITE_FIREBASE_MESSAGING_SENDER_ID,
  appId: import.meta.env.VITE_FIREBASE_APP_ID,
  measurementId: import.meta.env.VITE_FIREBASE_MEASUREMENT_ID
};

// Singleton instances
let appInstance: FirebaseApp | null = null;
let aiInstance: AI | null = null;
let appCheckInstance: any = null;

export function getAppCheckDiagnostic(): AppCheckDiagnostic {
  return appCheckDiagnostic;
}

/**
 * Explicit App Check Initialization:
 * Supports VITE_APPCHECK_MODE = "debug" | "recaptcha"
 * - "debug": Uses debug token exchange (for localhost dev and Chrome MV3 extension).
 * - "recaptcha": Uses ReCaptchaEnterpriseProvider with VITE_RECAPTCHA_SITE_KEY (for hosted production web).
 *
 * Never silently skips or bypasses enforcement.
 */
export function ensureAppCheckInitialized(app: FirebaseApp): void {
  if (appCheckInstance || typeof window === "undefined") {
    return;
  }

  const mode = (import.meta.env.VITE_APPCHECK_MODE || "debug").toLowerCase();

  try {
    if (mode === "debug") {
      const debugToken = (self as any).FIREBASE_APPCHECK_DEBUG_TOKEN;
      if (!debugToken) {
        appCheckDiagnostic = {
          status: "error",
          mode: "debug",
          acquired: false,
          errorCode: "DEBUG_TOKEN_MISSING",
          message: "VITE_APPCHECK_MODE=debug but self.FIREBASE_APPCHECK_DEBUG_TOKEN is not set."
        };
        return;
      }

      // ReCaptchaEnterpriseProvider activates the internal debug provider when debug token is present
      const placeholderKey = import.meta.env.VITE_RECAPTCHA_SITE_KEY || "debug-placeholder-key";
      appCheckInstance = initializeAppCheck(app, {
        provider: new ReCaptchaEnterpriseProvider(placeholderKey),
        isTokenAutoRefreshEnabled: true
      });

      appCheckDiagnostic = {
        status: "ready",
        mode: "debug",
        acquired: true,
        errorCode: null,
        message: "Debug provider initialized. Debug UUID will be exchanged for App Check JWT."
      };

      if (import.meta.env.DEV) {
        console.log("[TrustLens] Firebase App Check initialized in DEBUG mode.");
      }
    } else if (mode === "recaptcha") {
      const recaptchaKey = import.meta.env.VITE_RECAPTCHA_SITE_KEY;
      if (!recaptchaKey || recaptchaKey.includes("your_recaptcha")) {
        appCheckDiagnostic = {
          status: "error",
          mode: "recaptcha",
          acquired: false,
          errorCode: "MISSING_RECAPTCHA_KEY",
          message: "VITE_APPCHECK_MODE=recaptcha requires a valid VITE_RECAPTCHA_SITE_KEY."
        };
        return;
      }

      appCheckInstance = initializeAppCheck(app, {
        provider: new ReCaptchaEnterpriseProvider(recaptchaKey),
        isTokenAutoRefreshEnabled: true
      });

      appCheckDiagnostic = {
        status: "ready",
        mode: "recaptcha",
        acquired: true,
        errorCode: null,
        message: "reCAPTCHA Enterprise provider initialized."
      };
    } else {
      appCheckDiagnostic = {
        status: "error",
        mode: "unknown",
        acquired: false,
        errorCode: "INVALID_APPCHECK_MODE",
        message: `Invalid VITE_APPCHECK_MODE "${mode}". Must be "debug" or "recaptcha".`
      };
    }
  } catch (err: any) {
    appCheckDiagnostic = {
      status: "error",
      mode: mode as AppCheckMode,
      acquired: false,
      errorCode: "APPCHECK_INIT_FAILED",
      message: err?.message || String(err)
    };
  }
}

export function getFirebaseApp(): FirebaseApp {
  if (!appInstance) {
    const existingApps = getApps();
    if (existingApps.length > 0) {
      appInstance = existingApps[0];
    } else {
      if (!firebaseConfig.apiKey) {
        throw new Error("Firebase API Key is missing. Check your .env.local configuration.");
      }
      appInstance = initializeApp(firebaseConfig);
    }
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
  return getGenerativeModel(ai, {
    mode: InferenceMode.ONLY_ON_DEVICE,
    onDeviceParams: {}
  });
}

/**
 * Cloud Generative Model
 * Models aligned with Firebase AI Logic official documentation:
 * Primary: gemini-2.0-flash-lite (fastest, lightweight)
 * Secondary: gemini-2.0-flash
 * maxOutputTokens = 512, timeout = 10s per attempt
 */
export function getCloudGenerativeModel(modelName = "gemini-2.0-flash-lite"): GenerativeModel {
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
      timeout: 10000 // 10s per attempt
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
