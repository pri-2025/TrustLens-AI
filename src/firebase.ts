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

// Configure App Check debug token BEFORE any App Check initialization
if (typeof self !== "undefined" && import.meta.env.DEV) {
  (self as any).FIREBASE_APPCHECK_DEBUG_TOKEN =
    import.meta.env.VITE_FIREBASE_APPCHECK_DEBUG_TOKEN || true;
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

/**
 * Initializes App Check exactly once before any cloud requests.
 * Uses the official debug provider in development (preserving enforcement on Google's backend)
 * and reCAPTCHA Enterprise in production.
 */
export function ensureAppCheckInitialized(app: FirebaseApp) {
  if (appCheckInstance || typeof window === "undefined") {
    return;
  }

  try {
    if (import.meta.env.DEV) {
      // In development the global self.FIREBASE_APPCHECK_DEBUG_TOKEN flag is set above.
      // Firebase's SDK debug-mode is ONLY triggered automatically when a first-party
      // provider (ReCaptchaEnterpriseProvider) is used. With a CustomProvider the debug
      // interception is skipped and the token exchange never happens → 401.
      // Solution: use ReCaptchaEnterpriseProvider with a placeholder key. In debug mode
      // the SDK ignores the reCAPTCHA attestation and exchanges the registered UUID
      // debug token for a real App Check JWT instead.
      const devKey =
        import.meta.env.VITE_RECAPTCHA_SITE_KEY ||
        "debug-placeholder-key-not-used-in-dev";
      appCheckInstance = initializeAppCheck(app, {
        provider: new ReCaptchaEnterpriseProvider(devKey),
        isTokenAutoRefreshEnabled: true
      });
      console.log(
        "[TrustLens] Firebase App Check initialized in Development Debug Mode. " +
        "Registered debug UUID will be exchanged for a real App Check JWT."
      );
    } else {
      // In production: Enforce reCAPTCHA Enterprise attestation
      const recaptchaKey = import.meta.env.VITE_RECAPTCHA_SITE_KEY;
      if (!recaptchaKey) {
        console.warn("[TrustLens] Missing VITE_RECAPTCHA_SITE_KEY for production App Check.");
        return;
      }
      appCheckInstance = initializeAppCheck(app, {
        provider: new ReCaptchaEnterpriseProvider(recaptchaKey),
        isTokenAutoRefreshEnabled: true
      });
      console.log("[TrustLens] Firebase App Check initialized with ReCaptchaEnterpriseProvider.");
    }
  } catch (err) {
    console.warn("[TrustLens] App Check initialization warning:", err);
  }
}

export function getFirebaseApp(): FirebaseApp {
  if (!appInstance) {
    const existingApps = getApps();
    if (existingApps.length > 0) {
      appInstance = existingApps[0];
    } else {
      if (!firebaseConfig.apiKey) {
        throw new Error(
          "Firebase API Key is missing. Check your .env.local configuration."
        );
      }
      appInstance = initializeApp(firebaseConfig);
    }

    // Ensure App Check is initialized immediately with the app instance
    ensureAppCheckInitialized(appInstance);
  }
  return appInstance;
}

export function getAIService(): AI {
  if (!aiInstance) {
    const app = getFirebaseApp();
    // Using the Gemini Developer API backend as configured in Firebase Console
    aiInstance = getAI(app, { backend: new GoogleAIBackend() });
  }
  return aiInstance;
}

/**
 * Creates a local-only generative model instance.
 * Enforces InferenceMode.ONLY_ON_DEVICE with onDeviceParams so data never leaves the client.
 */
export function getLocalGenerativeModel(): GenerativeModel {
  const ai = getAIService();
  return getGenerativeModel(ai, {
    mode: InferenceMode.ONLY_ON_DEVICE,
    onDeviceParams: {}
  });
}

/**
 * Creates a cloud-only generative model instance.
 * Enforces InferenceMode.ONLY_IN_CLOUD via inCloudParams.
 */
/**
 * Creates a cloud-only generative model instance.
 * Enforces InferenceMode.ONLY_IN_CLOUD via inCloudParams.
 * Uses gemini-2.0-flash-lite as the primary lightweight model (or gemini-2.0-flash).
 * maxOutputTokens is raised to 512 so that JSON structure and reasoning are not truncated.
 * Timeout per attempt is set to 10s (max total worst-case ~25s with 2 cascade attempts).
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

/**
 * Step 6: Gemini Nano readiness check using Chrome W3C Prompt API standards
 * Checks window.LanguageModel or window.ai.languageModel
 */
export async function checkGeminiNanoReadiness(): Promise<NanoReadinessReport> {
  const win = window as any;

  try {
    // 1. Standard W3C LanguageModel spec (Chrome 138+)
    if (typeof win.LanguageModel !== "undefined" && typeof win.LanguageModel.availability === "function") {
      const availability = await win.LanguageModel.availability();
      const status = String(availability).toLowerCase() as NanoReadinessStatus;
      return {
        status: normalizeAvailability(status),
        apiFound: "window.LanguageModel",
        message: getReadinessDescription(normalizeAvailability(status))
      };
    }

    // 2. Legacy / alternate Chrome ai.languageModel spec
    if (win.ai && win.ai.languageModel && typeof win.ai.languageModel.availability === "function") {
      const availability = await win.ai.languageModel.availability();
      const status = String(availability).toLowerCase() as NanoReadinessStatus;
      return {
        status: normalizeAvailability(status),
        apiFound: "window.ai.languageModel",
        message: getReadinessDescription(normalizeAvailability(status))
      };
    }

    // 3. Early window.ai.canCreateTextSession spec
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

/**
 * Triggers model initialization/download explicitly upon user interaction
 * Uses both Firebase AI Logic's initializeDeviceModel() and browser Prompt API
 */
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
