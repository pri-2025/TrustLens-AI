/**
 * Bundles and runs the test suites.
 *
 * The application modules import the Firebase SDK and use `import.meta.env`,
 * neither of which resolves in plain Node. esbuild bundles each suite with:
 *   - the four Firebase packages aliased to tests/mocks/firebase-sdk.mjs
 *   - `import.meta.env` replaced by a static development configuration
 *   - `self` mapped to globalThis so the browser code path runs
 * Output goes to .test-dist/ (gitignored). No patching of built files.
 */
import { build } from "esbuild";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const mock = path.join(here, "mocks", "firebase-sdk.mjs");

const SUITES = [
  "phase3-eval.mjs",
  "stageB-eval.mjs",
  "remote-config-eval.mjs",
  "phase4-eval.mjs",
  "model-guard-eval.mjs"
];

const env = {
  VITE_FIREBASE_API_KEY: "test-api-key",
  VITE_FIREBASE_AUTH_DOMAIN: "test.firebaseapp.com",
  VITE_FIREBASE_PROJECT_ID: "test-project",
  VITE_FIREBASE_STORAGE_BUCKET: "test.appspot.com",
  VITE_FIREBASE_MESSAGING_SENDER_ID: "000000000000",
  VITE_FIREBASE_APP_ID: "1:000000000000:web:test",
  VITE_FIREBASE_MEASUREMENT_ID: "",
  VITE_APPCHECK_MODE: "debug",
  // Placeholder only: the App Check mock never exchanges it. Deliberately not UUID-shaped.
  VITE_FIREBASE_APPCHECK_DEBUG_TOKEN: "test-debug-token-placeholder",
  VITE_RECAPTCHA_SITE_KEY: "",
  DEV: false,
  PROD: true
};

await build({
  entryPoints: SUITES.map((name) => path.join(here, name)),
  outdir: path.join(root, ".test-dist"),
  bundle: true,
  format: "esm",
  platform: "node",
  target: "node20",
  logLevel: "warning",
  outExtension: { ".js": ".mjs" },
  alias: {
    "firebase/app": mock,
    "firebase/ai": mock,
    "firebase/app-check": mock,
    "firebase/remote-config": mock
  },
  define: {
    "import.meta.env": JSON.stringify(env),
    self: "globalThis",
    // Browser-shaped runtime: the Remote Config tier logic is guarded by
    // `typeof window === "undefined"`, so tests must provide one.
    window: "globalThis"
  }
});

let failed = 0;
for (const suite of SUITES) {
  const outfile = path.join(root, ".test-dist", suite.replace(/\.mjs$/, ".mjs"));
  console.log(`\n▶ ${suite}`);
  const run = spawnSync(process.execPath, [outfile], { stdio: "inherit", cwd: root });
  if (run.status !== 0) failed++;
}

if (failed > 0) {
  console.error(`\n${failed} suite(s) failed.`);
  process.exit(1);
}
console.log("\nAll suites passed.");
