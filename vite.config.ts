import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Three targets are built from the same source:
//   npm run build:web        -> --mode web        -> dist-web/        (base "/", served by Firebase Hosting)
//   npm run build:extension  -> --mode extension  -> dist-extension/  (base "./", unpacked MV3 extension)
//   npm run build:pages      -> --mode pages      -> dist-pages/      (base "/TrustLens-AI/", GitHub Pages)
// App Check mode is not set here: it comes from .env.web / .env.extension / .env.pages.
export default defineConfig(({ mode }) => {
  const isExtension = mode === 'extension';
  // GitHub Pages serves this repository from a subpath, so asset URLs need that prefix.
  const isPages = mode === 'pages';

  return {
    base: isExtension ? './' : isPages ? '/TrustLens-AI/' : '/',
    // public/ is shared; public-extension/ holds MV3-only files (manifest.json, service worker).
    publicDir: isExtension ? 'public-extension' : false,
    plugins: [react()],
    server: {
      port: 5173,
      host: '127.0.0.1'
    },
    build: {
      outDir: isExtension ? 'dist-extension' : isPages ? 'dist-pages' : 'dist-web',
      emptyOutDir: true,
      sourcemap: false
    }
  };
});
