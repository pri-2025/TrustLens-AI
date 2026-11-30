import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Two targets are built from the same source:
//   npm run build:web        -> --mode web        -> dist-web/        (base "/", served by Firebase Hosting)
//   npm run build:extension  -> --mode extension  -> dist-extension/  (base "./", unpacked MV3 extension)
// App Check mode is not set here: it comes from .env.web / .env.extension.
export default defineConfig(({ mode }) => {
  const isExtension = mode === 'extension';

  return {
    base: isExtension ? './' : '/',
    // public/ is shared; public-extension/ holds MV3-only files (manifest.json, service worker).
    publicDir: isExtension ? 'public-extension' : false,
    plugins: [react()],
    server: {
      port: 5173,
      host: '127.0.0.1'
    },
    build: {
      outDir: isExtension ? 'dist-extension' : 'dist-web',
      emptyOutDir: true,
      sourcemap: false
    }
  };
});
