import { defineConfig } from 'vite';

export default defineConfig({
  build: {
    lib: {
      entry: {
        pii: 'src/pii.ts',
        rules: 'src/rules.ts',
        language: 'src/language.ts',
        remoteConfig: 'src/remoteConfig.ts',
        pipeline: 'src/pipeline.ts'
      },
      formats: ['es']
    },
    outDir: '.test-dist',
    emptyOutDir: true,
    rollupOptions: {
      external: [
        './firebase',
        './firebase.ts',
        './rules.default.json',
        'firebase/app',
        'firebase/ai',
        'firebase/app-check',
        'firebase/remote-config'
      ]
    }
  }
});
