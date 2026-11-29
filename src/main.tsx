import React from 'react';
import ReactDOM from 'react-dom/client';
import App from './App.tsx';
import './index.css';
import { getFirebaseApp } from './firebase.ts';

// Pre-initialize Firebase & App Check immediately on app boot
try {
  getFirebaseApp();
} catch (e) {
  console.warn('[TrustLens] Startup initialization notice:', e);
}

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
