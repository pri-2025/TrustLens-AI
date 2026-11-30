import React from 'react';
import ReactDOM from 'react-dom/client';
import App from './App.tsx';
import EvalPanel from './EvalPanel.tsx';
import './index.css';
import { getFirebaseApp } from './firebase.ts';

// Pre-initialize Firebase & App Check immediately on app boot
try {
  getFirebaseApp();
} catch (e) {
  console.warn('[TrustLens] Startup initialization notice:', e);
}

// Hidden developer route: #/eval runs the evaluation dataset in this browser.
const isEvalRoute = window.location.hash.startsWith('#/eval');

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    {isEvalRoute ? <EvalPanel /> : <App />}
  </React.StrictMode>
);
