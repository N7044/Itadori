import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { scanCustomMiddleware, DEFAULT_CONFIG_DIR } from './config-forge.mjs';

// React frontend for the Itadori scanner UI.
// /api/* is proxied to the challenger dashboard (python -m challenger dashboard --port 8000),
// same contract as itadori-ui/serve.py — no backend changes needed.
// POST /api/scan-custom is handled HERE (scan-forge): forges a config from the
// entered target + armed techniques, writes it into the challenger repo, and
// forwards the launch to the dashboard. Env overrides: CHALLENGER_CONFIG_DIR,
// CHALLENGER_BACKEND.
const configDir = process.env.CHALLENGER_CONFIG_DIR || DEFAULT_CONFIG_DIR;
const backend = process.env.CHALLENGER_BACKEND || 'http://127.0.0.1:8000';

function scanForge() {
  const mw = scanCustomMiddleware(configDir, backend);
  return {
    name: 'itadori-scan-forge',
    configureServer(server) { server.middlewares.use(mw); },
    configurePreviewServer(server) { server.middlewares.use(mw); },
  };
}

export default defineConfig({
  plugins: [react(), scanForge()],
  server: {
    port: 5174,
    proxy: {
      '/api': backend,
    },
  },
});
