import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// React frontend for the Itadori scanner UI.
// All /api/* endpoints (including /api/scan-custom, /api/upload, side-weapon jobs,
// and /api/ui-report/*) are served by the Python backend (`challenger dashboard --port 8000`).
const backend = process.env.CHALLENGER_BACKEND || 'http://127.0.0.1:8000';

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5174,
    proxy: {
      '/api': backend,
    },
  },
});
