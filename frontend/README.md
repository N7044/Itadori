# ITADORI — React frontend

React (Vite) port of the approved itadori-ui 002/003 lineage. Same theme, same
animations, same API contract — the Python backend is untouched.

## Run

```bash
# 1. backend (from the scanner folder)
cd ..\security_challenger_mvp
.venv\Scripts\python.exe -m challenger dashboard --port 8000

# 2. frontend (this folder)
npm install        # first time only
npm run dev        # http://127.0.0.1:5174
```

`vite.config.js` proxies `/api/*` → `http://127.0.0.1:8000`, so the browser
never hits CORS. Backend offline → every page shows the amber
"demo dataset" badge and runs on the bundled mock data (honesty marker,
non-negotiable). Scan console Deploy fires a REAL scan job when live,
a labelled demo simulation when offline.

## Routes

- `/`       — cinematic dashboard (002): hero fight scene, terminal replay,
              verdict donut, domain journey, techniques, vs-Sukuna ledger,
              findings explorer + ⌘K palette
- `/report` — editorial broadsheet report (003), print/PDF-ready
- `/scan`   — hunt console: target input + 46-technique arming + live console

## Layout

- `src/data.js`   — demo dataset (RUN/PHASES/FEATURES/FINDINGS/CHAIN/SCAN_LOG)
- `src/api.js`    — live bridge to the challenger dashboard API; mutates
                    data.js globals in place, dispatches `itadori:data`,
                    lazy per-finding evidence, scan launch + log polling
- `src/pages/`    — Dashboard.jsx / Report.jsx / Scan.jsx
- `src/styles/`   — dash.css (global), report.css (.report-page), scan.css (.scan-page)

Build: `npm run build` → `dist/` (static; any static server can host it,
but `/api` must still be proxied to the dashboard to go live).
