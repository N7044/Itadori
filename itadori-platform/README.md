# ITADORI Platform — 虎杖

Premium, evidence-driven frontend for the challenger security scanner.
Named for Japanese knotweed: deep roots (hidden attack surface), resilience
(persistent assessment), interconnected rhizomes (attack paths).

Two surfaces:

- **index.html** — cinematic landing page: interactive 3D root-network hero
  (Three.js), GSAP scroll story, the proof model, the 46-technique kill chain.
- **app.html** — the full security-operations application: 14 modules wired to
  the real challenger dashboard API.

## Run it

```bash
# 1) the scanner backend (existing project — unchanged)
cd ..\security_challenger_mvp
.\.venv\Scripts\python.exe -m challenger dashboard --port 8000

# 2) this frontend (static server + /api proxy, stdlib only)
cd ..\itadori-platform
python serve.py            # http://127.0.0.1:5173
```

Open http://127.0.0.1:5173/ for the landing page, `/app.html` for the app.

Without the backend the app runs on a **clearly labelled demo dataset**
(banner on every screen); configure the API base in Settings.

## Modules (app.html)

Overview · New Scan · Scan History · Targets · Findings (evidence explorer) ·
Attack Surface · Secrets Intelligence · Threat Intelligence · Attack Paths
(interactive graph) · Baselines & Diffs · Verification · Reports
(JSON/SARIF client-side, PDF/HTML/MD/TXT via native writers) ·
Integrations · Settings.

Keyboard: Ctrl/Cmd+K command palette, Esc closes drawers.

## Backend contract

Reads: `/api/runs`, `/api/run/<id>`, `/api/run/<id>/findings`,
`/api/finding/<id>`, `/api/baseline`, `/api/configs`, `/api/scans`,
`/api/scan/<job>`. Mutations (with `X-Challenger-Client: challenger-dashboard`):
`/api/scan`, `/api/baseline/accept`, `/api/baseline/accept-run`,
`/api/baseline/remove`. No fabricated results: unreachable backend = demo mode,
always labelled.

## Structure

- `index.html`, `app.html` — the two surfaces
- `assets/brand.css` — design tokens (vermilion / botanical green / ivory)
- `assets/roots.js` — Three.js hero (root system → attack-surface morph)
- `assets/ui.js` — micro-interactions (Magnetic, Scramble, CountUp, Spotlight,
  Disclosure, AnimatedTabs, toasts, command palette)
- `assets/api.js` — backend client with demo fallback
- `assets/demo-data.js` — labelled demo dataset + scan-job simulator
- `assets/app.js` — SPA: router + all 14 modules
- `serve.py` — static + /api reverse proxy (stdlib)
- `INTEGRATION.md` — mandatory resource integration record

Accessibility: `prefers-reduced-motion` respected everywhere, keyboard
navigation, focus-visible rings, aria labels on interactive canvas regions.
