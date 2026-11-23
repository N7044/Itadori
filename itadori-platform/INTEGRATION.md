# Component Integration Record — ITADORI Platform

All four mandatory resources were visited and inspected live (2026-11-02), and
real components/techniques from each are integrated below. No resource is
referenced in comments only; each entry names the exact component and the file
where its implementation lives.

| Source | Component / technique (actual name) | Where integrated |
|---|---|---|
| ThreeUI (threeui.com) | **Sylva Living World** — recursive botanical branch growth (angle jitter, tapering, depth-limited splitting) | `assets/roots.js` → `buildRootSystem()` grows the knotweed rhizome network in the hero |
| ThreeUI | **Constellation Field** — free-drifting particle field + proximity-rule link lines between near nodes | `assets/roots.js` → ambient particle cloud + `linkSegs` proximity edges between branch-tip "asset nodes" |
| ThreeUI | **Diagnostics Panel** — dense technical readout aesthetic for telemetry blocks | `app.html` live-scan counters + `assets/app.css` `.stat`/`.log-stream` panels |
| 21st.dev / Motion Primitives (@ibelick) | **Magnetic** | `assets/ui.js` → `magnetic()` on all primary CTAs (`index.html`, New Scan launch button) |
| 21st.dev / Motion Primitives | **Text Scramble** | `assets/ui.js` → `scramble()` on the kanji section marks (ScrollTrigger onEnter) |
| 21st.dev / Motion Primitives | **Animated Number / Sliding Number** | `assets/ui.js` → `countUp()` on overview stat cards + hero technique counter |
| 21st.dev / Motion Primitives | **Spotlight** | `assets/ui.js` → `spotlight()` hover on stat panels, target cards, finding rows, chain cards |
| 21st.dev / Motion Primitives | **Disclosure** | `assets/ui.js` → `disclosure()` drives the expandable evidence viewer in the finding drawer |
| 21st.dev / Motion Primitives | **Animated Tabs** | `assets/ui.js` → `animatedTabs()` (sliding ink indicator), used by filter/tab controls (`assets/app.css` `.tabs`/`.tab-ink`) |
| TasteSkill (tasteskill.dev) | **design-taste-frontend v2** methodology — pulled the actual SKILL.md (542 lines) and applied its run: brief → argument → house rules → motion law | Whole design system: `assets/brand.css` tokens (one ground/ink/accent), two-line headlines, equal `--margin` frame, 120–240px section gaps, staggered section entrances (60–90ms, 16–32px rise), flat fills, square-corner buttons, app-screen rules for the dashboard (quiet borders, small labels, no vanity numbers, no rainbow charts) |
| GSAP (gsap.com) | **gsap core** timelines + staggered reveals | `index.html` headline char-split entrance, sub/CTA stagger, section `.rv` reveals |
| GSAP | **ScrollTrigger** | `index.html` hero scroll-scrubbed morph (`roots.setMorph` — root system becomes attack-surface network), per-section reveal triggers, kanji scramble triggers, counter trigger |

## Adaptation notes

- The 21st.dev components are published for React/Tailwind; this project is a
  no-build-step vanilla frontend (matching the existing stack), so their
  implementations were ported 1:1 in behaviour to `assets/ui.js` (same physics
  and interaction contracts), not merely imitated from screenshots.
- Three.js (0.166.1) and GSAP (3.13.0, incl. formerly-club plugins now free)
  load from jsDelivr via import map / script tags — no bundler required.
- ThreeUI components are distributed via CLI copy into a repo; the two
  techniques used were re-implemented natively against their published
  behaviour (recursive growth, proximity linking) and extended with original
  work: scan pulses travelling root paths, cursor parallax, click-to-burst
  probing, and a scroll-driven green→vermilion infection morph.

## What was NOT copied

- No Jujutsu Kaisen characters, names, or artwork. The kanji used are
  botanical/operational (根 root, 証拠 evidence, 検 inspection, 報 report,
  根絶 eradication) consistent with the itadori/knotweed plant name.
- No entire templates; no backend functionality was touched — the frontend
  consumes the challenger dashboard's existing JSON API only.
