# Itadori UI 虎杖

Standalone UI for the Itadori security scanner. Pure HTML/CSS/JS with mock
data (data.js) — NOT connected to the Python backend yet. Design first,
wire later.

## Theme: the vessel that hunts curses

Named after Yuji Itadori (Jujutsu Kaisen) — the sorcerer who swallowed the
King of Curses (Ryomen Sukuna, our rival scanner's namesake) and became its
vessel: dangerous power, held in check by a vow, used to exorcise curses.
That is exactly what this scanner is: 46 hostile techniques, bound by an
ethical vow, exorcising vulnerabilities with proof.

Theme mapping:
- Black Flash 黒閃 — cursed energy connecting with impossible precision =
  CONFIRMED verdicts (proof, not pattern-matching). Confirmed cards burst
  black-red sparks on open.
- Binding Vow 縛り — power accepted limits = the kill chain hard-stop at
  exploitation_confirmation (install/C2 phases struck through).
- Domain Expansion 領域展開 — a space where every technique lands = a scan
  run where every check produces a verdict. Rendered as rotating kanji
  rings behind the journey.
- Exorcised 祓 = rejected findings · Still lurking 潜 = inconclusive.
- Cursed techniques 術式 = the 46 checks; special-grade 特級 = the flagship
  features nobody else ships.

## Pages

- index.html — cinematic dashboard (JJK theme):
  char-split hero with giant outlined 虎 kanji, rising cursed-energy embers
  (mouse-reactive), katana cursor trail on fast moves, binding-vow banner,
  scan terminal replay, verdict ring donut, clickable domain journey with
  rotating kanji rings, dual marquee of all 46 checks, 3D-tilt technique
  cards (special/grade-1/new tags), ITADORI vs SUKUNA technique ledger
  (19 rows), findings explorer with ⌘K command palette, attack-chain
  stepper with kanji numerals, editorial report CTA.
  COMBAT LAYER:
  - fight scene in the hero (canvas, hidden on mobile): Itadori's violet
    silhouette vs a red Curse — approach, windup, dodge-in counter, two
    snap punches with dust + slash impacts, then a Black Flash finisher
    (giant 黒閃 text + screen shake) that floors the curse; it rises and
    the choreography loops
  - sword slashes: bright tapered streaks that cut across the screen when
    filtering findings, clicking the Black Flash CTA, or opening a
    confirmed finding
  - screen shake (small/large) on every impact
  - cleave reveal: section headers are swept by a red slash line as they
    scroll into view
- report.html — editorial findings report: broadsheet serif, kanji masthead,
  binding-vow standfirst, verdict margins, expandable evidence entries,
  sticky filter bar, print/PDF stylesheet, deep links (#f-004).
- scan.html — the hunt console (Sukuna-style post-login flow):
  target URL input with live validation + binding-vow chips, the full
  46-technique checklist grouped by kill-chain phase (select-all per phase,
  special-grade 特 marks on the flagships), deploy gate (valid URL + ≥1
  technique), then a live console: overall progress bar with shimmer + ETA,
  per-phase progress cards (queued → running → sealed), live typewriter
  log, findings surfacing in real time (confirmed ones trigger a sword
  slash + shake), live verdict counters, abort button, and a completion
  banner linking to the report.
- data.js — shared mock dataset. This is the seam where the backend plugs in.
- 001/002/003 folders — original sketch variants (002 was the winner).
- 004/005/006 folders — second-round options in the same lineage:
  004-terminal-warroom (phosphor CRT ops console with 黒閃 stamp FX),
  005-ink-scroll (washi ink-painting report with hanko seal stamps),
  006-duel-stage (arcade fighting-game HUD: HP bars, canvas duel, K.O.).

Component inspiration credits: threeui.com (particle/shader energy),
tasteskill.dev (clean type system), 21st.dev (⌘K palette, badges),
gsap.com (char-split motion typography).

Open directly:

    start itadori-ui/index.html
    start itadori-ui/report.html

## Next step

Replace data.js with live data from challenger serve: RUN from the run
record, FINDINGS from deduped findings, CHAIN from analysis/chains,
SCAN_LOG from audit events, PHASES from killchain.CHECK_PHASES.
