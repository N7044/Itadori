# ITADORI — DEMO SCRIPT (exact steps)

Total runtime: ~12–14 minutes. Slides: `ITADORI-Presentation.pptx` (15 slides, speaker notes included on every slide).

====================================================================
PART 0 — SETUP (do this 15 minutes BEFORE the audience arrives)
====================================================================

Open THREE terminals + one browser. All commands are PowerShell.

TERMINAL 1 — backend API:
    cd D:\Downloads\security_challenger_mvp_starter\security_challenger_mvp
    Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
    .\.venv\Scripts\Activate.ps1
    python -m challenger dashboard --port 8000
  Leave it running. (Note: the folder name repeats — you must be in the
  INNER security_challenger_mvp, the one with .venv and src.)

TERMINAL 2 — frontend:
    cd D:\Downloads\security_challenger_mvp_starter\frontend
    npm run dev
  Leave it running.

TERMINAL 3 — keep free for the live scan commands (Act 2). Same venv setup:
    cd D:\Downloads\security_challenger_mvp_starter\security_challenger_mvp
    .\.venv\Scripts\Activate.ps1

BROWSER:
  Tab 1:  http://127.0.0.1:5174          (dashboard)
  Tab 2:  http://127.0.0.1:5174/report   (report page)

GO / NO-GO CHECKS (all must pass):
  [ ] Dashboard badge top-right shows LIVE (green), NOT "demo dataset" (amber).
      Amber = backend not reachable — restart Terminal 1.
  [ ] Dashboard counters animate and converge.
  [ ] This file exists and opens:  data\repo-scan-3c206b1e4dda.md
      (the pre-run 99-CVE Heekaton report — your Act 2 punch line)
  [ ] These exist: data\scan-run-dbb1b6d90dc8.json, data\scan-run-f142dd1c3640.json
      (previous real DAST runs the report page can draw from)
  [ ] The git-history fixture exists:  D:\Downloads\security_challenger_mvp_starter\gitscan-demo
      (tiny demo repo: app.py is CLEAN now, but an AWS-style key hides in
      its history — this is your Act 3 guaranteed finding)
  [ ] git is on PATH (open a terminal, run: git --version)
  [ ] Browser zoom ~110% so the back row can read.
  [ ] Laptop charger plugged in, notifications off.

====================================================================
PART 1 — SLIDES (~5 min)
====================================================================

Present slides 1–13. Every slide has speaker notes with what to say.
The four slides that MUST land:
  - Slide 4  (proof-driven verdicts + the ${97*89} = 8633 example)
  - Slide 7  (repo-scan: 139 files / 318 deps / 99 highs / 178 s — REAL numbers)
  - Slide 8  (git-scan working: clean file, dirty history, rotate not delete)
  - Slide 11 (battle-tested: two false-positive classes engineered away)

====================================================================
PART 2 — LIVE DEMO (~7 min)
====================================================================

--------------------------------------------------------------------
ACT 1 — DASHBOARD (~1.5 min)            [Browser Tab 1]
--------------------------------------------------------------------
DO:   Scroll slowly. Let the counters converge. Click one finding card
      to open the evidence modal. Press Ctrl+K to flash the palette.
SAY:  "Everything here is live from the Python backend — see the green
      LIVE badge. If the backend dies it honestly switches to a labelled
      demo dataset. It never fakes liveness."

--------------------------------------------------------------------
ACT 2 — REPO-SCAN, the SAST weapon (~3 min)    [Terminal 3]
--------------------------------------------------------------------
STEP 1 — instant live win (3 seconds):
    python -m challenger repo-scan https://github.com/octocat/Hello-World
SAY:  "Any GitHub URL. It downloads the repo as a ZIP — no git, nothing
      left behind — and runs three lenses: secrets, dependency CVEs,
      dangerous code patterns."

STEP 2 — the punch (DON'T wait 3 minutes live):
    python -m challenger repo-scan https://github.com/N7044/Heekaton--Your-coding-playground-DRF-
  Let it start, then immediately:
SAY:  "This takes about 3 minutes because it checks every dependency
      against the OSV vulnerability database. I ran it this morning —
      here is the report."
DO:   Open  data\repo-scan-3c206b1e4dda.md  (VS Code or browser).
      Scroll the table slowly.
SAY:  "Our own project: 139 files, 318 dependencies, 99 high findings —
      all real CVEs with fix versions. axios alone: 37. Static findings
      are candidates for review — the report says so on its face."
(OPTION B — if your slot is 20+ min: launch this command at the very
START of your talk instead, and alt-tab back at the end for the live
summary and exit code 1. More dramatic, needs the timing to work out.)

--------------------------------------------------------------------
ACT 3 — GIT HISTORY, the third weapon (~1.5 min)   [Terminal 3]
--------------------------------------------------------------------
DO:   Open the fixture repo in a terminal and show the file is CLEAN:
          type D:\Downloads\security_challenger_mvp_starter\gitscan-demo\app.py
      (It only contains print('hello') — nothing suspicious.)
SAY:  "This developer committed an AWS key, panicked, and deleted it.
      The code looks clean. But git never forgets."
DO:   Run the third weapon:
          python -m challenger git-scan D:\Downloads\security_challenger_mvp_starter\gitscan-demo
      It prints:  Findings: 1 — [HIGH] aws-access-key-id in app.py
      and exits with code 1. Report: data\git-scan-demo.json (pre-run).
SAY:  "git-scan walks the commit history and scans every line that was
      ever ADDED. Deleting a secret from the code does NOT delete it
      from history — the only fix is to ROTATE the credential. The
      report keeps a masked preview and the commit SHAs as proof —
      never the raw secret."
(KEY LINE if they remember one thing: "Once a secret touches git
history, deleting the file doesn't save you — you must change the
secret itself.")

--------------------------------------------------------------------
ACT 4 — SCAN CONSOLE, the DAST weapon (~4 min)   [Browser Tab 1 → /scan]
--------------------------------------------------------------------
DO:   1. Enter target:  https://dicompute.ai   (authorized test target)
      2. Show the 46 checkboxes: "The user arms EXACTLY what runs."
      3. For demo speed, arm ONLY this fast set (untick the rest):
           fingerprint_tech, headers, cookies, cors, csrf,
           http_methods, tls_certificate, sensitive_paths
      4. Click DEPLOY.
SAY:  "When I hit deploy, the UI forges a real scan config in the
      background and the Python engine starts hunting — same engine as
      the CLI, no mock. Full 46 on a big site takes ~26 minutes; this
      fast set finishes in a few."
DO:   Let the console stream. Don't wait for it — move to Act 5 and
      come back for the finish if time allows.

--------------------------------------------------------------------
ACT 5 — REPORT & EVIDENCE (~1.5 min)      [Browser Tab 2]
--------------------------------------------------------------------
DO:   Expand one CONFIRMED finding. Show: payload, response evidence,
      the full probed URL. Point at the verdict chips.
SAY:  "Black Flash means confirmed with reproducible evidence. Exorcised
      means we tested and disproved it. Still lurking means honestly
      inconclusive. And every report also exists as JSON, HTML, SARIF,
      PDF, Markdown and TXT — SARIF plugs straight into GitHub code
      scanning."

WRAP — back to slide 15:
SAY:  "Itadori doesn't promise. It proves. Questions?"

====================================================================
PART 3 — BACKUP PLANS (memorize)
====================================================================

* Wi-Fi dies mid-demo:
  The UI falls back to the labelled demo dataset — every page still
  works, badge turns amber. Acknowledge it with a joke ("honesty badge
  doing its job") and keep clicking. All pre-generated reports in
  data\ still open locally.

* Backend won't start:
  The scan page runs a full demo simulation (46/46, done banner) even
  with no backend. Demo Acts 1, 4, 5 still work.

* git-scan fixture is missing:
  Skip Act 3 gracefully (slide 3 covers the concept), or rebuild it in
  30 seconds — the exact fixture commands are at the bottom of this file.

* repo-scan can't reach GitHub:
  Scan Itadori itself, no network needed:
      python -m challenger repo-scan . --no-intel
  ("The tool scanning its own source" is a great party trick.)

* Live scan stalls or target is down:
  Switch to stored runs:
      python -m challenger runs
      python -m challenger show <run-id>
  and drive the report page off the previous dicompute run.

====================================================================
PART 4 — LIKELY QUESTIONS (one-line answers)
====================================================================

Q: False positives?
A: Every finding needs reproducible proof; checks refute themselves
   before confirming. We found two false-positive CLASSES on real scans
   and engineered them away — with regression tests.

Q: Is it safe / legal?
A: Scope-gated targets, a hard kill-chain cap (it cannot go past
   exploitation confirmation), rate limiting, and an SSRF-proof
   transport. We only test what we're authorized to test.

Q: How is this different from Burp / OWASP ZAP?
A: Three weapons in one (DAST + SAST + git history), verdicts with
   evidence instead of warnings, an honest "inconclusive" state, and
   CI-ready exit codes (0 clean / 1 findings / 2 bad target).

Q: What happens to leaked secrets it finds?
A: Never stored raw — masked excerpt, SHA-256 hash, entropy score only.

Q: A developer committed a key, then deleted it. Are we safe?
A: No — git history keeps it forever. That's exactly what the third
   weapon, git-scan, finds. The only fix is rotating the credential.

Q: How fast is it really?
A: The floor is math: requests ÷ rate-limit. Parallel runner up to 64
   targets — measured 50 targets / 10,637 requests in 26 minutes;
   the serial equivalent was 4–6 hours.

Q: What's next?
A: Frontend reverse engineering — recover a live site's original source
   from its source-maps and run all SAST lenses on it. SAST without
   repo access.

====================================================================
APPENDIX — rebuild the Act 3 fixture (30 seconds, Git Bash)
====================================================================

If D:\Downloads\security_challenger_mvp_starter\gitscan-demo is missing:

    cd /d/Downloads/security_challenger_mvp_starter
    mkdir gitscan-demo && cd gitscan-demo
    git init && git config user.email demo@demo.dev && git config user.name Demo
    echo "print('hello')" > app.py
    git add -A && git commit -m "initial"
    echo 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"' >> app.py
    git add -A && git commit -m "add config"
    sed -i '/AWS_KEY/d' app.py
    git add -A && git commit -m "remove leaked key"

(AKIAIOSFODNN7EXAMPLE is AWS's own documentation example key — a safe,
deliberately-fake secret.) Then pre-run the report:

    cd /d/Downloads/security_challenger_mvp_starter/security_challenger_mvp
    ./.venv/Scripts/python.exe -m challenger git-scan D:/Downloads/security_challenger_mvp_starter/gitscan-demo -o data/git-scan-demo.json
