// ITADORI presentation deck generator — dark JJK theme.
// Canvas: LAYOUT_WIDE 13.3 x 7.5 inches.
const pptxgen = require("pptxgenjs");

// ---- palette (from the actual Itadori UI) ----
const BG = "0B0B12";        // void black
const PANEL = "16161F";     // card
const PANEL2 = "1D1D2A";    // lighter card
const VIOLET = "7C5CFF";    // cursed energy
const BLUE = "4F8CFF";
const RED = "FF3131";       // Black Flash = confirmed
const GOLD = "F0B429";      // Binding Vow
const GREEN = "3FB96A";     // exorcised = rejected
const AMBER = "E8A33D";     // lurking = inconclusive
const INK = "F2F2F7";       // main text
const MUTED = "9A9AB0";     // secondary text

const TITLE_FONT = "Cambria";
const BODY_FONT = "Calibri";
const MONO_FONT = "Courier New";
const KANJI_FONT = "Yu Gothic";

const pres = new pptxgen();
pres.layout = "LAYOUT_WIDE"; // 13.3 x 7.5
pres.title = "ITADORI — Security Assessment Challenger";

const W = 13.3, H = 7.5, M = 0.6; // margins

function kanji(slide, char, opts = {}) {
  slide.addText(char, {
    x: opts.x ?? 9.6, y: opts.y ?? 0.2, w: opts.w ?? 3.5, h: opts.h ?? 3.5,
    fontFace: KANJI_FONT, fontSize: opts.size ?? 150, bold: true,
    color: VIOLET, transparency: 88, align: "center", valign: "middle",
    margin: 0,
  });
}

function header(slide, title, sub) {
  slide.addText(title, {
    x: M, y: 0.35, w: 10.5, h: 0.75, fontFace: TITLE_FONT, fontSize: 34,
    bold: true, color: INK, margin: 0, align: "left", valign: "middle",
  });
  if (sub) {
    slide.addText(sub, {
      x: M, y: 1.1, w: 10.5, h: 0.4, fontFace: BODY_FONT, fontSize: 14,
      italic: true, color: VIOLET, margin: 0, align: "left", valign: "middle",
    });
  }
}

function card(slide, x, y, w, h, fill = PANEL) {
  slide.addShape("roundRect", {
    x, y, w, h, fill: { color: fill }, rectRadius: 0.09,
    shadow: { type: "outer", blur: 6, offset: 2, angle: 90, color: "000000", opacity: 0.5 },
  });
}

function bullets(slide, items, x, y, w, h, opts = {}) {
  slide.addText(
    items.map((t, i) => ({
      text: t, options: {
        bullet: { code: "25AA", indent: 12 }, color: opts.color ?? INK,
        fontSize: opts.fontSize ?? 13.5, breakLine: i !== items.length - 1,
        paraSpaceAfter: opts.paraSpaceAfter ?? 8,
      },
    })),
    { x, y, w, h, fontFace: BODY_FONT, margin: 0, align: "left", valign: "top", lineSpacingMultiple: 1.05 }
  );
}

function chip(slide, text, x, y, w, color) {
  slide.addText(text, {
    x, y, w, h: 0.42, fontFace: BODY_FONT, fontSize: 12.5, bold: true,
    color: "FFFFFF", align: "center", valign: "middle", margin: 0,
    fill: { color }, shape: "roundRect", rectRadius: 0.21,
  });
}

function stat(slide, num, label, x, y, w, color = VIOLET, numSize = 44) {
  slide.addText(num, {
    x, y, w, h: 0.85, fontFace: MONO_FONT, fontSize: numSize, bold: true,
    color, align: "center", valign: "middle", margin: 0,
  });
  slide.addText(label, {
    x, y: y + 0.85, w, h: 0.55, fontFace: BODY_FONT, fontSize: 12,
    color: MUTED, align: "center", valign: "top", margin: 0,
  });
}

function footer(slide, n) {
  slide.addText(`ITADORI · Security Assessment Challenger · ${n}`, {
    x: 0, y: 7.12, w: W, h: 0.3, fontFace: BODY_FONT, fontSize: 9,
    color: MUTED, align: "center", valign: "middle", margin: 0,
  });
}

function newSlide() {
  const s = pres.addSlide();
  s.background = { color: BG };
  return s;
}

// ================================================================ 1 TITLE
{
  const s = newSlide();
  kanji(s, "領域展開", { x: 3.4, y: 1.3, w: 6.5, h: 5.5, size: 170 });
  s.addText("ITADORI", {
    x: 0, y: 2.0, w: W, h: 1.5, fontFace: TITLE_FONT, fontSize: 80, bold: true,
    color: INK, align: "center", valign: "middle", margin: 0, charSpacing: 6,
  });
  s.addText("S E C U R I T Y   A S S E S S M E N T   C H A L L E N G E R", {
    x: 0, y: 3.55, w: W, h: 0.5, fontFace: BODY_FONT, fontSize: 16, bold: true,
    color: VIOLET, align: "center", valign: "middle", margin: 0, charSpacing: 3,
  });
  s.addText("The proof-driven security scanner that never cries wolf.", {
    x: 0, y: 4.15, w: W, h: 0.5, fontFace: BODY_FONT, fontSize: 16, italic: true,
    color: MUTED, align: "center", valign: "middle", margin: 0,
  });
  chip(s, "46 DAST techniques", 3.1, 5.05, 2.3, VIOLET);
  chip(s, "SAST repo-scan", 5.6, 5.05, 2.1, BLUE);
  chip(s, "Git history secrets", 7.9, 5.05, 2.3, GOLD);
  s.addText("Project presentation & live demo", {
    x: 0, y: 6.6, w: W, h: 0.4, fontFace: BODY_FONT, fontSize: 12, color: MUTED,
    align: "center", valign: "middle", margin: 0,
  });
  s.addNotes("Introduce Itadori by name: a security scanner WE built. One line to remember: it never reports a vulnerability it can't prove. Three weapons: attacks running websites (DAST), reads source code (SAST repo-scan), and digs git history for leaked secrets.");
}

// ================================================================ 2 PROBLEM
{
  const s = newSlide();
  kanji(s, "狼", { x: 10.2, y: 4.3, w: 2.8, h: 2.8, size: 120 });
  header(s, "The problem: scanners cry wolf", "Why we stopped trusting scanner reports");
  const cw = 3.9, gap = 0.25, y0 = 1.9;
  const cards = [
    ["1,000s of findings", "Every scanner dumps a mountain of 'issues' — but which 3 are REAL? Nobody knows without hours of manual checking.", RED],
    ["No evidence", "A report line 'possible SQL injection' with no payload, no response, no proof. You can't act on a maybe.", AMBER],
    ["Alert fatigue", "Teams start ignoring the scanner. The one real, critical bug drowns in 200 false alarms.", GOLD],
  ];
  cards.forEach(([t, d, c], i) => {
    const x = M + i * (cw + gap);
    card(s, x, y0, cw, 2.6);
    s.addText(t, { x: x + 0.25, y: y0 + 0.2, w: cw - 0.5, h: 0.5, fontFace: TITLE_FONT, fontSize: 19, bold: true, color: c, margin: 0, valign: "middle" });
    s.addText(d, { x: x + 0.25, y: y0 + 0.75, w: cw - 0.5, h: 1.7, fontFace: BODY_FONT, fontSize: 12.5, color: INK, margin: 0, valign: "top", lineSpacingMultiple: 1.1 });
  });
  card(s, M, 4.9, 12.1, 1.7, PANEL2);
  s.addText("Our answer", { x: M + 0.3, y: 5.05, w: 2.2, h: 0.4, fontFace: TITLE_FONT, fontSize: 15, bold: true, color: VIOLET, margin: 0 });
  s.addText("Build a scanner where every finding carries a verdict and reproducible evidence — confirmed, rejected, or an honest 'inconclusive'. A tool that says 'we don't know' when it doesn't know.", {
    x: M + 0.3, y: 5.5, w: 11.5, h: 1.0, fontFace: BODY_FONT, fontSize: 13.5, color: INK, margin: 0, valign: "top", lineSpacingMultiple: 1.12,
  });
  footer(s, 2);
  s.addNotes("Set up the pain: existing scanners produce noise. Tell a story: run any scanner on any site — you get hundreds of warnings, almost all false. The industry calls this alert fatigue. Our answer: proof or silence.");
}

// ================================================================ 3 WHAT IS ITADORI
{
  const s = newSlide();
  kanji(s, "術", { x: 10.4, y: 0.3, w: 2.6, h: 2.6, size: 110 });
  header(s, "What is Itadori?", "One tool — three weapons against real weaknesses");
  const cw = 3.9, gap = 0.25, y0 = 1.9;
  const weapons = [
    ["WEAPON 1 — DAST", VIOLET, "Attacks the RUNNING app like a real attacker", ["46 techniques: XSS, SQLi, SSTI, SSRF, cmdi, JWT, CORS, smuggling…", "Sends real payloads, watches real responses", "Confirms only with reproducible proof"]],
    ["WEAPON 2 — SAST", BLUE, "Reads the SOURCE CODE without running it", ["repo-scan: paste a GitHub URL, get a report", "3 lenses: leaked secrets · dependency CVEs (OSV) · 30 dangerous-code rules", "Works on local folders too"]],
    ["WEAPON 3 — GIT HISTORY", GOLD, "Finds secrets that were DELETED", ["git-scan walks commit history", "A password removed yesterday is still leaked", "Redacted output — secrets never stored raw"]],
  ];
  weapons.forEach(([t, c, sub, items], i) => {
    const x = M + i * (cw + gap);
    card(s, x, y0, cw, 3.6);
    s.addText(t, { x: x + 0.25, y: y0 + 0.18, w: cw - 0.5, h: 0.4, fontFace: BODY_FONT, fontSize: 13, bold: true, color: c, margin: 0, charSpacing: 1 });
    s.addText(sub, { x: x + 0.25, y: y0 + 0.6, w: cw - 0.5, h: 0.65, fontFace: TITLE_FONT, fontSize: 14.5, bold: true, color: INK, margin: 0, valign: "top" });
    bullets(s, items, x + 0.25, y0 + 1.35, cw - 0.5, 2.1, { fontSize: 11.5, paraSpaceAfter: 6 });
  });
  card(s, M, 5.75, 12.1, 1.0, PANEL2);
  s.addText("Around the weapons:  React + Vite live dashboard  ·  6 report formats (JSON / HTML / SARIF / PDF / MD / TXT)  ·  SQLite evidence store  ·  CI-ready exit codes", {
    x: M + 0.3, y: 5.75, w: 11.5, h: 1.0, fontFace: BODY_FONT, fontSize: 12.5, color: INK, margin: 0, valign: "middle", lineSpacingMultiple: 1.15,
  });
  footer(s, 3);
  s.addNotes("Three weapons: DAST attacks the live app, SAST reads the code, git-scan digs deleted secrets out of history. Emphasize: most tools do ONE of these. Itadori does all three with one evidence philosophy.");
}

// ================================================================ 4 PHILOSOPHY
{
  const s = newSlide();
  kanji(s, "証", { x: 10.3, y: 0.3, w: 2.7, h: 2.7, size: 115 });
  header(s, "The philosophy: proof-driven verdicts", "Every finding ends in one of three honest states");
  const cw = 3.9, gap = 0.25, y0 = 1.95;
  const verdicts = [
    ["CONFIRMED", RED, "Black Flash 黒閃", "Reproducible evidence attached: the payload, the response, the exact URL. Impossible to fake."],
    ["REJECTED", GREEN, "Exorcised 祓", "The check tried its best and DISPROVED the issue. Reported so you know it was tested, not skipped."],
    ["INCONCLUSIVE", AMBER, "Still lurking 潜", "The honest 'we don't know'. Needs a human, a second account, or a different vantage point."],
  ];
  verdicts.forEach(([t, c, k, d], i) => {
    const x = M + i * (cw + gap);
    card(s, x, y0, cw, 2.35);
    s.addText(t, { x: x + 0.25, y: y0 + 0.15, w: cw - 0.5, h: 0.45, fontFace: TITLE_FONT, fontSize: 19, bold: true, color: c, margin: 0 });
    s.addText(k, { x: x + 0.25, y: y0 + 0.6, w: cw - 0.5, h: 0.35, fontFace: BODY_FONT, fontSize: 11.5, italic: true, color: MUTED, margin: 0 });
    s.addText(d, { x: x + 0.25, y: y0 + 1.0, w: cw - 0.5, h: 1.25, fontFace: BODY_FONT, fontSize: 12, color: INK, margin: 0, valign: "top", lineSpacingMultiple: 1.1 });
  });
  card(s, M, 4.65, 12.1, 2.0, PANEL2);
  s.addText("What 'proof' looks like — template injection (SSTI)", { x: M + 0.3, y: 4.8, w: 8, h: 0.4, fontFace: TITLE_FONT, fontSize: 15, bold: true, color: VIOLET, margin: 0 });
  s.addText("Send  ${97*89}  →  page must answer  8633      AND      send  ${71*83}  →  page must answer  5893", {
    x: M + 0.3, y: 5.3, w: 11.5, h: 0.45, fontFace: MONO_FONT, fontSize: 14, bold: true, color: INK, margin: 0, valign: "middle",
  });
  s.addText("One matching number could be page noise. Two independent arithmetic results = the server REALLY evaluated our input. Checks also try to disprove themselves (refute votes) before claiming a win — and timing-based confirmations are automatically re-run serially to kill latency false-positives.", {
    x: M + 0.3, y: 5.8, w: 11.5, h: 0.8, fontFace: BODY_FONT, fontSize: 12, color: MUTED, margin: 0, valign: "top", lineSpacingMultiple: 1.1,
  });
  footer(s, 4);
  s.addNotes("This is THE differentiator — spend time here. Walk through the SSTI example: any scanner can send ${7*7}; ours demands TWO different multiplications evaluated correctly, matched as standalone numbers so random page content can't collide. Then the check argues against itself before confirming.");
}

// ================================================================ 5 ARCHITECTURE
{
  const s = newSlide();
  kanji(s, "流", { x: 10.4, y: 4.4, w: 2.6, h: 2.6, size: 110 });
  header(s, "How it works", "One pipeline from URL to evidence");
  const steps = [
    ["YAML CONFIG", "Targets, scope, 46 checks on/off, rate limits, ethics cap"],
    ["SAFE TRANSPORT", "DNS-pinned requests — SSRF & rebinding attacks blocked by design"],
    ["DISCOVERY", "Crawler + JS endpoint miner map the attack surface"],
    ["46 CHECKS", "Run in parallel — up to 64 targets at once"],
    ["VERIFICATION", "Findings re-probed; timing checks re-run serially"],
    ["EVIDENCE", "6 report formats + SQLite history, CI exit codes"],
  ];
  const bw = 1.87, gap = 0.16, y0 = 2.2;
  steps.forEach(([t, d], i) => {
    const x = M + i * (bw + gap);
    card(s, x, y0, bw, 2.5, i % 2 ? PANEL2 : PANEL);
    s.addText(String(i + 1), { x, y: y0 + 0.12, w: bw, h: 0.5, fontFace: MONO_FONT, fontSize: 22, bold: true, color: VIOLET, align: "center", margin: 0 });
    s.addText(t, { x: x + 0.08, y: y0 + 0.62, w: bw - 0.16, h: 0.55, fontFace: BODY_FONT, fontSize: 12, bold: true, color: INK, align: "center", margin: 0, valign: "top" });
    s.addText(d, { x: x + 0.12, y: y0 + 1.2, w: bw - 0.24, h: 1.2, fontFace: BODY_FONT, fontSize: 9.5, color: MUTED, align: "center", margin: 0, valign: "top", lineSpacingMultiple: 1.08 });
    if (i < steps.length - 1) {
      s.addText("→", { x: x + bw - 0.02, y: y0 + 0.95, w: gap + 0.08, h: 0.5, fontFace: BODY_FONT, fontSize: 16, bold: true, color: VIOLET, align: "center", margin: 0, valign: "middle" });
    }
  });
  card(s, M, 5.15, 12.1, 1.5, PANEL2);
  s.addText("Defense-in-depth transport", { x: M + 0.3, y: 5.3, w: 6, h: 0.4, fontFace: TITLE_FONT, fontSize: 15, bold: true, color: BLUE, margin: 0 });
  s.addText("Every outbound request resolves the host once, pins the IP, and refuses private/loopback ranges — so a malicious target can't redirect the scanner INTO your own network (the classic SSRF/DNS-rebinding trap that most scanners ignore).", {
    x: M + 0.3, y: 5.75, w: 11.5, h: 0.8, fontFace: BODY_FONT, fontSize: 12.5, color: INK, margin: 0, valign: "top", lineSpacingMultiple: 1.12,
  });
  footer(s, 5);
  s.addNotes("Walk the pipeline left to right. Land on the transport: the scanner protects ITSELF from the target — a booby-trapped site can't make Itadori attack your internal network. That's a detail most commercial tools get wrong.");
}

// ================================================================ 6 46 TECHNIQUES
{
  const s = newSlide();
  kanji(s, "術式", { x: 10.3, y: 0.25, w: 2.7, h: 2.7, size: 100 });
  header(s, "46 cursed techniques", "Full-spectrum coverage — user picks exactly which ones fire");
  const cols = [
    ["RECONNAISSANCE — 14", BLUE, ["tech & WAF fingerprinting", "TLS certificate analysis", "DNS email security (SPF/DMARC)", "subdomain takeover (dangling CNAME)", "sensitive paths (.git, .env)", "port scan + service banners", "cloud bucket & metadata exposure", "JS dependency CVE scan", "leaked secrets in pages"]],
    ["DELIVERY & CONFIG — 10", VIOLET, ["security headers grading", "cookie flags (HttpOnly/Secure)", "CORS policy abuse", "open redirects", "CSRF token coverage", "session security", "GraphQL introspection", "host-header injection", "cache poisoning headers"]],
    ["EXPLOITATION — 22", RED, ["XSS (reflected + DOM, headless browser)", "SQLi (error + time-based)", "SSTI with double-arithmetic proof", "SSRF + cloud metadata", "command injection (timing-verified)", "LFI / XXE / NoSQLi / XPath", "IDOR + multi-account IDOR", "request smuggling, race conditions", "JWT attacks, LLM security, WebSockets, gRPC…"]],
  ];
  const cw = 3.9, gap = 0.25, y0 = 1.95;
  cols.forEach(([t, c, items], i) => {
    const x = M + i * (cw + gap);
    card(s, x, y0, cw, 4.7);
    s.addText(t, { x: x + 0.22, y: y0 + 0.18, w: cw - 0.44, h: 0.4, fontFace: BODY_FONT, fontSize: 13.5, bold: true, color: c, margin: 0, charSpacing: 1 });
    bullets(s, items, x + 0.22, y0 + 0.7, cw - 0.44, 3.9, { fontSize: 11, paraSpaceAfter: 5 });
  });
  footer(s, 6);
  s.addNotes("Don't read all 46. Say: 14 reconnaissance, 10 configuration, 22 active exploitation. Point at the exotic ones: HTTP request smuggling, race conditions, LLM security, multi-account IDOR — things free tools rarely cover. In the UI each one is a checkbox; the user arms exactly what they want.");
}

// ================================================================ 7 REPO-SCAN
{
  const s = newSlide();
  kanji(s, "解析", { x: 10.3, y: 0.25, w: 2.7, h: 2.7, size: 100 });
  header(s, "repo-scan: SAST for any GitHub repo", "Paste a URL — get secrets, CVEs and dangerous code in seconds");
  card(s, M, 1.9, 6.4, 2.9);
  s.addText("How it works", { x: M + 0.25, y: 2.05, w: 5.9, h: 0.4, fontFace: TITLE_FONT, fontSize: 16, bold: true, color: BLUE, margin: 0 });
  bullets(s, [
    "Downloads the repo as a ZIP over HTTPS — no git needed, nothing left behind",
    "Lens 1 · SECRETS — API keys, tokens, passwords (redacted, never stored raw)",
    "Lens 2 · DEPENDENCIES — lockfiles → OSV database → CVEs + fixed versions",
    "Lens 3 · SINKS — 30 CWE-tagged dangerous-code rules across 7 languages",
    "Reports JSON / MD / TXT · exit code fails CI on any high finding",
  ], M + 0.25, 2.5, 5.95, 2.2, { fontSize: 12, paraSpaceAfter: 6 });
  card(s, 7.25, 1.9, 5.45, 2.9, PANEL2);
  s.addText("Live result — our own DRF project", { x: 7.5, y: 2.05, w: 5, h: 0.4, fontFace: TITLE_FONT, fontSize: 16, bold: true, color: VIOLET, margin: 0 });
  stat(s, "139", "files scanned", 7.45, 2.55, 1.7, BLUE, 30);
  stat(s, "318", "dependencies", 9.2, 2.55, 1.7, BLUE, 30);
  stat(s, "99", "high findings", 10.95, 2.55, 1.7, RED, 30);
  s.addText("All 99 were real, known CVEs with fix versions — axios alone had 37. Runtime: 178 seconds.", {
    x: 7.5, y: 4.05, w: 5, h: 0.65, fontFace: BODY_FONT, fontSize: 12, color: INK, margin: 0, valign: "top", lineSpacingMultiple: 1.1,
  });
  card(s, M, 5.05, 12.1, 1.6, PANEL2);
  s.addText("Honesty by design", { x: M + 0.3, y: 5.2, w: 6, h: 0.4, fontFace: TITLE_FONT, fontSize: 15, bold: true, color: GOLD, margin: 0 });
  s.addText("Every static report carries the label: 'candidates for review, not confirmed exploits'. SAST proves a dangerous pattern EXISTS in the code — DAST proves whether it's actually REACHABLE. Itadori does both, and never confuses the two.", {
    x: M + 0.3, y: 5.65, w: 11.5, h: 0.85, fontFace: BODY_FONT, fontSize: 12.5, color: INK, margin: 0, valign: "top", lineSpacingMultiple: 1.12,
  });
  footer(s, 7);
  s.addNotes("This is the feature we demo live. Explain ZIP-not-clone in one line if asked: GitHub serves every repo as a ZIP — same files, no git machinery. The Heekaton numbers are REAL: we scanned our own project and found 99 CVEs, 37 in axios alone. That's the credibility moment.");
}

// ================================================================ 8 GIT-SCAN
{
  const s = newSlide();
  kanji(s, "歴", { x: 10.3, y: 0.25, w: 2.7, h: 2.7, size: 115 });
  header(s, "git-scan: secrets that refuse to die", "Weapon 3 — how it actually works");
  card(s, M, 1.95, 4.9, 2.9);
  s.addText("The problem", { x: M + 0.25, y: 2.1, w: 4.4, h: 0.4, fontFace: TITLE_FONT, fontSize: 16, bold: true, color: RED, margin: 0 });
  bullets(s, [
    "Monday: developer accidentally commits an AWS key",
    "Tuesday: they panic and delete the line — code looks CLEAN",
    "But git is a time machine: the key lives in history FOREVER",
    "Anyone who clones the repo can rewind and pull it out",
  ], M + 0.25, 2.55, 4.45, 2.2, { fontSize: 12.5, paraSpaceAfter: 7 });
  card(s, 5.75, 1.95, 6.95, 2.9, PANEL2);
  s.addText("How git-scan works", { x: 6.0, y: 2.1, w: 6.4, h: 0.4, fontFace: TITLE_FONT, fontSize: 16, bold: true, color: GOLD, margin: 0 });
  bullets(s, [
    "Lists the repo's commits (git rev-list), newest first — depth is configurable",
    "Extracts every commit's patch (git show --patch)",
    "Scans ONLY the added (+) lines — what that commit introduced",
    "Runs the same secrets engine: 230+ builtin rules (AWS, tokens, private keys…)",
    "One finding per unique secret — with the commit SHAs proving where it lived",
    "Evidence always redacted: masked preview + SHA-256, never the raw value",
  ], 6.0, 2.55, 6.45, 2.2, { fontSize: 12, paraSpaceAfter: 6 });
  card(s, M, 5.1, 12.1, 1.55, PANEL2);
  s.addText("The only fix is ROTATION", { x: M + 0.3, y: 5.25, w: 6, h: 0.4, fontFace: TITLE_FONT, fontSize: 15, bold: true, color: VIOLET, margin: 0 });
  s.addText("Once a secret touches git history, deleting the file doesn't save you — you must change the credential itself. Live demo: a completely clean-looking app.py → git-scan finds [HIGH] aws-access-key-id hiding in its history, exit code 1.", {
    x: M + 0.3, y: 5.7, w: 11.5, h: 0.85, fontFace: BODY_FONT, fontSize: 12.5, color: INK, margin: 0, valign: "top", lineSpacingMultiple: 1.12,
  });
  footer(s, 8);
  s.addNotes("Tell the Monday/Tuesday story first — everyone relates. Then walk the mechanics: rev-list to list commits, show --patch to get diffs, only ADDED lines scanned (context lines are old news), 230+ secret rules, deduplicated by secret hash with commit SHAs as the evidence trail. Land the punch: the fix is rotation, not deletion. This slide's demo is Act 3 in the script — clean file, dirty history.");
}

// ================================================================ 9 SAFETY
{
  const s = newSlide();
  kanji(s, "縛", { x: 10.3, y: 0.3, w: 2.7, h: 2.7, size: 115 });
  header(s, "Safety & ethics — the Binding Vow", "An attack tool that refuses to misbehave");
  const rows = [
    ["Authorization gate", "Targets must be explicitly in scope; loopback/private targets need a lab flag. No scope, no scan.", GOLD],
    ["Kill-chain cap", "Phases: reconnaissance → weaponization → delivery → exploitation confirmation. Install/C2 phases are hard-blocked — never executed.", RED],
    ["SSRF-proof transport", "DNS-pinned, private-range-refusing. The target can't turn the scanner against your own network.", BLUE],
    ["Polite by design", "Token-bucket rate limiting per origin. We assess the site; we don't knock it over.", GREEN],
  ];
  let y = 1.95;
  rows.forEach(([t, d, c]) => {
    card(s, M, y, 12.1, 1.12);
    s.addShape("ellipse", { x: M + 0.22, y: y + 0.28, w: 0.56, h: 0.56, fill: { color: c } });
    s.addText(t, { x: M + 1.0, y: y + 0.12, w: 3.6, h: 0.88, fontFace: TITLE_FONT, fontSize: 15.5, bold: true, color: INK, margin: 0, valign: "middle" });
    s.addText(d, { x: M + 4.7, y: y + 0.12, w: 7.9, h: 0.88, fontFace: BODY_FONT, fontSize: 12, color: MUTED, margin: 0, valign: "middle", lineSpacingMultiple: 1.08 });
    y += 1.24;
  });
  footer(s, 9);
  s.addNotes("Anticipate the examiner's question: 'is it safe / legal?' Answer before they ask: scope gate, kill-chain hard cap (the tool physically cannot go past exploitation confirmation into persistence/C2), self-protecting transport, and rate limiting. We only ever test targets we own or are authorized for.");
}

// ================================================================ 9 UI
{
  const s = newSlide();
  kanji(s, "視", { x: 10.3, y: 0.3, w: 2.7, h: 2.7, size: 115 });
  header(s, "The interface — React + Vite, live-wired", "A scanner you actually enjoy watching");
  const cw = 3.9, gap = 0.25, y0 = 1.95;
  const pages = [
    ["DASHBOARD", "Cinematic overview: live run stats, verdict donut, findings explorer with lazy evidence, ⌘K command palette."],
    ["SCAN CONSOLE", "Enter a URL, arm any of the 46 techniques via checkboxes — the scan config is forged in the background, deploy starts the hunt."],
    ["REPORT", "Editorial broadsheet of every finding: verdict, severity, evidence, full probed URL. Print-ready."],
  ];
  pages.forEach(([t, d], i) => {
    const x = M + i * (cw + gap);
    card(s, x, y0, cw, 2.5);
    s.addText(t, { x: x + 0.25, y: y0 + 0.2, w: cw - 0.5, h: 0.4, fontFace: BODY_FONT, fontSize: 14, bold: true, color: VIOLET, margin: 0, charSpacing: 2 });
    s.addText(d, { x: x + 0.25, y: y0 + 0.7, w: cw - 0.5, h: 1.65, fontFace: BODY_FONT, fontSize: 12.5, color: INK, margin: 0, valign: "top", lineSpacingMultiple: 1.12 });
  });
  card(s, M, 4.8, 12.1, 1.85, PANEL2);
  s.addText("Honesty badge + verdict language", { x: M + 0.3, y: 4.95, w: 8, h: 0.4, fontFace: TITLE_FONT, fontSize: 15, bold: true, color: GREEN, margin: 0 });
  s.addText("The UI always shows whether you're looking at LIVE backend data or a labelled demo dataset — it never pretends. Verdicts speak the theme: Black Flash 黒閃 = confirmed · Exorcised 祓 = rejected · Still lurking 潜 = inconclusive.", {
    x: M + 0.3, y: 5.4, w: 11.5, h: 1.1, fontFace: BODY_FONT, fontSize: 13, color: INK, margin: 0, valign: "top", lineSpacingMultiple: 1.15,
  });
  footer(s, 10);
  s.addNotes("Show, don't tell — this slide is the setup for the live demo. Key points: 46 checkboxes on the scan page (user picks exactly what runs), config auto-generated behind the scenes, and the live/demo badge that never lies about where the data comes from.");
}

// ================================================================ 10 REAL RESULTS
{
  const s = newSlide();
  kanji(s, "戦", { x: 10.3, y: 0.3, w: 2.7, h: 2.7, size: 115 });
  header(s, "Battle-tested on real targets", "Three authorized sites — real findings, and the tool sharpened itself");
  const cw = 3.9, gap = 0.25, y0 = 2.0;
  const targets = [
    ["dicompute.ai", RED, "Permissive CORS preflight + 2 CSRF-tokenless forms CONFIRMED.", "50 targets · 10,637 requests · 26 min"],
    ["gocloudx.com", AMBER, "SSTI candidate found — deep re-probe proved it noise. Detector hardened: now requires two independent arithmetic proofs.", "False-positive class eliminated"],
    ["xdcrpc.com", AMBER, "Command-injection timing hit didn't reproduce — root-caused to a Windows-only payload on a Linux target.", "Auto serial re-verification added"],
  ];
  targets.forEach(([t, c, d, m], i) => {
    const x = M + i * (cw + gap);
    card(s, x, y0, cw, 3.1);
    s.addText(t, { x: x + 0.25, y: y0 + 0.18, w: cw - 0.5, h: 0.45, fontFace: MONO_FONT, fontSize: 16, bold: true, color: c, margin: 0 });
    s.addText(d, { x: x + 0.25, y: y0 + 0.7, w: cw - 0.5, h: 1.7, fontFace: BODY_FONT, fontSize: 12, color: INK, margin: 0, valign: "top", lineSpacingMultiple: 1.12 });
    s.addText(m, { x: x + 0.25, y: y0 + 2.5, w: cw - 0.5, h: 0.45, fontFace: BODY_FONT, fontSize: 11, italic: true, color: MUTED, margin: 0, valign: "top" });
  });
  card(s, M, 5.4, 12.1, 1.25, PANEL2);
  s.addText("The meta-lesson", { x: M + 0.3, y: 5.52, w: 4, h: 0.4, fontFace: TITLE_FONT, fontSize: 15, bold: true, color: VIOLET, margin: 0 });
  s.addText("Every real scan that produced a questionable finding ended with the DETECTOR fixed, not the report edited. Two entire false-positive classes were engineered away — with regression tests so they can never come back.", {
    x: M + 0.3, y: 5.95, w: 11.5, h: 0.65, fontFace: BODY_FONT, fontSize: 12.5, color: INK, margin: 0, valign: "top", lineSpacingMultiple: 1.1,
  });
  footer(s, 11);
  s.addNotes("Credibility slide. dicompute = real confirmed issues (CORS + CSRF). The other two tell a better story: our scanner flagged things, we hunted them down, discovered they were false positives, and fixed the ENGINE — SSTI now needs two arithmetic proofs, timing checks re-verify serially. A scanner that learns.");
}

// ================================================================ 11 PERFORMANCE
{
  const s = newSlide();
  kanji(s, "速", { x: 10.3, y: 0.3, w: 2.7, h: 2.7, size: 115 });
  header(s, "Performance engineering", "A full-site scan measured in minutes, not hours");
  stat(s, "50", "targets in one run", 0.8, 2.1, 2.6, BLUE);
  stat(s, "10,637", "HTTP requests", 3.7, 2.1, 2.9, VIOLET);
  stat(s, "25m 55s", "parallel (8 workers)", 6.9, 2.1, 2.9, GREEN);
  stat(s, "~10×", "vs serial (4–6 h)", 10.1, 2.1, 2.6, GOLD);
  card(s, M, 4.15, 12.1, 2.4, PANEL2);
  s.addText("How we think about speed", { x: M + 0.3, y: 4.3, w: 8, h: 0.4, fontFace: TITLE_FONT, fontSize: 15, bold: true, color: VIOLET, margin: 0 });
  bullets(s, [
    "Runtime floor is math, not mystery:  total requests ÷ rate limit  =  minimum possible time",
    "Parallel runner: up to 64 targets concurrently, thread-safe rate limiter, results identical to serial",
    "Timing-based confirmations automatically re-run serially afterwards — speed AND accuracy",
    "repo-scan: small repos in 2–5 seconds; 139-file repo with 318 deps in under 3 minutes",
  ], M + 0.3, 4.8, 11.5, 1.7, { fontSize: 13, paraSpaceAfter: 7 });
  footer(s, 12);
  s.addNotes("Real numbers, measured on dicompute.ai: 50 discovered targets, 10,637 requests, under 26 minutes at concurrency 8 — the serial equivalent was estimated at 4-6 hours. The runtime model (requests ÷ rate limit) means we can always tell a user exactly why a scan takes as long as it takes.");
}

// ================================================================ 12 ENGINEERING
{
  const s = newSlide();
  kanji(s, "匠", { x: 10.3, y: 0.3, w: 2.7, h: 2.7, size: 115 });
  header(s, "Built like a real product", "Tests, CI integration, and honest engineering");
  stat(s, "852", "automated tests — all green", 0.8, 2.1, 3.4, GREEN);
  stat(s, "0 / 1 / 2", "exit codes: clean / findings / bad target", 4.5, 2.1, 4.3, VIOLET, 34);
  stat(s, "SARIF", "feeds GitHub code scanning", 9.1, 2.1, 3.4, BLUE, 34);
  card(s, M, 4.15, 12.1, 2.4, PANEL2);
  bullets(s, [
    "Every false positive ever found became a regression test — the suite only gets stricter",
    "Storage schema migrations (v1 → v4) keep every historical run readable",
    "Findings persist to SQLite: challenger runs / challenger show <id> replays any past assessment",
    "Reports in JSON, HTML, SARIF, PDF, Markdown, TXT — from terminal to boardroom",
  ], M + 0.3, 4.45, 11.5, 1.9, { fontSize: 13, paraSpaceAfter: 8 });
  footer(s, 13);
  s.addNotes("For the technical examiners: 852 passing tests, CI-ready exit codes (0 clean, 1 high+ findings, 2 bad target), SARIF output that plugs straight into GitHub code scanning, and a versioned SQLite store so every historical run stays inspectable.");
}

// ================================================================ 13 DEMO
{
  const s = newSlide();
  kanji(s, "実演", { x: 10.3, y: 0.25, w: 2.7, h: 2.7, size: 100 });
  header(s, "Live demo", "What you're about to see");
  const acts = [
    ["1", "DASHBOARD", "Live counters, verdict donut, findings explorer with evidence on demand"],
    ["2", "REPO-SCAN (SAST)", "A GitHub repo scanned live in seconds — then the 99-CVE report from our own project"],
    ["3", "SCAN CONSOLE", "Arm techniques with checkboxes, deploy against a live authorized target"],
    ["4", "REPORT", "Open a confirmed finding: payload, response, full URL — the proof itself"],
  ];
  let y = 2.0;
  acts.forEach(([n, t, d]) => {
    card(s, M, y, 12.1, 1.08);
    s.addText(n, { x: M + 0.2, y: y + 0.2, w: 0.7, h: 0.68, fontFace: MONO_FONT, fontSize: 26, bold: true, color: RED, align: "center", valign: "middle", margin: 0 });
    s.addText(t, { x: M + 1.05, y: y + 0.13, w: 3.3, h: 0.82, fontFace: TITLE_FONT, fontSize: 15.5, bold: true, color: INK, margin: 0, valign: "middle" });
    s.addText(d, { x: M + 4.5, y: y + 0.13, w: 8.0, h: 0.82, fontFace: BODY_FONT, fontSize: 12.5, color: MUTED, margin: 0, valign: "middle", lineSpacingMultiple: 1.1 });
    y += 1.22;
  });
  footer(s, 14);
  s.addNotes("Transition to the demo. Four acts: dashboard, live repo-scan, scan console deploy, evidence in the report. Keep it moving — the demo script has exact commands and timings.");
}

// ================================================================ 14 ROADMAP
{
  const s = newSlide();
  kanji(s, "未来", { x: 10.3, y: 0.25, w: 2.7, h: 2.7, size: 100 });
  header(s, "What's next", "The domain keeps expanding");
  const items = [
    ["Frontend reverse engineering", "Recover full original source from a live site's source-maps, then run all SAST lenses on it — SAST without repo access", "next up"],
    ["repo-scan in the web UI", "Paste a GitHub URL on the scan page — repo results next to DAST findings", "planned"],
    ["Parallel OSV lookups", "Dependency-CVE detail fetches in parallel: big-repo scans from ~3 min to under 30 s", "planned"],
    ["Binary analysis", "Scan .exe / .apk / .jar for embedded secrets, IOCs and dangerous imports", "exploring"],
  ];
  let y = 1.95;
  items.forEach(([t, d, tag]) => {
    card(s, M, y, 12.1, 1.12);
    s.addText(t, { x: M + 0.3, y: y + 0.12, w: 4.1, h: 0.88, fontFace: TITLE_FONT, fontSize: 15.5, bold: true, color: INK, margin: 0, valign: "middle" });
    s.addText(d, { x: M + 4.55, y: y + 0.12, w: 6.6, h: 0.88, fontFace: BODY_FONT, fontSize: 12, color: MUTED, margin: 0, valign: "middle", lineSpacingMultiple: 1.1 });
    chip(s, tag, 11.35, y + 0.34, 1.15, tag === "next up" ? RED : PANEL2);
    y += 1.24;
  });
  footer(s, 15);
  s.addNotes("Roadmap: the headline is frontend reverse engineering — reconstructing a site's original frontend source from shipped source-maps and running the full SAST lens set on it. Also: repo-scan inside the web UI, parallel OSV lookups for speed, and binary analysis as an exploration.");
}

// ================================================================ 15 CLOSING
{
  const s = newSlide();
  kanji(s, "黒閃", { x: 3.4, y: 1.2, w: 6.5, h: 5.6, size: 180 });
  s.addText("Itadori doesn't promise.", {
    x: 0, y: 2.5, w: W, h: 0.9, fontFace: TITLE_FONT, fontSize: 40, bold: true,
    color: INK, align: "center", valign: "middle", margin: 0,
  });
  s.addText("It proves.", {
    x: 0, y: 3.4, w: W, h: 1.1, fontFace: TITLE_FONT, fontSize: 56, bold: true,
    color: RED, align: "center", valign: "middle", margin: 0,
  });
  s.addText("46 techniques · 3 weapons · 852 tests · zero findings without evidence", {
    x: 0, y: 4.75, w: W, h: 0.5, fontFace: BODY_FONT, fontSize: 15, color: MUTED,
    align: "center", valign: "middle", margin: 0,
  });
  s.addText("Thank you — questions?", {
    x: 0, y: 5.9, w: W, h: 0.5, fontFace: BODY_FONT, fontSize: 16, italic: true,
    color: VIOLET, align: "center", valign: "middle", margin: 0,
  });
  s.addNotes("Close on the tagline: 'Itadori doesn't promise. It proves.' Then take questions. If asked about false positives: the gocloudx/xdcrpc stories. If asked about safety: the Binding Vow slide. If asked about scale: the parallel-runner numbers.");
}

pres.writeFile({ fileName: "D:\\Downloads\\security_challenger_mvp_starter\\security_challenger_mvp\\ITADORI-Presentation.pptx" })
  .then((f) => console.log("written:", f))
  .catch((e) => { console.error(e); process.exit(1); });
