import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { PHASES, FINDINGS } from '../data.js';
import API from '../api.js';
import '../styles/scan.css';
import '../styles/auth.css';

export default function Scan() {
  const [reportTo, setReportTo] = useState('/report');
  const [sessionUser, setSessionUser] = useState(API.user);
  const [authReq, setAuthReq] = useState(!!API.capabilities?.auth_required);

  useEffect(() => {
    const cleanups = [];
    const on = (t, e, f, o) => { t.addEventListener(e, f, o); cleanups.push(() => t.removeEventListener(e, f, o)); };

    /* ---------------- combat FX (slashes + sparks on confirmed surfacing) ---------------- */
    const sc = document.getElementById('sparks'), sctx = sc.getContext('2d');
    let sparks = [], slashes = [];
    function resizeSparks() { sc.width = innerWidth; sc.height = innerHeight; }
    resizeSparks(); on(window, 'resize', resizeSparks);
    function shake() {
      document.body.classList.remove('shake-sm'); void document.body.offsetWidth;
      document.body.classList.add('shake-sm');
      setTimeout(() => document.body.classList.remove('shake-sm'), 300);
    }
    function slashAt(x, y, angDeg, len) {
      slashes.push({ x, y, ang: (angDeg ?? -25) * Math.PI / 180, len: len || 320, life: 1 });
      for (let i = 0; i < 16; i++) {
        const a = slashes[slashes.length - 1].ang + (Math.random() - .5) * .9, sp = Math.random() * 7 + 2;
        sparks.push({ x, y, vx: Math.cos(a) * sp, vy: Math.sin(a) * sp, life: 1, decay: Math.random() * .04 + .02, w: Math.random() * 2 + .5 });
      }
      shake();
    }
    let fxDead = false;
    (function fxLoop() {
      if (fxDead) return;
      sctx.clearRect(0, 0, sc.width, sc.height);
      slashes = slashes.filter(s => s.life > 0);
      for (const s of slashes) {
        s.life -= .05;
        const grown = (1 - s.life) * s.len;
        const x2 = s.x + Math.cos(s.ang) * grown, y2 = s.y + Math.sin(s.ang) * grown;
        const grad = sctx.createLinearGradient(s.x, s.y, x2, y2);
        grad.addColorStop(0, 'rgba(255,255,255,0)');
        grad.addColorStop(.6, `rgba(255,255,255,${s.life * .9})`);
        grad.addColorStop(1, `rgba(255,49,49,${s.life})`);
        sctx.beginPath(); sctx.moveTo(s.x, s.y); sctx.lineTo(x2, y2);
        sctx.strokeStyle = grad; sctx.lineWidth = 2.5; sctx.lineCap = 'round';
        sctx.shadowColor = '#ff3131'; sctx.shadowBlur = 14; sctx.stroke(); sctx.shadowBlur = 0;
      }
      sparks = sparks.filter(s => s.life > 0);
      for (const s of sparks) {
        s.life -= s.decay; s.x += s.vx; s.y += s.vy; s.vy += .12;
        sctx.beginPath(); sctx.arc(s.x, s.y, s.w, 0, 7);
        sctx.fillStyle = `rgba(255,49,49,${s.life})`; sctx.fill();
      }
      requestAnimationFrame(fxLoop);
    })();
    cleanups.push(() => { fxDead = true; });

    /* ---------------- technique selection ---------------- */
    const SPECIAL = new Set(['dom_xss', 'iast_correlation', 'grpc_security', 'multi_account_idor']);
    const PHASE_DEFS = [
      { kj: '偵', name: 'Reconnaissance', checks: PHASES[0].checks, note: '' },
      { kj: '届', name: 'Delivery', checks: PHASES[2].checks, note: '' },
      { kj: '証', name: 'Exploitation Confirm', checks: PHASES[3].checks, note: '⚠ active techniques — require authorization.acknowledged' },
    ];
    const ALL_CHECKS = PHASE_DEFS.flatMap(p => p.checks);
    const selected = new Set(ALL_CHECKS); // all armed by default
    const phaseGrid = document.getElementById('phaseGrid');
    phaseGrid.innerHTML = '';

    PHASE_DEFS.forEach((ph, pi) => {
      const col = document.createElement('div');
      col.className = 'phase-col';
      col.innerHTML = `
        <div class="ph-head"><span class="kj">${ph.kj}</span><span class="nm">${ph.name}</span><span class="ct" id="ct-${pi}"></span></div>
        <button class="ph-toggle" data-pi="${pi}">deselect all</button>
        <div class="checks">${ph.checks.map(c =>
          `<span class="chk on ${SPECIAL.has(c) ? 'special' : ''}" data-c="${c}">${SPECIAL.has(c) ? '<span class="sg">特</span>' : ''}${c}</span>`).join('')}</div>
        ${ph.note ? `<div class="ph-note">${ph.note}</div>` : ''}`;
      phaseGrid.appendChild(col);
    });

    function refreshArmed() {
      PHASE_DEFS.forEach((ph, pi) => {
        const n = ph.checks.filter(c => selected.has(c)).length;
        document.getElementById(`ct-${pi}`).textContent = `${n} / ${ph.checks.length}`;
        document.querySelector(`.ph-toggle[data-pi="${pi}"]`).textContent = n === ph.checks.length ? 'deselect all' : 'select all';
      });
      document.getElementById('armedCount').innerHTML = `<b>${selected.size}</b> / ${ALL_CHECKS.length} techniques armed`;
      document.getElementById('armAllToggle').textContent =
        selected.size === ALL_CHECKS.length ? 'disarm all' : `arm all ${ALL_CHECKS.length}`;
      const warnEl = document.getElementById('forgeWarnBanner');
      if (warnEl) {
        const notes = [];
        if (selected.has('cloud_config')) {
          notes.push('cloud_config: UI-forge defaults leave enumerate_buckets=false and probe_metadata=false (no-op unless enabled in YAML).');
        }
        if (selected.has('port_scan')) {
          notes.push('port_scan: UI-forge defaults set ports=[443], matching HTTPS port 443 only (no-op unless cleared to [] or set to non-web ports).');
        }
        if (notes.length) {
          warnEl.textContent = '⚠ ' + notes.join(' · ');
          warnEl.style.display = 'block';
        } else {
          warnEl.textContent = '';
          warnEl.style.display = 'none';
        }
      }
      validate();
    }
    on(document.getElementById('armAllToggle'), 'click', () => {
      const arm = selected.size < ALL_CHECKS.length;
      selected.clear();
      if (arm) ALL_CHECKS.forEach(c => selected.add(c));
      phaseGrid.querySelectorAll('.chk').forEach(el => el.classList.toggle('on', arm));
      refreshArmed();
    });
    on(phaseGrid, 'click', e => {
      const chk = e.target.closest('.chk');
      if (chk) {
        const c = chk.dataset.c;
        selected.has(c) ? selected.delete(c) : selected.add(c);
        chk.classList.toggle('on');
        refreshArmed();
        return;
      }
      const tog = e.target.closest('.ph-toggle');
      if (tog) {
        const ph = PHASE_DEFS[+tog.dataset.pi];
        const allOn = ph.checks.every(c => selected.has(c));
        ph.checks.forEach(c => allOn ? selected.delete(c) : selected.add(c));
        document.querySelectorAll(`#phaseGrid .phase-col`)[+tog.dataset.pi]
          .querySelectorAll('.chk').forEach(el => el.classList.toggle('on', !allOn));
        refreshArmed();
      }
    });

    /* ---------------- weapon selection + per-weapon validation ---------------- */
    let weapon = 'url';
    const urlInput = document.getElementById('urlInput');
    const urlErr = document.getElementById('urlErr');
    const deployBtn = document.getElementById('deployBtn');
    const sourceInput = document.getElementById('sourceInput');
    const sourceDeployBtn = document.getElementById('sourceDeployBtn');
    const mobileInput = document.getElementById('mobileInput');
    const mobileDeployBtn = document.getElementById('mobileDeployBtn');
    const binaryInput = document.getElementById('binaryInput');
    const binaryDeployBtn = document.getElementById('binaryDeployBtn');
    const repoInput = document.getElementById('repoInput');
    const repoDeployBtn = document.getElementById('repoDeployBtn');
    const gitInput = document.getElementById('gitInput');
    const gitDeployBtn = document.getElementById('gitDeployBtn');
    const apkInput = document.getElementById('apkInput');
    const apkDeployBtn = document.getElementById('apkDeployBtn');
    const desktopInput = document.getElementById('desktopInput');
    const desktopDeployBtn = document.getElementById('desktopDeployBtn');
    const deepInput = document.getElementById('deepInput');
    const deepDeployBtn = document.getElementById('deepDeployBtn');
    const runtimeInput = document.getElementById('runtimeInput');
    const runtimeDeployBtn = document.getElementById('runtimeDeployBtn');
    const ipaInput = document.getElementById('ipaInput');
    const ipaDeployBtn = document.getElementById('ipaDeployBtn');
    const emuInput = document.getElementById('emuInput');
    const emuDeployBtn = document.getElementById('emuDeployBtn');
    const revInput = document.getElementById('revInput');
    const revDeployBtn = document.getElementById('revDeployBtn');
    const missionInput = document.getElementById('missionInput');
    const missionDeployBtn = document.getElementById('missionDeployBtn');
    const concurrencySelect = document.getElementById('concurrencySelect');
    const rateSelect = document.getElementById('rateSelect');

    function currentLimits() {
      return {
        concurrency: parseInt(concurrencySelect.value, 10) || 8,
        rate: parseFloat(rateSelect.value) || 8,
      };
    }
    function paintLimitChips() {
      const lim = currentLimits();
      document.getElementById('rateChip').textContent = `縛 rate-limited ${lim.rate} req/s`;
      document.getElementById('concChip').textContent = `縛 ${lim.concurrency}x concurrent`;
    }
    on(concurrencySelect, 'change', paintLimitChips);
    on(rateSelect, 'change', paintLimitChips);
    paintLimitChips();

    function normalizeTargetHost(raw) {
      let v = (raw || '').trim();
      if (/^https?:\/\//i.test(v)) {
        v = v.replace(/^https?:\/\//i, '');
      }
      return v;
    }

    function validate() {
      const raw = urlInput.value;
      const v = normalizeTargetHost(raw);
      if (raw.trim() !== v && v) {
        urlInput.value = v;
      }
      let ok = false;
      if (!v) { urlErr.textContent = ''; }
      else if (
        !/^(localhost|(\d{1,3}\.){3}\d{1,3}|[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+)(:\d{1,5})?(\/\S*)?$/i.test(v)
      ) {
        urlErr.textContent = '✕ enter a host like staging.app.example or localhost:8443 (https:// is added for you)';
      } else ok = true;
      urlInput.classList.toggle('bad', !!v && !ok);
      urlInput.classList.toggle('good', ok);
      deployBtn.disabled = !(ok && selected.size > 0);
      return ok;
    }
    on(urlInput, 'input', validate);

    const stagedFiles = new Map();

    function fmtBytes(n) {
      if (n < 1024) return `${n} B`;
      if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
      return `${(n / (1024 * 1024)).toFixed(1)} MB`;
    }

    function renderStagedBadge(kind, badgeEl, fileInputEl, validateFn) {
      const f = stagedFiles.get(kind);
      if (!badgeEl) return;
      if (!f) {
        badgeEl.innerHTML = '';
        return;
      }
      badgeEl.innerHTML = `<span class="upload-file">📦 ${f.name.replace(/</g, '&lt;')} (${fmtBytes(f.size)}) <button type="button" class="upload-clear" title="Remove file">✕</button></span>`;
      const clr = badgeEl.querySelector('.upload-clear');
      if (clr) {
        clr.onclick = () => {
          stagedFiles.delete(kind);
          if (fileInputEl) fileInputEl.value = '';
          renderStagedBadge(kind, badgeEl, fileInputEl, validateFn);
          validateFn();
        };
      }
    }

    function bindUpload(kind, fileInputId, badgeId, textInput, validateFn) {
      const fileEl = document.getElementById(fileInputId);
      const badgeEl = document.getElementById(badgeId);
      if (!fileEl) return;
      on(fileEl, 'change', () => {
        const f = fileEl.files && fileEl.files[0];
        if (f) {
          stagedFiles.set(kind, f);
          if (textInput) textInput.value = '';
        } else {
          stagedFiles.delete(kind);
        }
        renderStagedBadge(kind, badgeEl, fileEl, validateFn);
        validateFn();
      });
      if (textInput) {
        on(textInput, 'input', () => {
          if (textInput.value.trim() && stagedFiles.has(kind)) {
            stagedFiles.delete(kind);
            fileEl.value = '';
            renderStagedBadge(kind, badgeEl, fileEl, validateFn);
          }
          validateFn();
        });
      }
    }

    function validateSource() {
      const ok = stagedFiles.has('source') || !!sourceInput.value.trim();
      sourceDeployBtn.disabled = !ok;
      return ok;
    }
    function validateMobile() {
      const ok = stagedFiles.has('mobile') || !!mobileInput.value.trim();
      mobileDeployBtn.disabled = !ok;
      return ok;
    }
    function validateBinary() {
      const ok = stagedFiles.has('binary') || !!binaryInput.value.trim();
      binaryDeployBtn.disabled = !ok;
      return ok;
    }
    function validateRepo() {
      const ok = stagedFiles.has('repo') || !!repoInput.value.trim();
      repoDeployBtn.disabled = !ok;
      return ok;
    }
    function validateGit() {
      const ok = stagedFiles.has('git') || !!gitInput.value.trim();
      gitDeployBtn.disabled = !ok;
      return ok;
    }
    function validateApk() {
      const ok = stagedFiles.has('apk') || !!apkInput.value.trim();
      apkDeployBtn.disabled = !ok;
      return ok;
    }
    function validateDesktop() {
      const ok = stagedFiles.has('desktop') || !!desktopInput.value.trim();
      desktopDeployBtn.disabled = !ok;
      return ok;
    }
    function validateDeep() {
      const ok = stagedFiles.has('deep') || !!deepInput.value.trim();
      deepDeployBtn.disabled = !ok;
      return ok;
    }
    function validateRuntime() {
      const caps = API.capabilities || {};
      const ok = caps.runtime_scan_enabled !== false && !!runtimeInput.value.trim();
      runtimeDeployBtn.disabled = !ok;
      return ok;
    }
    function validateIpa() {
      const ok = stagedFiles.has('ipa') || !!ipaInput.value.trim();
      ipaDeployBtn.disabled = !ok;
      return ok;
    }
    function validateEmu() {
      const ok = stagedFiles.has('emu') || !!emuInput.value.trim();
      emuDeployBtn.disabled = !ok;
      return ok;
    }
    function validateRev() {
      const ok = stagedFiles.has('rev') || !!revInput.value.trim();
      revDeployBtn.disabled = !ok;
      return ok;
    }
    function validateMission() {
      const ok = stagedFiles.has('mission') || !!missionInput.value.trim();
      missionDeployBtn.disabled = !ok;
      return ok;
    }
    bindUpload('source', 'sourceFileInput', 'sourceFileBadge', sourceInput, validateSource);
    bindUpload('mobile', 'mobileFileInput', 'mobileFileBadge', mobileInput, validateMobile);
    bindUpload('binary', 'binaryFileInput', 'binaryFileBadge', binaryInput, validateBinary);
    bindUpload('repo', 'repoFileInput', 'repoFileBadge', repoInput, validateRepo);
    bindUpload('git', 'gitFileInput', 'gitFileBadge', gitInput, validateGit);
    bindUpload('apk', 'apkFileInput', 'apkFileBadge', apkInput, validateApk);
    bindUpload('desktop', 'desktopFileInput', 'desktopFileBadge', desktopInput, validateDesktop);
    bindUpload('deep', 'deepFileInput', 'deepFileBadge', deepInput, validateDeep);
    on(runtimeInput, 'input', validateRuntime);
    bindUpload('ipa', 'ipaFileInput', 'ipaFileBadge', ipaInput, validateIpa);
    bindUpload('emu', 'emuFileInput', 'emuFileBadge', emuInput, validateEmu);
    bindUpload('rev', 'revFileInput', 'revFileBadge', revInput, validateRev);
    bindUpload('mission', 'missionFileInput', 'missionFileBadge', missionInput, validateMission);

    on(document.querySelector('.weapon-grid'), 'click', (e) => {
      const card = e.target.closest('.weapon-card');
      if (!card || running || card.classList.contains('disabled')) return;
      weapon = card.dataset.weapon;
      document.querySelectorAll('.weapon-card').forEach(c => c.classList.toggle('on', c === card));
      document.getElementById('urlPanel').style.display = weapon === 'url' ? '' : 'none';
      document.getElementById('techPanel').style.display = weapon === 'url' ? '' : 'none';
      document.getElementById('sourcePanel').style.display = weapon === 'source' ? '' : 'none';
      document.getElementById('mobilePanel').style.display = weapon === 'mobile' ? '' : 'none';
      document.getElementById('binaryPanel').style.display = weapon === 'binary' ? '' : 'none';
      document.getElementById('repoPanel').style.display = weapon === 'repo' ? '' : 'none';
      document.getElementById('gitPanel').style.display = weapon === 'git' ? '' : 'none';
      document.getElementById('apkPanel').style.display = weapon === 'apk' ? '' : 'none';
      document.getElementById('desktopPanel').style.display = weapon === 'desktop' ? '' : 'none';
      document.getElementById('deepPanel').style.display = weapon === 'deep' ? '' : 'none';
      document.getElementById('runtimePanel').style.display = weapon === 'runtime' ? '' : 'none';
      document.getElementById('ipaPanel').style.display = weapon === 'ipa' ? '' : 'none';
      document.getElementById('emuPanel').style.display = weapon === 'emu' ? '' : 'none';
      document.getElementById('revPanel').style.display = weapon === 'rev' ? '' : 'none';
      document.getElementById('missionPanel').style.display = weapon === 'mission' ? '' : 'none';
      if (weapon === 'url') validate();
      if (weapon === 'source') validateSource();
      if (weapon === 'mobile') validateMobile();
      if (weapon === 'binary') validateBinary();
      if (weapon === 'repo') validateRepo();
      if (weapon === 'git') validateGit();
      if (weapon === 'apk') validateApk();
      if (weapon === 'desktop') validateDesktop();
      if (weapon === 'deep') validateDeep();
      if (weapon === 'runtime') validateRuntime();
      if (weapon === 'ipa') validateIpa();
      if (weapon === 'emu') validateEmu();
      if (weapon === 'rev') validateRev();
      if (weapon === 'mission') validateMission();
    });

    /* ---------------- live scan engine (mock — backend wiring comes later) ---------------- */
    const FINDING_BY_CHECK = {};
    FINDINGS.forEach(f => { FINDING_BY_CHECK[f.check] = f; });
    const PHASE_ORDER = [
      { key: 'recon', kj: '偵', name: 'Reconnaissance', checks: PHASES[0].checks },
      { key: 'delivery', kj: '届', name: 'Delivery', checks: PHASES[2].checks },
      { key: 'confirm', kj: '証', name: 'Exploitation Confirm', checks: PHASES[3].checks },
    ];
    let timers = [], running = false, startTime = 0, elapsedTimer = null;
    cleanups.push(() => { timers.forEach(clearTimeout); clearInterval(elapsedTimer); });

    function log(cls, mk, text) {
      const body = document.getElementById('logBody');
      const el = document.createElement('div');
      el.className = `ll ${cls}`;
      el.innerHTML = `<span class="mk">${mk}</span>${text}`;
      body.appendChild(el);
      requestAnimationFrame(() => el.classList.add('on'));
      body.scrollTop = body.scrollHeight;
    }
    function bump(id, val) {
      const el = document.getElementById(id);
      el.textContent = val;
      el.style.transform = 'scale(1.15)';
      setTimeout(() => el.style.transform = '', 160);
    }

    function surfaceFinding(f) {
      const empty = document.getElementById('fnEmpty');
      if (empty) empty.remove();
      const body = document.getElementById('findingsBody');
      const el = document.createElement('div');
      el.className = `fn ${f.status}`;
      el.innerHTML = `
        <div class="fn-top"><span class="stamp">${f.status}</span><span class="fn-t">${f.t}</span></div>
        <div class="fn-m"><span>${f.check}</span><span class="sev-${f.sev}">${f.sev === 'none' ? '—' : f.sev}</span><span>${f.id}</span></div>`;
      body.prepend(el);
      if (f.status === 'confirmed') {
        const r = el.getBoundingClientRect();
        slashAt(r.left + 30, r.top + r.height / 2, -18, 300);
      }
    }

    function fmtTime(ms) {
      const s = Math.floor(ms / 1000);
      return `${String(Math.floor(s / 60)).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`;
    }

    async function deploy() {
      if (weapon !== 'url' || !validate() || running) return;
      const target = 'https://' + normalizeTargetHost(urlInput.value);
      const lim = currentLimits();
      setReportTo('/report');
      try { await API.ready; } catch (_) { /* handled below */ }
      if (API.connected) return deployLive(target, lim);
      running = true;
      log('m-warn', '○', 'demo simulation — dashboard offline, no real packets will be sent');
      document.getElementById('config').style.display = 'none';
      document.getElementById('console').style.display = 'block';
      document.getElementById('conTarget').textContent = target;
      startTime = Date.now();
      elapsedTimer = setInterval(() => {
        document.getElementById('conElapsed').textContent = fmtTime(Date.now() - startTime);
      }, 1000);

      // build the armed queue in kill-chain order
      const queue = [];
      PHASE_ORDER.forEach((ph, pi) => {
        ph.armed = ph.checks.filter(c => selected.has(c));
        ph.armed.forEach(c => queue.push({ check: c, phase: pi }));
      });
      const total = queue.length;

      // phase cards
      const row = document.getElementById('phasesRow');
      row.innerHTML = '';
      PHASE_ORDER.forEach((ph, pi) => {
        const card = document.createElement('div');
        card.className = 'ph-card';
        card.id = `phc-${pi}`;
        card.innerHTML = `
          <div class="ph-top"><span class="kj">${ph.kj}</span><span class="nm">${ph.name}</span><span class="st">queued</span></div>
          <div class="ph-track"><div class="ph-fill" id="phf-${pi}"></div></div>`;
        row.appendChild(card);
      });

      log('m-info', '▸', `domain deploying — target ${target}`);
      log('m-info', '▸', `authorization acknowledged · scope locked · rate ${lim.rate} req/s · ${lim.concurrency}x concurrency`);
      log('m-info', '▸', `${total} techniques armed · binding vow active (cap: exploitation_confirmation)`);

      let done = 0, conf = 0, rej = 0, inc = 0;
      const t0 = Date.now();
      let cursor = 0;

      function runNext() {
        if (!running) return;
        if (cursor >= total) return finish();
        const { check, phase } = queue[cursor];
        const dur = 280 + Math.random() * (phase === 2 ? 620 : 380);

        // phase card state
        PHASE_ORDER.forEach((_, pi) => {
          const card = document.getElementById(`phc-${pi}`);
          if (pi === phase) { card.classList.add('running'); card.querySelector('.st').textContent = 'running'; }
        });
        log('m-run', '▸', `${check} … probing`);

        timers.push(setTimeout(() => {
          done++;
          const finding = FINDING_BY_CHECK[check];
          const ms = Math.round(dur + Math.random() * 120);
          if (finding) {
            if (finding.status === 'confirmed') { conf++; bump('cConf', conf); log('m-hit', '!', `${check} → BLACK FLASH — ${finding.t.toLowerCase()} (${ms}ms)`); }
            else if (finding.status === 'rejected') { rej++; bump('cRej', rej); log('m-ok', '✓', `${check} → exorcised (${ms}ms)`); }
            else { inc++; bump('cInc', inc); log('m-warn', '?', `${check} → still lurking (${ms}ms)`); }
            surfaceFinding(finding);
          } else {
            rej++; bump('cRej', rej);
            log('m-ok', '✓', `${check} clean (${ms}ms)`);
          }
          bump('cDone', done);

          // progress
          const pct = Math.round(done / total * 100);
          document.getElementById('overallFill').style.width = pct + '%';
          document.getElementById('overallPct').textContent = pct + '%';
          const elapsed = Date.now() - t0, per = elapsed / done;
          document.getElementById('overallEta').textContent = `~${fmtTime(per * (total - done))} remaining`;
          const phDone = queue.slice(0, cursor + 1).filter(q => q.phase === phase).length;
          const phTotal = PHASE_ORDER[phase].armed.length;
          document.getElementById(`phf-${phase}`).style.width = Math.round(phDone / phTotal * 100) + '%';
          if (phDone === phTotal) {
            const card = document.getElementById(`phc-${phase}`);
            card.classList.remove('running'); card.classList.add('done');
            card.querySelector('.st').textContent = 'complete';
            log('m-info', '◆', `${PHASE_ORDER[phase].name.toLowerCase()} phase sealed — ${phTotal} techniques spent`);
          }

          cursor++;
          timers.push(setTimeout(runNext, 90 + Math.random() * 160));
        }, dur));
      }

      function finish() {
        running = false;
        clearInterval(elapsedTimer);
        log('m-info', '▸', 'dedupe: semantic fingerprints collapsing echoes…');
        timers.push(setTimeout(() => {
          log('m-info', '▸', `chains: ${conf >= 2 ? '2 narratives assembled (Session Hijack, Data Breach)' : 'no chain narratives'}`);
          log('m-ok', '✓', `domain closed — ${conf} black flash · ${rej} exorcised · ${inc} lurking`);
          document.getElementById('conElapsed').textContent = fmtTime(Date.now() - startTime) + ' final';
          const banner = document.getElementById('doneBanner');
          document.getElementById('doneSub').textContent =
            `${conf} curses confirmed, ${rej} exorcised, ${inc} still lurking — every verdict carries its evidence.`;
          banner.style.display = 'block';
          banner.scrollIntoView({ behavior: 'smooth', block: 'center' });
          const r = banner.getBoundingClientRect();
          slashAt(r.left + 40, r.top + 30, -22, 420);
          document.getElementById('abortBtn').style.display = 'none';
        }, 700));
      }

      runNext();
    }

    /* ---------------- live scan: real job against the dashboard ---------------- */
    async function deployLive(target, lim) {
      running = true;
      document.getElementById('config').style.display = 'none';
      document.getElementById('console').style.display = 'block';
      document.getElementById('conTarget').textContent = target;
      document.getElementById('reportRow').innerHTML = '';
      document.getElementById('doneBanner').style.display = 'none';
      document.getElementById('abortBtn').style.display = '';
      document.getElementById('overallFill').style.width = '0%';
      document.getElementById('overallPct').textContent = '0%';
      document.getElementById('overallEta').textContent = 'initializing…';
      ['cConf', 'cRej', 'cInc', 'cDone'].forEach(id => { document.getElementById(id).textContent = '0'; });
      document.getElementById('findingsBody').innerHTML =
        '<div class="fn-empty" id="fnEmpty">techniques are probing…<br />progress updates live · verdicts seal on completion</div>';

      let lastProgN = 0;
      let lastLiveDone = 0;
      startTime = Date.now();
      elapsedTimer = setInterval(() => {
        document.getElementById('conElapsed').textContent = fmtTime(Date.now() - startTime);
      }, 1000);

      // phase cards as the visual shell — real progress streams from the job log
      const row = document.getElementById('phasesRow');
      row.innerHTML = '';
      PHASE_ORDER.forEach((ph, pi) => {
        ph.armed = ph.checks.filter(c => selected.has(c));
        const card = document.createElement('div');
        card.className = 'ph-card running';
        card.id = `phc-${pi}`;
        card.innerHTML = `
          <div class="ph-top"><span class="kj">${ph.kj}</span><span class="nm">${ph.name}</span><span class="st">0/${ph.armed.length}</span></div>
          <div class="ph-track"><div class="ph-fill" id="phf-${pi}" style="width:0%"></div></div>`;
        row.appendChild(card);
      });
      // backend phase names (killchain.py) -> card index
      const PHASE_CARD = { reconnaissance: 0, delivery: 1, exploitation_confirmation: 2 };

      function sealPhases(ok) {
        PHASE_ORDER.forEach((ph, pi) => {
          const c = document.getElementById(`phc-${pi}`);
          if (!c) return;
          c.classList.remove('running');
          if (ok) {
            c.classList.add('done');
            const fill = document.getElementById(`phf-${pi}`);
            if (fill) fill.style.width = '100%';
            c.querySelector('.st').textContent = `${ph.armed.length}/${ph.armed.length} · complete`;
          } else {
            c.querySelector('.st').textContent = 'ended';
          }
        });
      }

      try {
        log('m-info', '▸', `live mode — forging config for ${target} · ${selected.size} of ${ALL_CHECKS.length} techniques armed · ${lim.rate} req/s · ${lim.concurrency}x concurrency`);
        const job = await API.launchCustom(target, [...selected], lim);
        log('m-ok', '✓', `config ${job.config} forged in the background · job ${job.job_id} accepted — streaming log`);
        (job.warnings || []).forEach((w) => log('m-warn', '!', w));

        let seen = 0;
        const poll = async () => {
          if (!running) return;
          try {
            const j = await API.job(job.job_id);
            const tail = j.log_tail || '';
            if (tail.length < seen) seen = 0;              // tail window rotated
            const fresh = tail.slice(seen); seen = tail.length;
            fresh.split('\n').filter(l => l.trim() && !l.startsWith('[PROGRESS]')).forEach(l => log('m-run', '▸', l.trim()));

            // structured progress: real bar, phase cards, live counter, phase-wise log lines
            const prog = j.progress;
            if (prog) {
              const phaseDoneSum = prog.phases
                ? Object.values(prog.phases).reduce((acc, d) => acc + (d?.done || 0), 0)
                : 0;
              const liveDone = Math.max(phaseDoneSum, prog.seq || 0);
              if (liveDone > lastLiveDone) {
                lastLiveDone = liveDone;
                bump('cDone', liveDone);
              }

              const armedTotal = Math.max(selected.size, 1);
              const pct = typeof prog.pct === 'number'
                ? prog.pct
                : Math.min(99, Math.round((liveDone / armedTotal) * 100));
              document.getElementById('overallFill').style.width = pct + '%';
              document.getElementById('overallPct').textContent = Math.round(pct) + '%';

              let label;
              if (prog.targets_total > 1) {
                label = `target ${prog.targets_done}/${prog.targets_total}`
                  + (prog.current_target ? ` · ${prog.current_target.replace(/^https?:\/\//, '')}` : '');
              } else if (prog.planned) {
                label = `technique ${prog.seq}/${prog.planned}`;
              } else if (liveDone > 0) {
                label = `${liveDone} techniques done`;
              } else {
                label = 'probing…';
              }
              document.getElementById('overallEta').textContent = label;

              PHASE_ORDER.forEach((ph, pi) => {
                const backendName = Object.keys(PHASE_CARD).find(k => PHASE_CARD[k] === pi);
                const data = prog.phases && prog.phases[backendName];
                const fill = document.getElementById(`phf-${pi}`);
                if (!fill || !data) return;
                const total = Math.max(ph.armed.length, 1);
                const phPct = Math.min(100, Math.round(data.done / total * 100));
                fill.style.width = phPct + '%';
                const card = document.getElementById(`phc-${pi}`);
                if (card) {
                  const doneFlag = ph.armed.length > 0 && data.done >= ph.armed.length;
                  card.classList.toggle('done', doneFlag);
                  card.classList.toggle('running', !doneFlag);
                  card.querySelector('.st').textContent =
                    `${Math.min(data.done, total)}/${total}${data.errors ? ' · ' + data.errors + ' err' : ''}`;
                }
              });

              let latestCheck = null;
              (prog.recent_events || []).forEach(ev => {
                if (ev.n <= lastProgN) return;
                lastProgN = ev.n;
                if (ev.event === 'target_start') {
                  log('m-info', '▸', `── target ${ev.index + 1}/${ev.total}: ${ev.target} (${ev.planned} techniques)`);
                } else if (ev.event === 'check') {
                  if (ev.status === 'skipped_origin') return;  // same-origin repeat — noise
                  latestCheck = ev;
                  const mark = ev.status === 'error' ? '✕' : '✓';
                  log(ev.status === 'error' ? 'm-hit' : 'm-run', mark,
                    `[${ev.phase}] ${ev.check}${ev.status === 'error' ? ' — error' : ''}`);
                } else if (ev.event === 'target_done') {
                  log('m-ok', '✓', `target ${ev.done}/${ev.total} complete — ${ev.target}`);
                }
              });
              const emptyEl = document.getElementById('fnEmpty');
              if (emptyEl && latestCheck) {
                emptyEl.innerHTML = `probing <b>${latestCheck.check}</b> (${Math.round(pct)}%)…<br />verdicts &amp; evidence surface when the run seals`;
              }
            }
            if (j.status === 'running') { timers.push(setTimeout(poll, 1200)); return; }

            running = false;
            clearInterval(elapsedTimer);
            document.getElementById('abortBtn').style.display = 'none';

            // exit 0 = clean run, exit 1 = findings present, exit 5 = completed with
            // partial check errors (report still generated). Only exit_2/3/4 or killed
            // without output are hard failures.
            const hasOutput = Boolean(j.run_id || Object.values(j.reports || {}).some(Boolean));
            const done = j.status === 'finished' || j.exit_code === 0 || j.exit_code === 1 || /^exit_[01]$/.test(j.status || '') || ((j.exit_code === 5 || j.status === 'exit_5') && hasOutput);
            if (done) {
              const withErrors = j.exit_code === 5 || j.status === 'exit_5';
              log(withErrors ? 'm-warn' : 'm-ok', withErrors ? '!' : '✓',
                withErrors
                  ? 'scan finished with partial check errors (exit 5) — loading verdicts & reports'
                  : 'scan job complete — pulling verdicts from the run store');
              const runId = j.run_id || (await API.latestRun().catch(() => null))?.run_id;
              let fs = [];
              if (runId || hasOutput) {
                if (runId) API.rememberJob(runId, job.job_id);
                try {
                  const loaded = await API.loadRun(runId || job.job_id, job.job_id);
                  fs = loaded.findings || [];
                } catch (loadErr) {
                  log('m-warn', '!', `could not load findings into store: ${loadErr.message}`);
                }
                const q = [];
                if (runId) q.push(`run=${encodeURIComponent(runId)}`);
                q.push(`job=${encodeURIComponent(job.job_id)}`);
                setReportTo(`/report?${q.join('&')}`);
              }
              let conf = 0, rej = 0, inc = 0, err = 0;
              fs.forEach(f => {
                if (f.status === 'confirmed') conf++;
                else if (f.status === 'rejected') rej++;
                else if (f.status === 'error') { err++; inc++; }
                else inc++;
                if (f.status !== 'rejected') {
                  surfaceFinding({ id: f.id, status: f.status, sev: f.severity || 'none',
                                   check: f.check, t: f.rationale || f.check });
                }
              });
              if (fs.length > 0 && conf === 0 && inc === 0) {
                const body = document.getElementById('findingsBody');
                body.innerHTML = `<div class="fn rejected"><div class="fn-top"><span class="stamp">rejected</span><span class="fn-t">All ${rej} checks passed clean — 0 confirmed vulnerabilities</span></div><div class="fn-m"><span>${runId || job.job_id}</span><span>open the report for full evidence</span></div></div>`;
              }
              bump('cConf', conf); bump('cRej', rej); bump('cInc', inc); bump('cDone', Math.max(fs.length, lastLiveDone));
              document.getElementById('overallFill').style.width = '100%';
              document.getElementById('overallPct').textContent = '100%';
              document.getElementById('overallEta').textContent = withErrors ? 'complete (check errors)' : 'complete';
              sealPhases(true);
              const banner = document.getElementById('doneBanner');
              document.getElementById('doneTitle').textContent = withErrors
                ? 'Domain closed (with check errors).'
                : 'Domain closed.';
              document.getElementById('doneSub').textContent =
                `${conf} confirmed, ${rej} rejected, ${inc - err} inconclusive${err ? `, ${err} error` : ''} — live run ${runId || job.job_id} · ready to open or download`;
              const repLabels = { html: 'HTML', json: 'JSON', md: 'Markdown', txt: 'TXT', pdf: 'PDF', sarif: 'SARIF' };
              const reps = Object.entries(j.reports || {}).filter(([, ok]) => ok);
              document.getElementById('reportRow').innerHTML = reps.length
                ? '<span class="rep-label">raw files</span>'
                  + reps.map(([fmt]) =>
                      `<a class="sbtn rep-btn" href="${API.withToken(`/api/scan/${job.job_id}/report?format=${fmt}`)}" target="_blank" rel="noopener">${repLabels[fmt] || fmt} ↗</a>`
                    ).join('')
                : '';
              banner.style.display = 'block';
              banner.scrollIntoView({ behavior: 'smooth', block: 'center' });
              slashAt(window.innerWidth * 0.5, window.innerHeight * 0.55, -20, 380);
              log(withErrors ? 'm-warn' : 'm-ok', withErrors ? '!' : '✓', `domain closed — run ${runId || job.job_id} sealed`);
            } else {
              sealPhases(false);
              log('m-hit', '✕', `scan job ended: ${j.status} — see dashboard for the full log`);
              document.getElementById('doneTitle').textContent = 'Hunt interrupted.';
              document.getElementById('doneSub').textContent = `job ${job.job_id} ended with ${j.status}.`;
              document.getElementById('doneBanner').style.display = 'block';
            }
          } catch (e) {
            log('m-warn', '!', `poll failed: ${e.message} — retrying`);
            timers.push(setTimeout(poll, 3000));
          }
        };
        poll();
      } catch (e) {
        running = false;
        clearInterval(elapsedTimer);
        log('m-hit', '✕', `live launch failed: ${e.message}`);
        if (/HTTP 404/.test(e.message)) {
          log('m-warn', '!', 'scan-forge endpoint missing — restart the vite dev server (config forging lives in vite.config.js); nothing was scanned');
        }
        document.getElementById('abortBtn').style.display = 'none';
        setTimeout(resetAll, 2200);
      }
    }

    /* ---------------- side weapons: repo-scan + git-scan as UI jobs ---------------- */
    let sideJobId = null;

    function stageCards(stages) {
      const row = document.getElementById('phasesRow');
      row.innerHTML = '';
      stages.forEach(([kj, name]) => {
        const card = document.createElement('div');
        card.className = 'ph-card running';
        card.innerHTML = `
          <div class="ph-top"><span class="kj">${kj}</span><span class="nm">${name}</span><span class="st">armed</span></div>
          <div class="ph-track"><div class="ph-fill" style="width:100%"></div></div>`;
        row.appendChild(card);
      });
    }

    function sealSideCards(status) {
      const done = status === 'finished' || status === 'exit_0' || status === 'exit_1';
      document.querySelectorAll('#phasesRow .ph-card').forEach(c => {
        c.classList.remove('running');
        if (done) c.classList.add('done');
        c.querySelector('.st').textContent = done ? 'complete' : status;
      });
    }

    async function deploySide(kind) {
      if (running) return;
      const isSource = kind === 'source';
      const isMobile = kind === 'mobile';
      const isBinary = kind === 'binary';
      const isRepo = kind === 'repo';
      const isApk = kind === 'apk';
      const isDesktop = kind === 'desktop';
      const isDeep = kind === 'deep';
      const isRuntime = kind === 'runtime';
      const isIpa = kind === 'ipa';
      const isEmu = kind === 'emu';
      const isRev = kind === 'rev';
      const isMission = kind === 'mission';
      const stagedFile = stagedFiles.get(kind);
      const rawText = (isSource ? sourceInput.value : isMobile ? mobileInput.value : isBinary ? binaryInput.value : isRepo ? repoInput.value : isApk ? apkInput.value : isDesktop ? desktopInput.value : isDeep ? deepInput.value : isRuntime ? runtimeInput.value : isIpa ? ipaInput.value : isEmu ? emuInput.value : isRev ? revInput.value : isMission ? missionInput.value : gitInput.value).trim();
      const displayTarget = stagedFile ? stagedFile.name : rawText;
      if (!displayTarget) return;
      running = true;
      sideJobId = null;
      setReportTo('/report');
      document.getElementById('config').style.display = 'none';
      document.getElementById('console').style.display = 'block';
      document.getElementById('conTarget').textContent = displayTarget;
      document.getElementById('reportRow').innerHTML = '';
      document.getElementById('findingsBody').innerHTML =
        '<div class="fn-empty" id="fnEmpty">weapon active…<br />findings will surface on completion</div>';
      ['cConf', 'cRej', 'cInc', 'cDone'].forEach(id => { document.getElementById(id).textContent = '0'; });
      document.getElementById('overallFill').style.width = '0%';
      document.getElementById('overallPct').textContent = '0%';
      document.getElementById('overallEta').textContent = 'running…';
      document.getElementById('abortBtn').style.display = '';
      document.getElementById('doneBanner').style.display = 'none';
      startTime = Date.now();
      elapsedTimer = setInterval(() => {
        document.getElementById('conElapsed').textContent = fmtTime(Date.now() - startTime);
      }, 1000);

      stageCards(isSource
        ? [['源', 'tree / history'], ['秘', 'secrets engine'], ['▦', 'deps + sinks']]
        : isMobile
        ? [['機', 'APK / IPA detect'], ['解', 'source recovery'], ['秘', 'secrets + endpoints'], ['⚠', 'API & SAST sinks']]
        : isBinary
        ? [['証', 'triage surface'], ['復', 'recover + rules'], ['流', 'shared angr CFG'], ['署', 'reachability']]
        : isRepo
        ? [['秘', 'secrets lens'], ['▦', 'dependency CVEs'], ['⚠', 'dangerous sinks']]
        : isApk
        ? [['証', 'manifest audit'], ['秘', 'secret rules'], ['網', 'endpoint harvest'], ['⚠', 'dangerous APIs']]
        : isDesktop
        ? [['証', 'identify + triage'], ['盾', 'hardening audit'], ['秘', 'secret rules'], ['網', 'endpoint harvest']]
        : isDeep
        ? [['流', 'control-flow recovery'], ['網', 'call graph'], ['的', 'sink reachability'], ['署', 'report']]
        : isRuntime
        ? [['生', 'spawn + attach'], ['針', 'instrumentation'], ['目', 'observe behavior'], ['署', 'report']]
        : isIpa
        ? [['証', 'plist audit'], ['秘', 'secret rules'], ['網', 'endpoint harvest'], ['⚠', 'dangerous APIs']]
        : isEmu
        ? [['幻', 'sandbox boot'], ['継', 'cpu emulation'], ['目', 'behavior lenses'], ['署', 'report']]
        : isRev
        ? [['名', 'identify'], ['解', 'string recovery'], ['読', 'crypto + anti-debug'], ['訳', 'decompile']]
        : isMission
        ? [['的', 'route target'], ['刃', 'run blades'], ['融', 'fuse + corroborate'], ['署', 'report']]
        : [['歴', 'history walk'], ['秘', 'secret rules'], ['署', 'report']]);
      log('m-info', '▸', `${isSource ? 'source-scan' : isMobile ? 'mobile-scan' : isBinary ? 'binary-scan' : isRepo ? 'repo-scan' : isApk ? 'apk-scan' : isDesktop ? 'desktop-scan' : isDeep ? 'deep-scan' : isRuntime ? 'runtime-scan' : isIpa ? 'ipa-scan' : isEmu ? 'emu-scan' : isRev ? 'rev-scan' : isMission ? 'mission' : 'git-scan'} deploying — ${displayTarget}`);

      try {
        let input = rawText;
        if (stagedFile) {
          log('m-info', '▸', `uploading ${stagedFile.name} (${fmtBytes(stagedFile.size)})…`);
          const uploaded = await API.uploadFile(stagedFile);
          input = uploaded.token;
          log('m-ok', '✓', `artifact staged (${fmtBytes(uploaded.size_bytes)})`);
        }
        const payload = isSource
          ? {
              target: input,
              history: document.getElementById('sourceHistoryToggle').checked,
              ref: document.getElementById('sourceRefInput').value.trim() || undefined,
              intel: document.getElementById('sourceIntelToggle').checked,
              max_commits: parseInt(document.getElementById('sourceDepthSelect').value, 10) || 200,
            }
          : isMobile
          ? {
              target: input,
              recover: document.getElementById('mobileRecoverToggle').checked,
            }
          : isBinary
          ? {
              path: input,
              stage: document.getElementById('binaryStageSelect').value || undefined,
              recover: document.getElementById('binaryRecoverToggle').checked,
              nofloss: document.getElementById('binaryNoFlossToggle').checked,
            }
          : isRepo
          ? {
              target: input,
              ref: document.getElementById('repoRefInput').value.trim() || undefined,
              intel: document.getElementById('repoIntelToggle').checked,
            }
          : isApk
          ? { apk_path: input }
          : isDesktop
          ? { path: input }
          : isDeep
          ? { path: input }
          : isRuntime
          ? { spawn: input, duration: parseInt(document.getElementById('runtimeDurationSelect').value, 10) || 20 }
          : isIpa
          ? { ipa_path: input }
          : isEmu
          ? { path: input, timeout: parseInt(document.getElementById('emuTimeoutSelect').value, 10) || 30 }
          : isRev
          ? {
              path: input,
              functions: parseInt(document.getElementById('revFuncSelect').value, 10) || 12,
              nofloss: document.getElementById('revNoFlossToggle').checked,
            }
          : isMission
          ? {
              target: input,
              web: document.getElementById('missionWebToggle').checked,
              emu: document.getElementById('missionEmuToggle').checked,
              probe: document.getElementById('missionProbeToggle').checked,
            }
          : {
              repo_path: input,
              max_commits: parseInt(document.getElementById('gitDepthSelect').value, 10) || 200,
            };
        const job = isSource ? await API.launchSourceScan(payload)
                  : isMobile ? await API.launchMobileScan(payload)
                  : isBinary ? await API.launchBinaryScan(payload)
                  : isRepo ? await API.launchRepoScan(payload)
                  : isApk ? await API.launchApkScan(payload)
                  : isDesktop ? await API.launchDesktopScan(payload)
                  : isDeep ? await API.launchDeepScan(payload)
                  : isRuntime ? await API.launchRuntimeScan(payload)
                  : isIpa ? await API.launchIpaScan(payload)
                  : isEmu ? await API.launchEmuScan(payload)
                  : isRev ? await API.launchRevScan(payload)
                  : isMission ? await API.launchMission(payload)
                  : await API.launchGitScan(payload);
        sideJobId = job.job_id;
        log('m-ok', '✓', `job ${job.job_id} accepted — streaming log`);

        let seen = 0;
        const poll = async () => {
          if (!running) return;
          try {
            const j = await API.uiJob(job.job_id);
            const tail = j.log_tail || '';
            if (tail.length < seen) seen = 0;              // tail window rotated
            const fresh = tail.slice(seen); seen = tail.length;
            fresh.split('\n').filter(l => l.trim()).forEach(l => log('m-run', '▸', l.trim()));
            if (j.status === 'running') { timers.push(setTimeout(poll, 1500)); return; }

            running = false;
            sideJobId = null;
            clearInterval(elapsedTimer);
            document.getElementById('abortBtn').style.display = 'none';
            sealSideCards(j.status);
            // exit 0 = clean run, exit 1 = findings present — both completed hunts
            const okEnd = j.status === 'finished' || j.exit_code === 0 || j.exit_code === 1 || /^exit_[01]$/.test(j.status || '');
            const runId = j.run_id || (tail.match(/Run ID:\s*(\S+)/) || [])[1];
            let loadedFindings = [];
            if (runId || j.job_id) {
              if (runId) API.rememberJob(runId, job.job_id);
              try {
                const loaded = await API.loadRun(runId || job.job_id, job.job_id);
                loadedFindings = loaded.findings || [];
                const q = [];
                if (runId) q.push(`run=${encodeURIComponent(runId)}`);
                q.push(`job=${encodeURIComponent(job.job_id)}`);
                setReportTo(`/report?${q.join('&')}`);
              } catch (loadErr) {
                log('m-warn', '!', `could not load ${runId || job.job_id} report: ${loadErr.message}`);
              }
            }
            const findings = (tail.match(/Findings:\s*(\d+)/) || [])[1];
            const files = (tail.match(/Files Scanned:\s*(\d+)/) || [])[1];
            const commits = (tail.match(/Commits Scanned:\s*(\d+)/) || [])[1];
            const dexStrings = (tail.match(/DEX Strings:\s*(\d+)/) || [])[1];
            const corpusFiles = (tail.match(/Corpus Files:\s*(\d+)/) || [])[1];
            const functions = (tail.match(/Functions:\s*(\d+)/) || [])[1];
            const events = (tail.match(/Events:\s*(\d+)/) || [])[1];
            const bundleFiles = (tail.match(/Bundle Files:\s*(\d+)/) || [])[1];
            const recovered = (tail.match(/Recovered:\s*(\d+)/) || [])[1];
            bump('cDone', files || commits || dexStrings || corpusFiles || functions || events || bundleFiles || recovered || loadedFindings.length || 0);
            if (loadedFindings.length) {
              let conf = 0, rej = 0, inc = 0;
              loadedFindings.forEach(f => {
                if (f.status === 'confirmed') conf++;
                else if (f.status === 'rejected') rej++;
                else inc++;
              });
              bump('cConf', conf); bump('cRej', rej); bump('cInc', inc);
              const rank = { critical: 4, high: 3, medium: 2, low: 1, informational: 0, none: 0 };
              const toShow = [...loadedFindings]
                .filter(f => f.status !== 'rejected')
                .sort((a, b) => (rank[b.sev] || 0) - (rank[a.sev] || 0))
                .slice(0, 40)
                .reverse();
              toShow.forEach(f => surfaceFinding(f));
            } else {
              bump('cInc', findings || 0);
            }
            document.getElementById('overallFill').style.width = '100%';
            document.getElementById('overallPct').textContent = '100%';
            document.getElementById('overallEta').textContent = okEnd ? 'complete' : j.status;
            const repLabels = { json: 'JSON', md: 'Markdown', markdown: 'Markdown', txt: 'TXT' };
            const reps = Object.entries(j.reports || {}).filter(([, ok]) => ok);
            document.getElementById('reportRow').innerHTML = runId && reps.length
              ? '<span class="rep-label">raw files</span>'
                + reps.map(([fmt]) =>
                    `<a class="sbtn rep-btn" href="${API.withToken(`/api/ui-report/${encodeURIComponent(runId)}?format=${fmt}`)}" target="_blank" rel="noopener">${repLabels[fmt] || fmt} ↗</a>`
                  ).join('')
              : '';
            const banner = document.getElementById('doneBanner');
            document.getElementById('doneTitle').textContent = okEnd ? 'Domain closed.' : 'Hunt ended.';
            document.getElementById('doneSub').textContent = okEnd
              ? `${j.weapon} sealed — ${findings || loadedFindings.length || 0} finding(s)${runId ? ` · run ${runId}` : ''}. Ready to open or download.`
              : `job ${j.job_id} ended with ${j.status} — see ${j.log_file}`;
            banner.style.display = 'block';
            banner.scrollIntoView({ behavior: 'smooth', block: 'center' });
            log(okEnd ? 'm-ok' : 'm-hit', okEnd ? '✓' : '✕', `${j.weapon} closed — ${j.status}`);
          } catch (e) {
            log('m-warn', '!', `poll failed: ${e.message} — retrying`);
            timers.push(setTimeout(poll, 3000));
          }
        };
        poll();
      } catch (e) {
        running = false;
        clearInterval(elapsedTimer);
        log('m-hit', '✕', `launch failed: ${e.message}`);
        if (/HTTP 404/.test(e.message)) {
          log('m-warn', '!', 'weapon endpoint missing — restart the vite dev server; nothing was scanned');
        }
        document.getElementById('abortBtn').style.display = 'none';
        setTimeout(resetAll, 2200);
      }
    }

    on(deployBtn, 'click', deploy);
    on(sourceDeployBtn, 'click', () => deploySide('source'));
    on(mobileDeployBtn, 'click', () => deploySide('mobile'));
    on(binaryDeployBtn, 'click', () => deploySide('binary'));
    on(repoDeployBtn, 'click', () => deploySide('repo'));
    on(gitDeployBtn, 'click', () => deploySide('git'));
    on(apkDeployBtn, 'click', () => deploySide('apk'));
    on(desktopDeployBtn, 'click', () => deploySide('desktop'));
    on(deepDeployBtn, 'click', () => deploySide('deep'));
    on(runtimeDeployBtn, 'click', () => deploySide('runtime'));
    on(ipaDeployBtn, 'click', () => deploySide('ipa'));
    on(emuDeployBtn, 'click', () => deploySide('emu'));
    on(revDeployBtn, 'click', () => deploySide('rev'));
    on(missionDeployBtn, 'click', () => deploySide('mission'));
    on(document.getElementById('abortBtn'), 'click', () => {
      running = false;
      if (sideJobId) { API.abortUiJob(sideJobId).catch(() => {}); sideJobId = null; }
      timers.forEach(clearTimeout); timers = [];
      clearInterval(elapsedTimer);
      log('m-warn', '✕', 'hunt aborted by operator — domain collapsed');
      document.getElementById('abortBtn').style.display = 'none';
      setTimeout(resetAll, 1400);
    });
    function resetAll() {
      running = false;
      sideJobId = null;
      stagedFiles.clear();
      document.querySelectorAll('.upload-row input[type="file"]').forEach(el => { el.value = ''; });
      document.querySelectorAll('.upload-file-badge').forEach(el => { el.innerHTML = ''; });
      setReportTo('/report');
      timers.forEach(clearTimeout); timers = [];
      clearInterval(elapsedTimer);
      document.getElementById('console').style.display = 'none';
      document.getElementById('config').style.display = 'block';
      document.getElementById('logBody').innerHTML = '';
      document.getElementById('findingsBody').innerHTML = '<div class="fn-empty" id="fnEmpty">the hunt is quiet…<br>curses will surface here</div>';
      document.getElementById('overallFill').style.width = '0';
      document.getElementById('overallPct').textContent = '0%';
      ['cConf', 'cRej', 'cInc', 'cDone'].forEach(id => document.getElementById(id).textContent = '0');
      document.getElementById('doneBanner').style.display = 'none';
      document.getElementById('abortBtn').style.display = '';
      scrollTo({ top: 0, behavior: 'smooth' });
    }
    window.resetAll = resetAll;
    cleanups.push(() => { delete window.resetAll; });
    refreshArmed();

    /* ---------------- live/demo badge ---------------- */
    const badge = document.createElement('div');
    badge.className = 'live-badge';
    badge.textContent = '… probing dashboard';
    document.body.appendChild(badge);
    cleanups.push(() => badge.remove());
    const paintBadge = () => {
      const caps = API.capabilities || {};
      if (API.authRequired) {
        badge.innerHTML = '<span style="color:#fbbf24">🔒</span> access token required — unlock above to run live scans';
      } else if (API.connected) {
        badge.innerHTML = `<span style="color:#39d98a">●</span> live${caps.hosted ? ' (hosted)' : ''} — dashboard connected · deploy runs a REAL scan`;
      } else {
        badge.innerHTML = '<span style="color:#e8b23a">○</span> demo simulation — backend offline (challenger dashboard --port 8000)';
      }

      const authBar = document.getElementById('authBar');
      if (authBar) authBar.style.display = API.authRequired ? 'flex' : 'none';

      const rtCard = document.querySelector('.weapon-card[data-weapon="runtime"]');
      if (rtCard) {
        const disabled = caps.runtime_scan_enabled === false;
        rtCard.classList.toggle('disabled', disabled);
        let b = rtCard.querySelector('.weapon-badge');
        if (disabled && !b) {
          b = document.createElement('span');
          b.className = 'weapon-badge';
          b.textContent = 'hosted off — use Emu Scan';
          rtCard.appendChild(b);
        } else if (!disabled && b) {
          b.remove();
        }
        if (disabled && weapon === 'runtime') {
          const urlCard = document.querySelector('.weapon-card[data-weapon="url"]');
          if (urlCard) urlCard.click();
        }
      }

      if (caps.allow_local_paths === false) {
        sourceInput.placeholder = 'https://github.com/owner/repo  (or upload a .zip archive below)';
        mobileInput.placeholder = 'https://example.com/app.apk  (or upload .apk / .ipa below)';
        binaryInput.placeholder = 'Upload .exe, .dll, .asar, ELF, Mach-O, or .zip below';
        repoInput.placeholder = 'https://github.com/owner/repo  (or upload a .zip archive below)';
        gitInput.placeholder = 'https://github.com/owner/repo.git  (or upload a .zip with .git below)';
        apkInput.placeholder = 'https://example.com/app.apk  (or upload an .apk file below)';
        desktopInput.placeholder = 'Upload .exe, .dll, .asar, or zipped Electron app below';
        deepInput.placeholder = 'Upload PE / ELF / Mach-O binary below';
        emuInput.placeholder = 'Upload PE (.exe/.dll) or ELF binary below';
        ipaInput.placeholder = 'Upload .ipa file below';
        revInput.placeholder = 'Upload PE / ELF / Mach-O binary below';
        missionInput.placeholder = 'https://api.target.com  ·  https://github.com/owner/repo  (or upload artifact below)';
      }
    };
    const authUnlockBtn = document.getElementById('authUnlockBtn');
    const authTokenInput = document.getElementById('authTokenInput');
    if (authUnlockBtn && authTokenInput) {
      on(authUnlockBtn, 'click', async () => {
        const t = authTokenInput.value.trim();
        if (!t) return;
        API.setToken(t);
        await API.refresh();
        paintBadge();
      });
    }
    on(document, 'itadori:data', paintBadge);
    on(document, 'itadori:data', () => {
      setSessionUser(API.user);
      setAuthReq(!!API.capabilities?.auth_required);
    });
    API.ready.then(() => {
      paintBadge();
      setSessionUser(API.user);
      setAuthReq(!!API.capabilities?.auth_required);
    });

    return () => { cleanups.forEach(fn => { try { fn(); } catch (_) {} }); };
  }, []);

  return (
    <div className="scan-page">
      <canvas id="sparks"></canvas>
      <div className="glow a"></div>
      <div className="glow b"></div>

      <nav className="z">
        <div className="brand" onClick={() => (window.location.href = '/')}><span className="kj">虎杖</span>ITAD<em>O</em>RI</div>
        <div className="spacer"></div>
        <Link to="/">Dashboard</Link>
        <Link to="/#features">Techniques</Link>
        <Link to="/report">Report</Link>
        <Link className="pill" to="/report">Full Report ↗</Link>
        {sessionUser?.role === 'admin' && (
          <Link className="pill admin-pill" to="/admin">Admin 管</Link>
        )}
        {sessionUser && (
          <span className="nav-session">
            <span className={`role-chip ${sessionUser.role === 'admin' ? 'admin' : ''}`}>
              {sessionUser.username} · {sessionUser.role}
            </span>
            {authReq && (
              <button className="logout-btn" onClick={() => API.logout()}>Sign out</button>
            )}
          </span>
        )}
      </nav>

      <div className="page z">
        <div className="kicker"><span className="kj">展開</span>domain deployment console</div>
        <h1>Pick the weapon.<br />Point the vessel.</h1>
        <p className="sub">Ten blades, one console: live URL domain scans, repository SAST, git-history secret hunts, Android APK teardown, iOS IPA analysis, desktop binary analysis, control-flow depth analysis, runtime evidence, sandboxed CPU emulation, and binary reverse engineering. Give it a target you are authorized to test and deploy. URL scans fire under the binding vow — scoped, rate-limited by the limits you set, audit-logged, and hard-stopped at exploitation confirmation.</p>

        {/* ================= AUTH BAR (when --allow-remote --token is enabled) ================= */}
        <div className="auth-bar" id="authBar" style={{ display: 'none' }}>
          <span style={{ fontFamily: 'var(--mono)', fontSize: 11, color: 'var(--lurking)' }}>🔒 Dashboard requires access token</span>
          <input id="authTokenInput" type="password" placeholder="Paste X-Challenger-Token" autoComplete="off" />
          <button type="button" id="authUnlockBtn">Unlock</button>
        </div>

        {/* ================= CONFIG VIEW ================= */}
        <div id="config">
          <div className="panel">
            <div className="p-label"><span className="kj">武器</span>Choose your weapon</div>
            <div className="weapon-grid">
              <button className="weapon-card on" data-weapon="url">
                <span className="kj">領</span>
                <span className="w-name">URL Domain Scan</span>
                <span className="w-desc">Live DAST against a running target — 46 cursed techniques, crawler, proof-driven verdicts.</span>
              </button>
              <button className="weapon-card" data-weapon="source">
                <span className="kj">源</span>
                <span className="w-name">Source Scan</span>
                <span className="w-desc">Unified repo SAST + git commit history (--history) — secrets, dependency CVEs, dangerous sinks.</span>
              </button>
              <button className="weapon-card" data-weapon="mobile">
                <span className="kj">機</span>
                <span className="w-name">Mobile Scan</span>
                <span className="w-desc">Unified Android APK &amp; iOS IPA pipeline with optional jadx source recovery into repo-scan.</span>
              </button>
              <button className="weapon-card" data-weapon="binary">
                <span className="kj">復</span>
                <span className="w-name">Binary Scan</span>
                <span className="w-desc">Staged triage + shared angr CFG reachability + code/pseudocode recovery (.NET, PyInstaller, ASAR, Ghidra/angr).</span>
              </button>
              <button className="weapon-card" data-weapon="repo">
                <span className="kj">碁</span>
                <span className="w-name">Repo Scan</span>
                <span className="w-desc">SAST over any GitHub repo or local tree — secrets, dependency CVEs, dangerous sinks.</span>
              </button>
              <button className="weapon-card" data-weapon="git">
                <span className="kj">歴</span>
                <span className="w-name">Git History Scan</span>
                <span className="w-desc">Walk commit history for secrets that were deleted from the tree but never rotated.</span>
              </button>
              <button className="weapon-card" data-weapon="apk">
                <span className="kj">解</span>
                <span className="w-name">APK Scan</span>
                <span className="w-desc">Static teardown of an Android app — manifest audit, buried secrets, endpoints, dangerous APIs. Never runs the app.</span>
              </button>
              <button className="weapon-card" data-weapon="desktop">
                <span className="kj">機</span>
                <span className="w-name">Desktop Scan</span>
                <span className="w-desc">Static teardown of Windows binaries and Electron apps — PE hardening, .NET strings, asar config, secrets. Never runs the binary.</span>
              </button>
              <button className="weapon-card" data-weapon="deep">
                <span className="kj">深</span>
                <span className="w-name">Deep Scan</span>
                <span className="w-desc">Control-flow depth analysis of any binary — recovers the call graph and proves which dangerous calls are reachable from entry. Slow on big binaries.</span>
              </button>
              <button className="weapon-card" data-weapon="runtime">
                <span className="kj">目</span>
                <span className="w-name">Runtime Scan</span>
                <span className="w-desc">Opt-in behavioral instrumentation (executes the sample) — run a program live under Frida and watch real network calls and crypto usage as confirmed evidence.</span>
              </button>
              <button className="weapon-card" data-weapon="emu">
                <span className="kj">幻</span>
                <span className="w-name">Emu Scan</span>
                <span className="w-desc">Sandboxed CPU emulation of a PE/ELF binary — its instructions run on an emulated CPU while API hooks record network, crypto, file, injection and persistence behavior. Never executes natively.</span>
              </button>
              <button className="weapon-card" data-weapon="ipa">
                <span className="kj">果</span>
                <span className="w-name">IPA Scan</span>
                <span className="w-desc">Static teardown of an iOS app — ATS exceptions, debuggable builds, buried secrets, endpoints, dangerous APIs. Never runs the app.</span>
              </button>
              <button className="weapon-card" data-weapon="rev">
                <span className="kj">逆</span>
                <span className="w-name">Rev Scan</span>
                <span className="w-desc">Reverse-engineering of a binary — packer/compiler identification, hidden-string recovery, crypto and anti-debug recognition, and pseudocode decompilation of the functions that matter.</span>
              </button>
              <button className="weapon-card" data-weapon="mission">
                <span className="kj">任</span>
                <span className="w-name">Mission</span>
                <span className="w-desc">One target, every relevant blade, one fused report — auto-routes the target to the right weapons, dedupes what they find, cross-matches secrets, and merges recovered endpoints into a single corroborated picture.</span>
              </button>
            </div>
          </div>

          <div className="panel" id="urlPanel">
            <div className="p-label"><span className="kj">的</span>Target</div>
            <div className="url-row">
              <div className="url-wrap">
                <span className="proto">https://</span>
                <input id="urlInput" placeholder="staging.app.example" autoComplete="off" spellCheck="false" />
              </div>
            </div>
            <div className="url-err" id="urlErr"></div>
            <div className="limit-row">
              <label className="limit-field">
                <span>concurrency</span>
                <select id="concurrencySelect" defaultValue="8">
                  <option value="1">1 target</option>
                  <option value="2">2 targets</option>
                  <option value="4">4 targets</option>
                  <option value="8">8 targets</option>
                  <option value="16">16 targets</option>
                  <option value="32">32 targets</option>
                </select>
              </label>
              <label className="limit-field">
                <span>rate limit</span>
                <select id="rateSelect" defaultValue="8">
                  <option value="1">1 req/s</option>
                  <option value="2">2 req/s</option>
                  <option value="4">4 req/s</option>
                  <option value="8">8 req/s</option>
                  <option value="16">16 req/s</option>
                  <option value="32">32 req/s</option>
                </select>
              </label>
            </div>
            <div className="vow-chips">
              <span className="vchip">縛 authorized targets only</span>
              <span className="vchip" id="rateChip">縛 rate-limited 8 req/s</span>
              <span className="vchip" id="concChip">縛 8x concurrent</span>
              <span className="vchip">縛 audit-logged</span>
              <span className="vchip">縛 capped at exploitation_confirmation</span>
            </div>
          </div>

          <div className="panel" id="sourcePanel" style={{ display: 'none' }}>
            <div className="p-label"><span className="kj">源</span>Unified source target (working tree or git history)</div>
            <div className="url-row">
              <div className="url-wrap wide">
                <input id="sourceInput" className="plain-input" placeholder="https://github.com/owner/repo  or  D:\path\to\repo" autoComplete="off" spellCheck="false" />
              </div>
            </div>
            <div className="upload-row">
              <label className="upload-btn">
                <input type="file" id="sourceFileInput" accept=".zip" />
                <span>⬆ Upload source / git .zip</span>
              </label>
              <span className="upload-file-badge" id="sourceFileBadge"></span>
            </div>
            <div className="url-err" id="sourceErr"></div>
            <div className="limit-row">
              <label className="limit-field check-field">
                <input type="checkbox" id="sourceHistoryToggle" />
                <span>git history mode (--history)</span>
              </label>
              <label className="limit-field">
                <span>ref (tree)</span>
                <input id="sourceRefInput" className="mini-input" placeholder="branch / tag / commit" autoComplete="off" spellCheck="false" />
              </label>
              <label className="limit-field check-field">
                <input type="checkbox" id="sourceIntelToggle" defaultChecked />
                <span>OSV dependency intel</span>
              </label>
              <label className="limit-field">
                <span>commit depth</span>
                <select id="sourceDepthSelect" defaultValue="200">
                  <option value="50">50 commits</option>
                  <option value="200">200 commits</option>
                  <option value="1000">1000 commits</option>
                </select>
              </label>
            </div>
            <div className="vow-chips">
              <span className="vchip">縛 merges repo-scan + git-scan over one secrets engine</span>
              <span className="vchip">縛 candidates, not confirmations</span>
            </div>
            <div className="deploy-row">
              <button id="sourceDeployBtn" disabled><span className="kj">展開</span>Run Source Scan</button>
            </div>
          </div>

          <div className="panel" id="mobilePanel" style={{ display: 'none' }}>
            <div className="p-label"><span className="kj">機</span>Mobile package target (.apk or .ipa)</div>
            <div className="url-row">
              <div className="url-wrap wide">
                <input id="mobileInput" className="plain-input" placeholder="D:\path\to\app.apk  ·  app.ipa  ·  https://.../app.apk" autoComplete="off" spellCheck="false" />
              </div>
            </div>
            <div className="upload-row">
              <label className="upload-btn">
                <input type="file" id="mobileFileInput" accept=".apk,.ipa" />
                <span>⬆ Upload .apk or .ipa</span>
              </label>
              <span className="upload-file-badge" id="mobileFileBadge"></span>
            </div>
            <div className="url-err" id="mobileErr"></div>
            <div className="limit-row">
              <label className="limit-field check-field">
                <input type="checkbox" id="mobileRecoverToggle" defaultChecked />
                <span>source recovery (--recover via jadx into repo-scan)</span>
              </label>
            </div>
            <div className="vow-chips">
              <span className="vchip">縛 100% offline — app is never executed</span>
              <span className="vchip">縛 APK yields near-complete Java via jadx (Apache-2.0); missing tools warn cleanly</span>
            </div>
            <div className="deploy-row">
              <button id="mobileDeployBtn" disabled><span className="kj">展開</span>Run Mobile Scan</button>
            </div>
          </div>

          <div className="panel" id="binaryPanel" style={{ display: 'none' }}>
            <div className="p-label"><span className="kj">復</span>Binary analysis target (.exe, .dll, .asar, ELF, Mach-O)</div>
            <div className="url-row">
              <div className="url-wrap wide">
                <input id="binaryInput" className="plain-input" placeholder="D:\path\to\app.exe  ·  service.dll  ·  app.asar  ·  ELF" autoComplete="off" spellCheck="false" />
              </div>
            </div>
            <div className="upload-row">
              <label className="upload-btn">
                <input type="file" id="binaryFileInput" />
                <span>⬆ Upload binary / .asar / .zip</span>
              </label>
              <span className="upload-file-badge" id="binaryFileBadge"></span>
            </div>
            <div className="url-err" id="binaryErr"></div>
            <div className="limit-row">
              <label className="limit-field">
                <span>stages</span>
                <select id="binaryStageSelect" defaultValue="all">
                  <option value="all">triage + recover + static_analysis</option>
                  <option value="triage">triage only (fast)</option>
                  <option value="triage,recover">triage + recover</option>
                  <option value="triage,static_analysis">triage + static_analysis (shared CFG)</option>
                </select>
              </label>
              <label className="limit-field check-field">
                <input type="checkbox" id="binaryRecoverToggle" defaultChecked />
                <span>code recovery (.NET / PyInstaller / ASAR / Ghidra-or-angr)</span>
              </label>
              <label className="limit-field check-field">
                <input type="checkbox" id="binaryNoFlossToggle" />
                <span>skip FLOSS strings</span>
              </label>
            </div>
            <div className="vow-chips">
              <span className="vchip">縛 shares 1 angr CFG across reachability &amp; pseudocode</span>
              <span className="vchip">縛 native PE/ELF produces C-LIKE PSEUDOCODE ONLY, never original source</span>
              <span className="vchip">縛 binary is never executed (use emu-scan / opt-in runtime-scan separately)</span>
            </div>
            <div className="deploy-row">
              <button id="binaryDeployBtn" disabled><span className="kj">展開</span>Run Binary Scan</button>
            </div>
          </div>

          <div className="panel" id="repoPanel" style={{ display: 'none' }}>
            <div className="p-label"><span className="kj">碁</span>Repository target</div>
            <div className="url-row">
              <div className="url-wrap wide">
                <input id="repoInput" className="plain-input" placeholder="https://github.com/owner/repo  or  D:\path\to\repo" autoComplete="off" spellCheck="false" />
              </div>
            </div>
            <div className="upload-row">
              <label className="upload-btn">
                <input type="file" id="repoFileInput" accept=".zip" />
                <span>⬆ Upload source .zip</span>
              </label>
              <span className="upload-file-badge" id="repoFileBadge"></span>
            </div>
            <div className="url-err" id="repoErr"></div>
            <div className="limit-row">
              <label className="limit-field">
                <span>ref (optional)</span>
                <input id="repoRefInput" className="mini-input" placeholder="branch / tag / commit" autoComplete="off" spellCheck="false" />
              </label>
              <label className="limit-field check-field">
                <input type="checkbox" id="repoIntelToggle" defaultChecked />
                <span>OSV dependency intel</span>
              </label>
            </div>
            <div className="vow-chips">
              <span className="vchip">縛 three lenses: secrets · deps · sinks</span>
              <span className="vchip">縛 candidates, not confirmations</span>
            </div>
            <div className="deploy-row">
              <button id="repoDeployBtn" disabled><span className="kj">展開</span>Scan Repository</button>
            </div>
          </div>

          <div className="panel" id="gitPanel" style={{ display: 'none' }}>
            <div className="p-label"><span className="kj">歴</span>Git history target</div>
            <div className="url-row">
              <div className="url-wrap wide">
                <input id="gitInput" className="plain-input" placeholder="https://github.com/owner/repo.git  or  D:\path\to\repo" autoComplete="off" spellCheck="false" />
              </div>
            </div>
            <div className="upload-row">
              <label className="upload-btn">
                <input type="file" id="gitFileInput" accept=".zip" />
                <span>⬆ Upload repo .zip (with .git)</span>
              </label>
              <span className="upload-file-badge" id="gitFileBadge"></span>
            </div>
            <div className="url-err" id="gitErr"></div>
            <div className="limit-row">
              <label className="limit-field">
                <span>history depth</span>
                <select id="gitDepthSelect" defaultValue="200">
                  <option value="50">50 commits</option>
                  <option value="200">200 commits</option>
                  <option value="500">500 commits</option>
                  <option value="1000">1000 commits</option>
                </select>
              </label>
            </div>
            <div className="vow-chips">
              <span className="vchip">縛 rotate, don't delete</span>
              <span className="vchip">縛 values are never printed</span>
            </div>
            <div className="deploy-row">
              <button id="gitDeployBtn" disabled><span className="kj">展開</span>Scan History</button>
            </div>
          </div>

          <div className="panel" id="apkPanel" style={{ display: 'none' }}>
            <div className="p-label"><span className="kj">解</span>Android package target</div>
            <div className="url-row">
              <div className="url-wrap wide">
                <input id="apkInput" className="plain-input" placeholder="D:\path\to\app.apk  or  https://example.com/app.apk" autoComplete="off" spellCheck="false" />
              </div>
            </div>
            <div className="upload-row">
              <label className="upload-btn">
                <input type="file" id="apkFileInput" accept=".apk" />
                <span>⬆ Upload .apk file</span>
              </label>
              <span className="upload-file-badge" id="apkFileBadge"></span>
            </div>
            <div className="url-err" id="apkErr"></div>
            <div className="vow-chips">
              <span className="vchip">縛 100% offline — app is never executed</span>
              <span className="vchip">縛 secrets masked, never stored raw</span>
              <span className="vchip">縛 candidates ≠ convictions</span>
            </div>
            <div className="deploy-row">
              <button id="apkDeployBtn" disabled><span className="kj">展開</span>Scan APK</button>
            </div>
          </div>

          <div className="panel" id="desktopPanel" style={{ display: 'none' }}>
            <div className="p-label"><span className="kj">機</span>Desktop artifact target</div>
            <div className="url-row">
              <div className="url-wrap wide">
                <input id="desktopInput" className="plain-input" placeholder="D:\path\to\app.exe  ·  app.dll  ·  app.asar  ·  C:\path\to\ElectronApp" autoComplete="off" spellCheck="false" />
              </div>
            </div>
            <div className="upload-row">
              <label className="upload-btn">
                <input type="file" id="desktopFileInput" accept=".exe,.dll,.asar,.zip" />
                <span>⬆ Upload binary / .asar / .zip</span>
              </label>
              <span className="upload-file-badge" id="desktopFileBadge"></span>
            </div>
            <div className="url-err" id="desktopErr"></div>
            <div className="vow-chips">
              <span className="vchip">縛 100% offline — binary is never executed</span>
              <span className="vchip">縛 secrets masked, never stored raw</span>
              <span className="vchip">縛 candidates ≠ convictions</span>
            </div>
            <div className="deploy-row">
              <button id="desktopDeployBtn" disabled><span className="kj">展開</span>Scan Artifact</button>
            </div>
          </div>

          <div className="panel" id="deepPanel" style={{ display: 'none' }}>
            <div className="p-label"><span className="kj">深</span>Binary depth-analysis target</div>
            <div className="url-row">
              <div className="url-wrap wide">
                <input id="deepInput" className="plain-input" placeholder="D:\path\to\app.exe  (any PE / ELF / Mach-O binary)" autoComplete="off" spellCheck="false" />
              </div>
            </div>
            <div className="upload-row">
              <label className="upload-btn">
                <input type="file" id="deepFileInput" />
                <span>⬆ Upload binary</span>
              </label>
              <span className="upload-file-badge" id="deepFileBadge"></span>
            </div>
            <div className="url-err" id="deepErr"></div>
            <div className="vow-chips">
              <span className="vchip">縛 never executes the binary — symbolic analysis only</span>
              <span className="vchip">縛 reachable ≠ exploited — honest confidence labels</span>
              <span className="vchip">縛 large binaries take minutes (CFG recovery)</span>
            </div>
            <div className="deploy-row">
              <button id="deepDeployBtn" disabled><span className="kj">展開</span>Deep Scan</button>
            </div>
          </div>

          <div className="panel" id="runtimePanel" style={{ display: 'none' }}>
            <div className="p-label"><span className="kj">目</span>Runtime evidence target</div>
            <div className="url-row">
              <div className="url-wrap wide">
                <input id="runtimeInput" className="plain-input" placeholder="C:\path\to\app.exe --with-args  (spawned under instrumentation)" autoComplete="off" spellCheck="false" />
              </div>
            </div>
            <div className="url-err" id="runtimeErr"></div>
            <div className="limit-row">
              <label className="limit-field">
                <span>observe for</span>
                <select id="runtimeDurationSelect" defaultValue="20">
                  <option value="10">10 seconds</option>
                  <option value="20">20 seconds</option>
                  <option value="30">30 seconds</option>
                  <option value="60">60 seconds</option>
                </select>
              </label>
            </div>
            <div className="vow-chips">
              <span className="vchip">縛 observed = confirmed — runtime evidence, not candidates</span>
              <span className="vchip">縛 spawned suspended, watched, detached</span>
              <span className="vchip">縛 run only artifacts you trust enough to execute</span>
            </div>
            <div className="deploy-row">
              <button id="runtimeDeployBtn" disabled><span className="kj">展開</span>Scan at Runtime</button>
            </div>
          </div>

          <div className="panel" id="emuPanel" style={{ display: 'none' }}>
            <div className="p-label"><span className="kj">幻</span>Emulated binary target</div>
            <div className="url-row">
              <div className="url-wrap wide">
                <input id="emuInput" className="plain-input" placeholder="D:\path\to\app.exe  ·  app.dll  ·  /path/to/app (ELF)" autoComplete="off" spellCheck="false" />
              </div>
            </div>
            <div className="upload-row">
              <label className="upload-btn">
                <input type="file" id="emuFileInput" />
                <span>⬆ Upload PE / ELF binary</span>
              </label>
              <span className="upload-file-badge" id="emuFileBadge"></span>
            </div>
            <div className="url-err" id="emuErr"></div>
            <div className="limit-row">
              <label className="limit-field">
                <span>emulate for</span>
                <select id="emuTimeoutSelect" defaultValue="30">
                  <option value="10">10 seconds</option>
                  <option value="30">30 seconds</option>
                  <option value="60">60 seconds</option>
                  <option value="120">120 seconds</option>
                </select>
              </label>
            </div>
            <div className="vow-chips">
              <span className="vchip">縛 sandboxed CPU — never executes natively</span>
              <span className="vchip">縛 sockets are faked — nothing crosses a wire</span>
              <span className="vchip">縛 honest outcomes: exited · returned · timeout · error</span>
            </div>
            <div className="deploy-row">
              <button id="emuDeployBtn" disabled><span className="kj">展開</span>Emulate</button>
            </div>
          </div>

          <div className="panel" id="revPanel" style={{ display: 'none' }}>
            <div className="p-label"><span className="kj">逆</span>Reverse-engineering target</div>
            <div className="url-row">
              <div className="url-wrap wide">
                <input id="revInput" className="plain-input" placeholder="D:\path\to\app.exe  ·  app.dll  ·  /path/to/app (ELF / Mach-O)" autoComplete="off" spellCheck="false" />
              </div>
            </div>
            <div className="upload-row">
              <label className="upload-btn">
                <input type="file" id="revFileInput" />
                <span>⬆ Upload binary</span>
              </label>
              <span className="upload-file-badge" id="revFileBadge"></span>
            </div>
            <div className="url-err" id="revErr"></div>
            <div className="limit-row">
              <label className="limit-field">
                <span>decompile up to</span>
                <select id="revFuncSelect" defaultValue="12">
                  <option value="4">4 functions</option>
                  <option value="12">12 functions</option>
                  <option value="24">24 functions</option>
                </select>
              </label>
              <label className="limit-field">
                <span>skip string recovery</span>
                <input type="checkbox" id="revNoFlossToggle" style={{ width: 'auto' }} />
              </label>
            </div>
            <div className="vow-chips">
              <span className="vchip">縛 100% static — binary is never executed</span>
              <span className="vchip">縛 evidence-separated: signatures vs heuristics</span>
              <span className="vchip">縛 packed verdict hands off to emu-scan</span>
            </div>
            <div className="deploy-row">
              <button id="revDeployBtn" disabled><span className="kj">展開</span>Reverse It</button>
            </div>
          </div>

          <div className="panel" id="missionPanel" style={{ display: 'none' }}>
            <div className="p-label"><span className="kj">任</span>Mission target</div>
            <div className="url-row">
              <div className="url-wrap wide">
                <input id="missionInput" className="plain-input" placeholder="https://api.target.com  ·  github.com/owner/repo  ·  D:\path\to\dir  ·  app.apk  ·  app.ipa  ·  app.exe" autoComplete="off" spellCheck="false" />
              </div>
            </div>
            <div className="upload-row">
              <label className="upload-btn">
                <input type="file" id="missionFileInput" />
                <span>⬆ Upload artifact / .zip</span>
              </label>
              <span className="upload-file-badge" id="missionFileBadge"></span>
            </div>
            <div className="url-err" id="missionErr"></div>
            <div className="limit-row">
              <label className="limit-field">
                <span>web blade (URLs)</span>
                <input type="checkbox" id="missionWebToggle" style={{ width: 'auto' }} />
              </label>
              <label className="limit-field">
                <span>emu blade (binaries)</span>
                <input type="checkbox" id="missionEmuToggle" style={{ width: 'auto' }} />
              </label>
              <label className="limit-field">
                <span>probe endpoints</span>
                <input type="checkbox" id="missionProbeToggle" style={{ width: 'auto' }} />
              </label>
            </div>
            <div className="vow-chips">
              <span className="vchip">縛 blades route automatically by target type</span>
              <span className="vchip">縛 corroboration ≠ exploit proof</span>
              <span className="vchip">縛 one blade failing never kills the mission</span>
            </div>
            <div className="deploy-row">
              <button id="missionDeployBtn" disabled><span className="kj">展開</span>Launch Mission</button>
            </div>
          </div>

          <div className="panel" id="ipaPanel" style={{ display: 'none' }}>
            <div className="p-label"><span className="kj">果</span>iOS package target</div>
            <div className="url-row">
              <div className="url-wrap wide">
                <input id="ipaInput" className="plain-input" placeholder="D:\path\to\app.ipa" autoComplete="off" spellCheck="false" />
              </div>
            </div>
            <div className="upload-row">
              <label className="upload-btn">
                <input type="file" id="ipaFileInput" accept=".ipa" />
                <span>⬆ Upload .ipa file</span>
              </label>
              <span className="upload-file-badge" id="ipaFileBadge"></span>
            </div>
            <div className="url-err" id="ipaErr"></div>
            <div className="vow-chips">
              <span className="vchip">縛 100% offline — app is never executed</span>
              <span className="vchip">縛 secrets masked, never stored raw</span>
              <span className="vchip">縛 candidates ≠ convictions</span>
            </div>
            <div className="deploy-row">
              <button id="ipaDeployBtn" disabled><span className="kj">展開</span>Scan IPA</button>
            </div>
          </div>

          <div id="techPanel">
          <div className="panel">
            <div className="p-label"><span className="kj">術</span>Techniques to arm<button className="ph-toggle" id="armAllToggle" style={{ marginLeft: 'auto' }}></button></div>
            <div className="phase-grid" id="phaseGrid"></div>
            <div className="url-err" id="forgeWarnBanner" style={{ display: 'none', color: '#b45309', marginTop: 10 }}></div>
            <div className="deploy-row">
              <button id="deployBtn" disabled><span className="kj">展開</span>Deploy Domain</button>
              <span id="armedCount"><b>0</b> / 46 techniques armed</span>
            </div>
          </div>
          </div>
        </div>

        {/* ================= LIVE CONSOLE ================= */}
        <div id="console">
          <div className="con-top">
            <span className="live-dot"></span>
            <span className="con-target" id="conTarget"></span>
            <span className="con-elapsed" id="conElapsed">00:00</span>
            <button id="abortBtn">✕ ABORT</button>
          </div>

          <div className="overall">
            <div className="overall-track"><div id="overallFill"></div></div>
            <div className="overall-meta">
              <span id="overallPct">0%</span>
              <span id="overallEta">estimating…</span>
            </div>
          </div>

          <div className="phases-row" id="phasesRow"></div>

          <div className="counters">
            <div className="cnt"><span className="kj">黒</span><div className="n" id="cConf">0</div><div className="l">black flash</div></div>
            <div className="cnt"><span className="kj">祓</span><div className="n" id="cRej">0</div><div className="l">exorcised</div></div>
            <div className="cnt"><span className="kj">潜</span><div className="n" id="cInc">0</div><div className="l">lurking</div></div>
            <div className="cnt"><span className="kj">術</span><div className="n" id="cDone">0</div><div className="l">techniques done</div></div>
          </div>

          <div className="con-grid">
            <div className="con-panel">
              <div className="cp-head"><span className="kj">巻</span>live log</div>
              <div className="log-body" id="logBody"></div>
            </div>
            <div className="con-panel">
              <div className="cp-head"><span className="kj">呪</span>curses surfacing</div>
              <div className="findings-body" id="findingsBody">
                <div className="fn-empty" id="fnEmpty">techniques are probing…<br />curses will surface here</div>
              </div>
            </div>
          </div>

          <div id="doneBanner">
            <span className="kj">黒閃</span>
            <h3 id="doneTitle">Domain closed.</h3>
            <p id="doneSub"></p>
            <div className="rep-row" id="reportRow"></div>
            <div className="db-actions">
              <Link className="sbtn primary" to={reportTo}>Open the report ↗</Link>
              <a className="sbtn" href="#" onClick={(e) => { e.preventDefault(); window.resetAll && window.resetAll(); }}>↻ New hunt</a>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
