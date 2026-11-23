import { useEffect } from 'react';
import { Link } from 'react-router-dom';
import { PHASES, FINDINGS } from '../data.js';
import API from '../api.js';
import '../styles/scan.css';

export default function Scan() {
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

    function validate() {
      const v = urlInput.value.trim();
      let ok = false;
      if (!v) { urlErr.textContent = ''; }
      else if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+(:\d{1,5})?(\/\S*)?$/i.test(v)) {
        urlErr.textContent = '✕ enter a host like staging.app.example (https:// is added for you)';
      } else ok = true;
      urlInput.classList.toggle('bad', !!v && !ok);
      urlInput.classList.toggle('good', ok);
      deployBtn.disabled = !(ok && selected.size > 0);
      return ok;
    }
    on(urlInput, 'input', validate);

    function validateRepo() {
      const ok = !!repoInput.value.trim();
      repoDeployBtn.disabled = !ok;
      return ok;
    }
    function validateGit() {
      const ok = !!gitInput.value.trim();
      gitDeployBtn.disabled = !ok;
      return ok;
    }
    function validateApk() {
      const ok = !!apkInput.value.trim();
      apkDeployBtn.disabled = !ok;
      return ok;
    }
    function validateDesktop() {
      const ok = !!desktopInput.value.trim();
      desktopDeployBtn.disabled = !ok;
      return ok;
    }
    function validateDeep() {
      const ok = !!deepInput.value.trim();
      deepDeployBtn.disabled = !ok;
      return ok;
    }
    function validateRuntime() {
      const ok = !!runtimeInput.value.trim();
      runtimeDeployBtn.disabled = !ok;
      return ok;
    }
    function validateIpa() {
      const ok = !!ipaInput.value.trim();
      ipaDeployBtn.disabled = !ok;
      return ok;
    }
    function validateEmu() {
      const ok = !!emuInput.value.trim();
      emuDeployBtn.disabled = !ok;
      return ok;
    }
    function validateRev() {
      const ok = !!revInput.value.trim();
      revDeployBtn.disabled = !ok;
      return ok;
    }
    function validateMission() {
      const ok = !!missionInput.value.trim();
      missionDeployBtn.disabled = !ok;
      return ok;
    }
    on(repoInput, 'input', validateRepo);
    on(gitInput, 'input', validateGit);
    on(apkInput, 'input', validateApk);
    on(desktopInput, 'input', validateDesktop);
    on(deepInput, 'input', validateDeep);
    on(runtimeInput, 'input', validateRuntime);
    on(ipaInput, 'input', validateIpa);
    on(emuInput, 'input', validateEmu);
    on(revInput, 'input', validateRev);
    on(missionInput, 'input', validateMission);

    on(document.querySelector('.weapon-grid'), 'click', (e) => {
      const card = e.target.closest('.weapon-card');
      if (!card || running) return;
      weapon = card.dataset.weapon;
      document.querySelectorAll('.weapon-card').forEach(c => c.classList.toggle('on', c === card));
      document.getElementById('urlPanel').style.display = weapon === 'url' ? '' : 'none';
      document.getElementById('techPanel').style.display = weapon === 'url' ? '' : 'none';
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

    function deploy() {
      if (weapon !== 'url' || !validate() || running) return;
      const target = 'https://' + urlInput.value.trim();
      const lim = currentLimits();
      if (API.live) return deployLive(target, lim);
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
      let lastProgN = 0;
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
          <div class="ph-top"><span class="kj">${ph.kj}</span><span class="nm">${ph.name}</span><span class="st">armed</span></div>
          <div class="ph-track"><div class="ph-fill" id="phf-${pi}" style="width:0%"></div></div>`;
        row.appendChild(card);
      });
      // backend phase names (killchain.py) -> card index
      const PHASE_CARD = { reconnaissance: 0, delivery: 1, exploitation_confirmation: 2 };

      function sealPhases(ok) {
        PHASE_ORDER.forEach((_, pi) => {
          const c = document.getElementById(`phc-${pi}`);
          if (!c) return;
          c.classList.remove('running');
          c.classList.add(ok ? 'done' : '');
          c.querySelector('.st').textContent = ok ? 'complete' : 'ended';
        });
      }

      try {
        log('m-info', '▸', `live mode — forging config for ${target} · ${selected.size} of ${ALL_CHECKS.length} techniques armed · ${lim.rate} req/s · ${lim.concurrency}x concurrency`);
        const job = await API.launchCustom(target, [...selected], lim);
        log('m-ok', '✓', `config ${job.config} forged in the background · job ${job.job_id} accepted — streaming log`);

        let seen = 0;
        const poll = async () => {
          if (!running) return;
          try {
            const j = await API.job(job.job_id);
            const tail = j.log_tail || '';
            if (tail.length < seen) seen = 0;              // tail window rotated
            const fresh = tail.slice(seen); seen = tail.length;
            fresh.split('\n').filter(l => l.trim() && !l.startsWith('[PROGRESS]')).forEach(l => log('m-run', '▸', l.trim()));

            // structured progress: real bar, phase cards, phase-wise log lines
            const prog = j.progress;
            if (prog) {
              if (typeof prog.pct === 'number') {
                document.getElementById('overallFill').style.width = prog.pct + '%';
                document.getElementById('overallPct').textContent = Math.round(prog.pct) + '%';
                let label;
                if (prog.targets_total > 1) {
                  label = `target ${prog.targets_done}/${prog.targets_total}`
                    + (prog.current_target ? ` · ${prog.current_target.replace(/^https?:\/\//, '')}` : '');
                } else if (prog.planned) {
                  label = `technique ${prog.seq}/${prog.planned}`;
                } else {
                  label = 'probing…';
                }
                document.getElementById('overallEta').textContent = label;
              }
              PHASE_ORDER.forEach((ph, pi) => {
                const backendName = Object.keys(PHASE_CARD).find(k => PHASE_CARD[k] === pi);
                const data = prog.phases && prog.phases[backendName];
                const fill = document.getElementById(`phf-${pi}`);
                if (!fill || !data) return;
                const total = Math.max(ph.armed.length, 1);
                fill.style.width = Math.min(100, Math.round(data.done / total * 100)) + '%';
                const card = document.getElementById(`phc-${pi}`);
                if (card) card.querySelector('.st').textContent =
                  `${Math.min(data.done, total)}/${total}${data.errors ? ' · ' + data.errors + ' err' : ''}`;
              });
              (prog.recent_events || []).forEach(ev => {
                if (ev.n <= lastProgN) return;
                lastProgN = ev.n;
                if (ev.event === 'target_start') {
                  log('m-info', '▸', `── target ${ev.index + 1}/${ev.total}: ${ev.target} (${ev.planned} techniques)`);
                } else if (ev.event === 'check') {
                  if (ev.status === 'skipped_origin') return;  // same-origin repeat — noise
                  const mark = ev.status === 'error' ? '✕' : '✓';
                  log(ev.status === 'error' ? 'm-hit' : 'm-run', mark,
                    `[${ev.phase}] ${ev.check}${ev.status === 'error' ? ' — error' : ''}`);
                } else if (ev.event === 'target_done') {
                  log('m-ok', '✓', `target ${ev.done}/${ev.total} complete — ${ev.target}`);
                }
              });
            }
            if (j.status === 'running') { timers.push(setTimeout(poll, 2000)); return; }

            running = false;
            clearInterval(elapsedTimer);
            document.getElementById('abortBtn').style.display = 'none';

            if (j.status === 'finished') {
              log('m-ok', '✓', 'scan job finished — pulling verdicts from the run store');
              // prefer the job's own run id (from progress events); latestRun
              // is the fallback for older dashboard builds
              const runId = j.run_id || (await API.latestRun()).run_id;
              const fs = await API.findingsOf(runId);
              let conf = 0, rej = 0, inc = 0;
              fs.forEach(f => {
                if (f.status === 'confirmed') conf++;
                else if (f.status === 'rejected') rej++;
                else inc++;
                if (f.status !== 'rejected') {
                  surfaceFinding({ id: f.id, status: f.status, sev: f.severity || 'none',
                                   check: f.check, t: f.rationale || f.check });
                }
              });
              bump('cConf', conf); bump('cRej', rej); bump('cInc', inc); bump('cDone', fs.length);
              document.getElementById('overallFill').style.width = '100%';
              document.getElementById('overallPct').textContent = '100%';
              document.getElementById('overallEta').textContent = 'complete';
              sealPhases(true);
              const banner = document.getElementById('doneBanner');
              document.getElementById('doneSub').textContent =
                `${conf} confirmed, ${rej} rejected, ${inc} inconclusive — live run ${runId} · reports written to ./data`;
              const repLabels = { html: 'HTML', json: 'JSON', md: 'Markdown', txt: 'TXT', pdf: 'PDF', sarif: 'SARIF' };
              const reps = Object.entries(j.reports || {}).filter(([, ok]) => ok);
              document.getElementById('reportRow').innerHTML = reps.length
                ? '<span class="rep-label">reports</span>'
                  + reps.map(([fmt]) =>
                      `<a class="sbtn rep-btn" href="/api/scan/${job.job_id}/report?format=${fmt}" target="_blank" rel="noopener">${repLabels[fmt] || fmt} ↗</a>`
                    ).join('')
                : '';
              banner.style.display = 'block';
              banner.scrollIntoView({ behavior: 'smooth', block: 'center' });
              log('m-ok', '✓', `domain closed — run ${runId} sealed`);
            } else {
              sealPhases(false);
              log('m-hit', '✕', `scan job ended: ${j.status} — see dashboard for the full log`);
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
      const done = status === 'finished' || status === 'exit_1';
      document.querySelectorAll('#phasesRow .ph-card').forEach(c => {
        c.classList.remove('running');
        if (done) c.classList.add('done');
        c.querySelector('.st').textContent = done ? 'complete' : status;
      });
    }

    async function deploySide(kind) {
      if (running) return;
      const isRepo = kind === 'repo';
      const isApk = kind === 'apk';
      const isDesktop = kind === 'desktop';
      const isDeep = kind === 'deep';
      const isRuntime = kind === 'runtime';
      const isIpa = kind === 'ipa';
      const isEmu = kind === 'emu';
      const isRev = kind === 'rev';
      const isMission = kind === 'mission';
      const input = (isRepo ? repoInput.value : isApk ? apkInput.value : isDesktop ? desktopInput.value : isDeep ? deepInput.value : isRuntime ? runtimeInput.value : isIpa ? ipaInput.value : isEmu ? emuInput.value : isRev ? revInput.value : isMission ? missionInput.value : gitInput.value).trim();
      if (!input) return;
      running = true;
      sideJobId = null;
      document.getElementById('config').style.display = 'none';
      document.getElementById('console').style.display = 'block';
      document.getElementById('conTarget').textContent = input;
      document.getElementById('abortBtn').style.display = '';
      document.getElementById('doneBanner').style.display = 'none';
      startTime = Date.now();
      elapsedTimer = setInterval(() => {
        document.getElementById('conElapsed').textContent = fmtTime(Date.now() - startTime);
      }, 1000);

      stageCards(isRepo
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
      log('m-info', '▸', `${isRepo ? 'repo-scan' : isApk ? 'apk-scan' : isDesktop ? 'desktop-scan' : isDeep ? 'deep-scan' : isRuntime ? 'runtime-scan' : isIpa ? 'ipa-scan' : isEmu ? 'emu-scan' : isRev ? 'rev-scan' : isMission ? 'mission' : 'git-scan'} deploying — ${input}`);

      try {
        const payload = isRepo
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
        const job = isRepo ? await API.launchRepoScan(payload)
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
            // exit 1 = findings present for both CLIs — a completed hunt, not a failure
            const okEnd = j.status === 'finished' || j.exit_code === 1;
            const runId = (tail.match(/Run ID:\s*(\S+)/) || [])[1];
            const findings = (tail.match(/Findings:\s*(\d+)/) || [])[1];
            const files = (tail.match(/Files Scanned:\s*(\d+)/) || [])[1];
            const commits = (tail.match(/Commits Scanned:\s*(\d+)/) || [])[1];
            const dexStrings = (tail.match(/DEX Strings:\s*(\d+)/) || [])[1];
            const corpusFiles = (tail.match(/Corpus Files:\s*(\d+)/) || [])[1];
            const functions = (tail.match(/Functions:\s*(\d+)/) || [])[1];
            const events = (tail.match(/Events:\s*(\d+)/) || [])[1];
            const bundleFiles = (tail.match(/Bundle Files:\s*(\d+)/) || [])[1];
            const recovered = (tail.match(/Recovered:\s*(\d+)/) || [])[1];
            bump('cDone', files || commits || dexStrings || corpusFiles || functions || events || bundleFiles || recovered || 0);
            bump('cInc', findings || 0);
            document.getElementById('overallFill').style.width = '100%';
            document.getElementById('overallPct').textContent = '100%';
            document.getElementById('overallEta').textContent = okEnd ? 'complete' : j.status;
            const banner = document.getElementById('doneBanner');
            document.getElementById('doneSub').textContent = okEnd
              ? `${j.weapon} sealed — ${findings || 0} finding(s)${runId ? ` · run ${runId}` : ''}. Reports in ./data · log ${j.log_file}`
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
      badge.innerHTML = API.live
        ? '<span style="color:#39d98a">●</span> live — dashboard connected · deploy runs a REAL scan'
        : '<span style="color:#e8b23a">○</span> demo simulation — backend offline (challenger dashboard --port 8000)';
    };
    on(document, 'itadori:data', paintBadge);
    API.ready.then(paintBadge);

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
      </nav>

      <div className="page z">
        <div className="kicker"><span className="kj">展開</span>domain deployment console</div>
        <h1>Pick the weapon.<br />Point the vessel.</h1>
        <p className="sub">Ten blades, one console: live URL domain scans, repository SAST, git-history secret hunts, Android APK teardown, iOS IPA analysis, desktop binary analysis, control-flow depth analysis, runtime evidence, sandboxed CPU emulation, and binary reverse engineering. Give it a target you are authorized to test and deploy. URL scans fire under the binding vow — scoped, rate-limited by the limits you set, audit-logged, and hard-stopped at exploitation confirmation.</p>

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
                <span className="w-desc">Run a program under instrumentation and watch what it actually does — live network calls and crypto usage as confirmed evidence, not candidates.</span>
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
                <select id="concurrencySelect">
                  <option value="1">1 target</option>
                  <option value="2">2 targets</option>
                  <option value="4">4 targets</option>
                  <option value="8" selected>8 targets</option>
                  <option value="16">16 targets</option>
                  <option value="32">32 targets</option>
                </select>
              </label>
              <label className="limit-field">
                <span>rate limit</span>
                <select id="rateSelect">
                  <option value="1">1 req/s</option>
                  <option value="2">2 req/s</option>
                  <option value="4">4 req/s</option>
                  <option value="8" selected>8 req/s</option>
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

          <div className="panel" id="repoPanel" style={{ display: 'none' }}>
            <div className="p-label"><span className="kj">碁</span>Repository target</div>
            <div className="url-row">
              <div className="url-wrap wide">
                <input id="repoInput" className="plain-input" placeholder="https://github.com/owner/repo  or  D:\path\to\repo" autoComplete="off" spellCheck="false" />
              </div>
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
                <input id="gitInput" className="plain-input" placeholder="D:\path\to\repo (must contain .git)" autoComplete="off" spellCheck="false" />
              </div>
            </div>
            <div className="url-err" id="gitErr"></div>
            <div className="limit-row">
              <label className="limit-field">
                <span>history depth</span>
                <select id="gitDepthSelect">
                  <option value="50">50 commits</option>
                  <option value="200" selected>200 commits</option>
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
                <select id="runtimeDurationSelect">
                  <option value="10">10 seconds</option>
                  <option value="20" selected>20 seconds</option>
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
            <div className="url-err" id="emuErr"></div>
            <div className="limit-row">
              <label className="limit-field">
                <span>emulate for</span>
                <select id="emuTimeoutSelect">
                  <option value="10">10 seconds</option>
                  <option value="30" selected>30 seconds</option>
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
            <div className="url-err" id="revErr"></div>
            <div className="limit-row">
              <label className="limit-field">
                <span>decompile up to</span>
                <select id="revFuncSelect">
                  <option value="4">4 functions</option>
                  <option value="12" selected>12 functions</option>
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
              <Link className="sbtn primary" to="/report">Open the report ↗</Link>
              <a className="sbtn" href="#" onClick={(e) => { e.preventDefault(); window.resetAll && window.resetAll(); }}>↻ New hunt</a>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
