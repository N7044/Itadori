import { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { RUN, PHASES, FEATURES, FINDINGS, CHAIN, SCAN_LOG } from '../data.js';
import API from '../api.js';
import '../styles/auth.css';

export default function Dashboard() {
  const navigate = useNavigate();
  const [sessionUser, setSessionUser] = useState(API.user);
  const [authReq, setAuthReq] = useState(!!API.capabilities?.auth_required);
  const [adminOverview, setAdminOverview] = useState(null);
  useEffect(() => {
    const cleanups = [];
    const on = (t, e, f, o) => { t.addEventListener(e, f, o); cleanups.push(() => t.removeEventListener(e, f, o)); };
    const raf = (fn) => {
      let id, dead = false;
      const step = () => { if (dead) return; fn(); id = requestAnimationFrame(step); };
      id = requestAnimationFrame(step);
      cleanups.push(() => { dead = true; cancelAnimationFrame(id); });
    };
    const timeout = (fn, ms) => { const id = setTimeout(fn, ms); cleanups.push(() => clearTimeout(id)); return id; };

    /* ---------------- character-split hero (gsap-style) ---------------- */
    (function buildHero() {
      const parts = [
        { text: "Proof,", cls: "" },
        { text: " not ", cls: "stroke" },
        { text: "guesses.", cls: "grad" },
      ];
      const h = document.getElementById('heroTitle');
      h.innerHTML = '';
      let delay = 0.1;
      parts.forEach(p => {
        const w = document.createElement('span');
        w.className = 'word' + (p.cls === 'grad' ? '' : ' ' + p.cls);
        if (p.cls === 'grad') {
          // Gradient text carries its own single span (background-clip:text
          // fails on per-char transformed children) — animate the word whole.
          const c = document.createElement('span');
          c.className = 'ch grad';
          c.textContent = p.text;
          c.style.animationDelay = delay.toFixed(2) + 's';
          delay += 0.035 * p.text.length;
          w.appendChild(c);
        } else {
          [...p.text].forEach(chr => {
            const c = document.createElement('span');
            c.className = 'ch';
            c.textContent = chr === ' ' ? ' ' : chr;
            c.style.animationDelay = delay.toFixed(2) + 's';
            delay += 0.035;
            w.appendChild(c);
          });
        }
        h.appendChild(w);
      });
    })();

    /* ---------------- cursed-energy ember field ---------------- */
    const cv = document.getElementById('net'), ctx = cv.getContext('2d');
    let W, H, nodes = [], mouse = { x: -9999, y: -9999 };
    function resize() { W = cv.width = innerWidth; H = cv.height = innerHeight; }
    resize(); on(window, 'resize', resize);
    on(window, 'mousemove', e => { mouse.x = e.clientX; mouse.y = e.clientY; });
    const N = innerWidth < 800 ? 45 : 80;
    for (let i = 0; i < N; i++) nodes.push({
      x: Math.random() * W, y: Math.random() * H,
      vx: (Math.random() - .5) * .3, vy: -Math.random() * .5 - .15,  // embers rise
      r: Math.random() * 2 + .6,
      red: Math.random() < .12   // a few black-flash embers
    });
    raf(() => {
      ctx.clearRect(0, 0, W, H);
      for (const n of nodes) {
        const dm = Math.hypot(n.x - mouse.x, n.y - mouse.y);
        if (dm < 110) { n.x += (n.x - mouse.x) / dm * .7; n.y += (n.y - mouse.y) / dm * .7; }
        n.x += n.vx; n.y += n.vy;
        if (n.y < -10) { n.y = H + 10; n.x = Math.random() * W; }
        if (n.x < 0 || n.x > W) n.vx *= -1;
        ctx.beginPath(); ctx.arc(n.x, n.y, n.r, 0, 7);
        ctx.fillStyle = n.red ? 'rgba(255,49,49,.75)' : 'rgba(124,92,255,.65)';
        ctx.shadowColor = n.red ? '#ff3131' : '#7c5cff';
        ctx.shadowBlur = 8;
        ctx.fill();
        ctx.shadowBlur = 0;
      }
      // connective cursed threads
      for (let i = 0; i < N; i++) for (let j = i + 1; j < N; j++) {
        const a = nodes[i], b = nodes[j], d = Math.hypot(a.x - b.x, a.y - b.y);
        if (d < 120) {
          ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y);
          ctx.strokeStyle = `rgba(124,92,255,${(1 - d / 120) * .13})`; ctx.stroke();
        }
      }
    });

    /* ---------------- combat FX engine: sparks, sword slashes, katana trail, shake ---------------- */
    const sc = document.getElementById('sparks'), sctx = sc.getContext('2d');
    let sparks = [], slashes = [], trail = [];
    function resizeSparks() { sc.width = innerWidth; sc.height = innerHeight; }
    resizeSparks(); on(window, 'resize', resizeSparks);

    function shake(size) {
      const cls = size === 'lg' ? 'shake-lg' : 'shake-sm';
      document.body.classList.remove('shake-sm', 'shake-lg');
      void document.body.offsetWidth;
      document.body.classList.add(cls);
      setTimeout(() => document.body.classList.remove(cls), size === 'lg' ? 470 : 300);
    }

    function flashText(str, x, y, size) {
      const el = document.createElement('div');
      el.className = 'flash-text';
      el.textContent = str;
      el.style.left = x + 'px'; el.style.top = y + 'px';
      el.style.fontSize = (size || 46) + 'px';
      document.body.appendChild(el);
      setTimeout(() => el.remove(), 850);
    }

    /* sword slash: a bright tapered streak cutting across a point */
    function slashAt(x, y, angDeg, len) {
      slashes.push({ x, y, ang: (angDeg ?? (-25 - Math.random() * 20)) * Math.PI / 180, len: len || 380, life: 1 });
      for (let i = 0; i < 14; i++) {
        const a = slashes[slashes.length - 1].ang + (Math.random() - .5) * .9;
        const sp = Math.random() * 8 + 3;
        sparks.push({ x, y, vx: Math.cos(a) * sp, vy: Math.sin(a) * sp, life: 1, decay: Math.random() * .04 + .02, red: Math.random() < .8, w: Math.random() * 2 + .5 });
      }
    }

    /* black flash: impact burst + slash + shake */
    function flashBurst(e, big) {
      const x = e.clientX ?? innerWidth / 2, y = e.clientY ?? innerHeight / 2;
      for (let i = 0; i < (big ? 90 : 55); i++) {
        const a = Math.random() * Math.PI * 2, sp = Math.random() * (big ? 12 : 8) + 2;
        sparks.push({ x, y, vx: Math.cos(a) * sp, vy: Math.sin(a) * sp,
          life: 1, decay: Math.random() * .03 + .015,
          red: Math.random() < .7, w: Math.random() * 2.5 + .5 });
      }
      for (let i = 0; i < (big ? 10 : 6); i++) {
        slashes.push({ x, y, ang: Math.random() * Math.PI * 2, len: Math.random() * (big ? 220 : 140) + 60, life: .9 });
      }
      shake(big ? 'lg' : 'sm');
    }

    /* katana cursor trail on fast moves */
    let lastMX = -1, lastMY = -1;
    on(window, 'mousemove', e => {
      if (lastMX >= 0) {
        const dx = e.clientX - lastMX, dy = e.clientY - lastMY;
        const speed = Math.hypot(dx, dy);
        if (speed > 22) trail.push({ x1: lastMX, y1: lastMY, x2: e.clientX, y2: e.clientY, life: 1, w: Math.min(4, speed / 14) });
      }
      lastMX = e.clientX; lastMY = e.clientY;
    }, { passive: true });

    raf(() => {
      sctx.clearRect(0, 0, sc.width, sc.height);
      // katana trail
      trail = trail.filter(t => t.life > 0);
      for (const t of trail) {
        t.life -= .07;
        sctx.beginPath(); sctx.moveTo(t.x1, t.y1); sctx.lineTo(t.x2, t.y2);
        sctx.strokeStyle = `rgba(255,49,49,${t.life * .55})`;
        sctx.lineWidth = t.w; sctx.lineCap = 'round';
        sctx.shadowColor = '#ff3131'; sctx.shadowBlur = 10;
        sctx.stroke(); sctx.shadowBlur = 0;
      }
      // sword slashes
      slashes = slashes.filter(s => s.life > 0);
      for (const s of slashes) {
        s.life -= .05;
        const grown = (1 - s.life) * s.len;
        const x2 = s.x + Math.cos(s.ang) * grown, y2 = s.y + Math.sin(s.ang) * grown;
        const grad = sctx.createLinearGradient(s.x, s.y, x2, y2);
        grad.addColorStop(0, `rgba(255,255,255,0)`);
        grad.addColorStop(.6, `rgba(255,255,255,${s.life * .9})`);
        grad.addColorStop(1, `rgba(255,49,49,${s.life})`);
        sctx.beginPath(); sctx.moveTo(s.x, s.y); sctx.lineTo(x2, y2);
        sctx.strokeStyle = grad; sctx.lineWidth = 2.5; sctx.lineCap = 'round';
        sctx.shadowColor = '#ff3131'; sctx.shadowBlur = 16;
        sctx.stroke(); sctx.shadowBlur = 0;
      }
      // sparks / embers of the flash
      sparks = sparks.filter(s => s.life > 0);
      for (const s of sparks) {
        if (s.bolt) continue;
        s.life -= s.decay || .03;
        s.x += s.vx; s.y += s.vy; s.vy += .12; s.vx *= .985;
        sctx.beginPath(); sctx.arc(s.x, s.y, s.w, 0, 7);
        sctx.fillStyle = s.red ? `rgba(255,49,49,${s.life})` : `rgba(20,10,10,${s.life})`;
        sctx.fill();
      }
    });

    /* ---------------- fight scene: Itadori vs the Curse ---------------- */
    const fc = document.getElementById('fight');
    const fctx = fc.getContext('2d');
    let FW = 0, FH = 0, DPR = Math.min(2, devicePixelRatio || 1);
    function resizeFight() {
      FW = fc.width = fc.clientWidth * DPR;
      FH = fc.height = fc.clientHeight * DPR;
    }
    resizeFight(); on(window, 'resize', resizeFight);

    function makeFighter(x, opts) {
      return Object.assign({
        x, lean: 0, crouch: 0, rot: 0, armF: .9, armB: 1.7, legF: .35, legB: -.35,
        facing: 1, alpha: 1, hp: 100, trail: [], t: {}
      }, opts);
    }
    let itadori, curse, beat, beatT, dust, fSlashes, comboN, comboShow;

    function resetFight() {
      itadori = makeFighter(FW * .26, { aura: '#7c5cff', color: '#0b0716', s: DPR, name: 'ITADORI' });
      curse = makeFighter(FW * .76, { aura: '#ff3131', color: '#160606', s: DPR * 1.28, name: 'CURSE' });
      curse.facing = -1;
      beat = 0; beatT = 0; dust = []; fSlashes = []; comboN = 0; comboShow = 0;
    }
    resetFight(); on(window, 'resize', resetFight);

    function fightImpact(x, y, big) {
      comboN++; comboShow = 70;
      curse.hp = Math.max(0, curse.hp - (big ? 50 : 8));
      for (let i = 0; i < (big ? 40 : 16); i++) {
        const a = Math.random() * Math.PI * 2, sp = Math.random() * (big ? 10 : 5) + 1;
        dust.push({ x, y, vx: Math.cos(a) * sp, vy: Math.sin(a) * sp - 2, life: 1, decay: Math.random() * .05 + .02, red: true, r: Math.random() * 3 + 1 });
      }
      fSlashes.push({ x, y, ang: -0.5 - Math.random() * .8, len: (big ? 260 : 130) * DPR, life: 1 });
      shake(big ? 'lg' : 'sm');
      if (big) {
        fc.classList.add('zooming');
        setTimeout(() => fc.classList.remove('zooming'), 700);
        const r = fc.getBoundingClientRect();
        flashText('黒閃', r.left + x / DPR - 60, r.top + y / DPR - 90, 64);
      }
    }

    /* limb: 2-segment, angles relative to facing */
    function limb(x, y, a1, l1, a2rel, l2, facing) {
      const A1 = facing === 1 ? a1 : Math.PI - a1;
      const x1 = x + Math.cos(A1) * l1, y1 = y + Math.sin(A1) * l1;
      const A2 = A1 + a2rel * facing;
      const x2 = x1 + Math.cos(A2) * l2, y2 = y1 + Math.sin(A2) * l2;
      fctx.beginPath(); fctx.moveTo(x, y); fctx.lineTo(x1, y1); fctx.lineTo(x2, y2); fctx.stroke();
      return [x2, y2];
    }

    function drawFighter(f, t) {
      const s = f.s, gy = FH * .84;
      const crouchY = f.crouch * 26 * s;
      const hipX = f.x, hipY = gy - 46 * s + crouchY;
      const shoX = f.x + f.lean * 26 * s, shoY = gy - 96 * s + crouchY;
      fctx.save();
      fctx.translate(f.x, 0);
      if (f.rot) fctx.rotate(f.rot * f.facing * .02);
      fctx.translate(-f.x, 0);
      fctx.strokeStyle = f.color;
      fctx.fillStyle = f.color;
      fctx.lineWidth = 5 * s;
      fctx.lineCap = 'round';
      fctx.lineJoin = 'round';
      fctx.globalAlpha = f.alpha;
      fctx.shadowColor = f.aura;
      fctx.shadowBlur = 16;
      // spine
      fctx.beginPath(); fctx.moveTo(hipX, hipY); fctx.lineTo(shoX, shoY); fctx.stroke();
      // head + glowing eyes
      const headX = shoX + f.lean * 8 * s, headY = shoY - 17 * s;
      fctx.beginPath(); fctx.arc(headX, headY, 13 * s, 0, 7); fctx.fill();
      fctx.shadowBlur = 8;
      fctx.fillStyle = f.aura;
      fctx.beginPath(); fctx.arc(headX + f.facing * 6 * s, headY - 2 * s, 2.2 * s, 0, 7); fctx.fill();
      fctx.fillStyle = f.color;
      fctx.shadowBlur = 16;
      // arms (front = punching arm)
      const handF = limb(shoX, shoY + 4 * s, f.armF, 26 * s, -.5, 24 * s, f.facing);
      limb(shoX, shoY + 4 * s, f.armB, 24 * s, -.9, 22 * s, f.facing);
      // legs
      limb(hipX, hipY, f.legF, 24 * s, .25, 24 * s, f.facing);
      limb(hipX, hipY, f.legB, 24 * s, .25, 24 * s, f.facing);
      fctx.restore();
      // motion trail snapshot
      f.trail.push({ hipX, hipY, shoX, shoY, headX, headY, handF });
      if (f.trail.length > 5) f.trail.shift();
      fctx.shadowBlur = 0;
      fctx.globalAlpha = 1;
      // aura trail
      for (let i = 0; i < f.trail.length - 1; i++) {
        const a = f.trail[i], b = f.trail[i + 1];
        fctx.beginPath(); fctx.moveTo(a.shoX, a.shoY); fctx.lineTo(b.shoX, b.shoY);
        fctx.strokeStyle = `rgba(${f.aura === '#7c5cff' ? '124,92,255' : '255,49,49'},${(i / f.trail.length) * .3})`;
        fctx.lineWidth = 8 * s;
        fctx.stroke();
      }
      return handF;
    }

    const FIGHT_SCRIPT = [
      { name: 'approach', dur: 150 },   // curse stalks forward
      { name: 'windup', dur: 26 },      // curse raises its arm
      { name: 'counter', dur: 14 },     // itadori dodges in
      { name: 'punch1', dur: 12 },
      { name: 'punch2', dur: 12 },
      { name: 'blackflash', dur: 40 },  // the finisher
      { name: 'down', dur: 80 },        // curse on the ground
      { name: 'rise', dur: 50 },        // curse gets up
      { name: 'retaliate', dur: 24 },   // curse swings back — blocked
      { name: 'reset', dur: 60 },       // both walk back
    ];

    function fightStep() {
      const cur = FIGHT_SCRIPT[beat];
      const p = beatT / cur.dur; // 0..1 within beat
      const walk = Math.sin(beatT * .35);

      // default idle pose TARGETS (lerped below for smoothness)
      for (const [f, phase] of [[itadori, 0], [curse, Math.PI]]) {
        f.t = {
          lean: Math.sin(beatT * .06 + phase) * .06,
          crouch: Math.abs(Math.sin(beatT * .06 + phase)) * .12,
          armF: .9 + Math.sin(beatT * .06 + phase) * .1,
          armB: 1.7, legF: .35, legB: -.35,
        };
      }

      switch (cur.name) {
        case 'approach':
          curse.x -= 1.1 * DPR;
          curse.t.legF = .35 + walk * .5; curse.t.legB = -.35 - walk * .5;
          curse.t.armF = .9 + walk * .2;
          if (beatT % 16 === 0) dust.push({ x: curse.x + 8 * DPR, y: FH * .84 - 2, vx: .8, vy: -1.2, life: .6, decay: .05, red: false, r: 2 * DPR });
          break;
        case 'windup':
          curse.t.armF = -2.4 + Math.sin(beatT * .5) * .1;  // arm pulled way back
          curse.t.lean = -.28;
          break;
        case 'counter':
          itadori.x += (curse.x - 130 * DPR - itadori.x) * .35;
          itadori.t.armF = .5; itadori.t.lean = .3;
          curse.t.armF = -2.2;
          break;
        case 'punch1': case 'punch2': {
          const n = cur.name === 'punch1' ? 0 : 1;
          itadori.t.armF = p < .5 ? -1.8 : .1;              // snap punch
          itadori.t.lean = p < .5 ? -.15 : .4;
          if (beatT === 6) {
            const [hx, hy] = [itadori.x + itadori.facing * 55 * itadori.s, FH * .84 - 78 * itadori.s];
            fightImpact(hx, hy, false);
            curse.t.lean = -.4; curse.x += 10 * DPR;
          }
          if (n === 1) { itadori.t.armF = p < .5 ? -1.6 : .2; }
          break;
        }
        case 'blackflash':
          itadori.t.armF = p < .35 ? -2.0 : .05;
          itadori.t.lean = p < .35 ? -.2 : .5;
          if (beatT === 14) {
            const [hx, hy] = [itadori.x + itadori.facing * 60 * itadori.s, FH * .84 - 80 * itadori.s];
            fightImpact(hx, hy, true);
            curse.x += 90 * DPR; curse.t.lean = -.6; curse.rot = 1;
          }
          if (beatT > 14) { curse.rot = Math.min(3, curse.rot + .12); curse.t.crouch = 1; curse.alpha = Math.max(.35, curse.alpha - .01); }
          break;
        case 'down':
          curse.rot = 3; curse.t.crouch = 1.4; curse.t.lean = -.2;
          itadori.t.armF = .7; // guard down, breathing
          break;
        case 'rise':
          curse.rot = Math.max(0, 3 - p * 3);
          curse.t.crouch = 1.4 - p * 1.2;
          curse.alpha = Math.min(1, curse.alpha + .02);
          if (p > .9) curse.hp = 100;
          break;
        case 'retaliate':
          // the curse swings back; Itadori blocks with a guard pose + spark
          curse.t.armF = p < .45 ? -2.2 : .15;
          curse.t.lean = p < .45 ? -.25 : .38;
          itadori.t.armF = -.7; itadori.t.armB = -1.1; itadori.t.crouch = .55; itadori.t.lean = -.1;
          if (beatT === 11) {
            const [hx, hy] = [itadori.x + itadori.facing * 34 * itadori.s, FH * .84 - 84 * itadori.s];
            for (let i = 0; i < 10; i++) {
              const a = -Math.PI / 2 + (Math.random() - .5) * 1.4;
              dust.push({ x: hx, y: hy, vx: Math.cos(a) * 4, vy: Math.sin(a) * 4, life: .8, decay: .06, red: false, r: 2 * DPR });
            }
            fSlashes.push({ x: hx - 20 * DPR, y: hy, ang: .5, len: 90 * DPR, life: 1 });
            shake('sm');
          }
          break;
        case 'reset':
          curse.x += (FW * .76 - curse.x) * .06;
          itadori.x += (FW * .26 - itadori.x) * .06;
          curse.t.legF = .35 + walk * .4; curse.t.legB = -.35 - walk * .4;
          itadori.t.legF = .35 - walk * .4; itadori.t.legB = -.35 + walk * .4;
          if (beatT === 0) comboN = 0;
          break;
      }

      // smooth toward targets — snappier during impact beats
      const snap = (cur.name.startsWith('punch') || cur.name === 'blackflash' || cur.name === 'retaliate') ? .5 : .16;
      for (const f of [itadori, curse]) {
        for (const k of ['lean', 'crouch', 'armF', 'armB', 'legF', 'legB']) {
          f[k] += (f.t[k] - f[k]) * snap;
        }
      }

      beatT++;
      if (beatT >= cur.dur) { beatT = 0; beat = (beat + 1) % FIGHT_SCRIPT.length; }
    }

    raf(() => {
      if (fc.clientWidth) {  // hidden on mobile
        fctx.clearRect(0, 0, FW, FH);
        // ground
        fctx.beginPath(); fctx.moveTo(0, FH * .84); fctx.lineTo(FW, FH * .84);
        fctx.strokeStyle = 'rgba(124,92,255,.2)'; fctx.lineWidth = 1.5; fctx.stroke();
        fightStep();
        // dodge speed-lines behind Itadori during the counter
        if (FIGHT_SCRIPT[beat].name === 'counter') {
          for (let i = 0; i < 6; i++) {
            fctx.beginPath();
            fctx.moveTo(itadori.x - (20 + i * 14) * DPR, FH * .84 - (40 + i * 14) * DPR);
            fctx.lineTo(itadori.x - (70 + i * 14) * DPR, FH * .84 - (40 + i * 14) * DPR);
            fctx.strokeStyle = `rgba(124,92,255,${.5 - i * .07})`;
            fctx.lineWidth = 2 * DPR;
            fctx.stroke();
          }
        }
        drawFighter(curse, beatT);
        drawFighter(itadori, beatT);
        // HP bars
        for (const f of [itadori, curse]) {
          const bw = 90 * DPR, bx = f.x - bw / 2, by = FH * .84 - 150 * f.s;
          fctx.fillStyle = 'rgba(255,255,255,.08)';
          fctx.fillRect(bx, by, bw, 5 * DPR);
          const grad = fctx.createLinearGradient(bx, 0, bx + bw, 0);
          grad.addColorStop(0, f.aura); grad.addColorStop(1, f.aura);
          fctx.fillStyle = grad;
          fctx.shadowColor = f.aura; fctx.shadowBlur = 6;
          fctx.fillRect(bx, by, bw * (f.hp / 100), 5 * DPR);
          fctx.shadowBlur = 0;
          fctx.font = `${8.5 * DPR}px JetBrains Mono, monospace`;
          fctx.fillStyle = 'rgba(255,255,255,.4)';
          fctx.textAlign = 'center';
          fctx.fillText(f.name, f.x, by - 5 * DPR);
        }
        // combo counter
        if (comboShow > 0 && comboN > 0) {
          comboShow--;
          fctx.font = `800 ${16 * DPR}px Shippori Mincho, serif`;
          fctx.textAlign = 'center';
          fctx.fillStyle = `rgba(255,49,49,${Math.min(1, comboShow / 30)})`;
          fctx.shadowColor = '#ff3131'; fctx.shadowBlur = 14;
          fctx.fillText(`${comboN} HIT${comboN > 1 ? 'S' : ''}${comboN >= 3 ? '・黒閃' : ''}`, itadori.x + 40 * DPR, FH * .84 - 150 * DPR - (70 - comboShow) * .4);
          fctx.shadowBlur = 0;
        }
        // fight slashes
        fSlashes = fSlashes.filter(s => s.life > 0);
        for (const s of fSlashes) {
          s.life -= .06;
          const grown = (1 - s.life) * s.len;
          fctx.beginPath(); fctx.moveTo(s.x, s.y);
          fctx.lineTo(s.x + Math.cos(s.ang) * grown, s.y + Math.sin(s.ang) * grown);
          fctx.strokeStyle = `rgba(255,255,255,${s.life * .8})`;
          fctx.lineWidth = 2.5 * DPR; fctx.shadowColor = '#ff3131'; fctx.shadowBlur = 18;
          fctx.stroke(); fctx.shadowBlur = 0;
        }
        // dust
        for (const d of dust) {
          d.life -= d.decay; d.x += d.vx; d.y += d.vy; d.vy += .25 * DPR;
          fctx.beginPath(); fctx.arc(d.x, d.y, d.r, 0, 7);
          fctx.fillStyle = d.red ? `rgba(255,49,49,${d.life})` : `rgba(160,150,190,${d.life * .7})`;
          fctx.fill();
        }
        dust = dust.filter(d => d.life > 0);
      }
    });

    /* ---------------- scroll progress + nav spy ---------------- */
    const sections = ['terminal', 'runs', 'chain', 'features', 'proof', 'story'];
    on(window, 'scroll', () => {
      const h = document.documentElement;
      document.getElementById('progress').style.width =
        (h.scrollTop / (h.scrollHeight - h.clientHeight) * 100) + '%';
      let current = null;
      for (const id of sections) {
        const el = document.getElementById(id);
        if (el && el.getBoundingClientRect().top < innerHeight * .4) current = id;
      }
      document.querySelectorAll('nav a[href^="#"]').forEach(a =>
        a.classList.toggle('spy', a.getAttribute('href') === '#' + current));
    }, { passive: true });

    /* ---------------- reveal + counters + magnetic ---------------- */
    const rio = new IntersectionObserver(es => es.forEach(e => {
      if (e.isIntersecting) { e.target.classList.add('show'); rio.unobserve(e.target); }
    }), { threshold: .12 });
    cleanups.push(() => rio.disconnect());
    document.querySelectorAll('.rv').forEach(el => rio.observe(el));
    const cio = new IntersectionObserver(es => es.forEach(e => {
      if (!e.isIntersecting) return;
      const el = e.target, target = +el.dataset.count; let cur = 0;
      const iv = setInterval(() => { cur += Math.max(1, target / 50 | 0); if (cur >= target) { cur = target; clearInterval(iv); } el.textContent = cur; }, 20);
      cleanups.push(() => clearInterval(iv));
      cio.unobserve(el);
    }), { threshold: .5 });
    cleanups.push(() => cio.disconnect());
    document.querySelectorAll('[data-count]').forEach(el => cio.observe(el));
    document.querySelectorAll('.magnetic').forEach(btn => {
      const mm = e => {
        const r = btn.getBoundingClientRect();
        btn.style.transform = `translate(${(e.clientX - r.left - r.width / 2) * .18}px, ${(e.clientY - r.top - r.height / 2) * .28}px)`;
      };
      const ml = () => btn.style.transform = '';
      on(btn, 'mousemove', mm);
      on(btn, 'mouseleave', ml);
    });

    /* ---------------- terminal ---------------- */
    const termBody = document.getElementById('termBody');
    termBody.innerHTML = '';
    let termTimer = null;
    function playTerminal(restart) {
      if (restart) { clearTimeout(termTimer); termBody.innerHTML = ''; }
      let i = termBody.querySelectorAll('.tl').length;
      (function next() {
        if (i >= SCAN_LOG.length) {
          const c = document.createElement('div');
          c.innerHTML = '<span class="mk" style="color:var(--cursed2)">$</span> <span class="caret"></span>';
          termBody.appendChild(c);
          return;
        }
        const [mk, text] = SCAN_LOG[i++];
        const div = document.createElement('div');
        div.className = `tl mk-${mk}`;
        div.innerHTML = `<span class="mk">${mk}</span>${text}`;
        termBody.appendChild(div);
        requestAnimationFrame(() => div.classList.add('on'));
        termTimer = timeout(next, mk === '$' ? 700 : (mk === '!' ? 520 : 300));
      })();
    }
    window.playTerminal = playTerminal;
    cleanups.push(() => { clearTimeout(termTimer); delete window.playTerminal; });
    const tio = new IntersectionObserver(es => es.forEach(e => {
      if (e.isIntersecting) { playTerminal(); tio.unobserve(e.target); }
    }), { threshold: .3 });
    cleanups.push(() => tio.disconnect());
    tio.observe(document.querySelector('.term'));

    /* ---------------- verdict ring ---------------- */
    const CIRC = 2 * Math.PI * 140;
    function drawDonut() {
      const conf = RUN.stats.confirmed, lurk = RUN.stats.inconclusive, exo = RUN.stats.rejected;
      const total = conf + lurk + exo || 1;
      const parts = [['segC', conf / total, 0], ['segI', lurk / total, conf / total], ['segR', exo / total, (conf + lurk) / total]];
      for (const [id, frac, off] of parts) {
        const el = document.getElementById(id);
        el.style.strokeDasharray = `${frac * CIRC - 4} ${CIRC}`;
        el.style.strokeDashoffset = -off * CIRC;
      }
    }
    const dio = new IntersectionObserver(es => es.forEach(e => {
      if (e.isIntersecting) { drawDonut(); dio.unobserve(e.target); }
    }), { threshold: .4 });
    cleanups.push(() => dio.disconnect());
    dio.observe(document.querySelector('.donut-wrap'));

    /* ---------------- domain journey ---------------- */
    const PHASE_META = [
      { kj: "偵" }, { kj: "具" }, { kj: "届" }, { kj: "証" }, { kj: "禁" }, { kj: "禁" },
    ];
    const journey = document.getElementById('journey');
    const jdetail = document.getElementById('jdetail');
    journey.innerHTML = '';
    PHASES.forEach((ph, idx) => {
      const el = document.createElement('div');
      el.className = 'jnode' + (ph.stopped ? ' stopped' : '');
      el.innerHTML = `<div class="jdot">${PHASE_META[idx].kj}</div>
        <div class="jname">${ph.name}</div>
        <div class="jmeta">${ph.stopped ? 'binding vow' : (ph.count ? ph.count + ' techniques' : 'internal')}</div>`;
      el.onclick = () => {
        document.querySelectorAll('.jnode').forEach(x => x.classList.remove('active'));
        el.classList.add('active');
        jdetail.style.opacity = 0;
        setTimeout(() => {
          jdetail.innerHTML = `<h3><span style="font-family:var(--jp);color:var(--cursed);margin-right:10px">${PHASE_META[idx].kj}</span>${ph.name}</h3><p>${ph.blurb}</p>` +
            (ph.checks.length ? `<div class="jchips">${ph.checks.map(c => `<span class="jchip">${c}</span>`).join('')}</div>` : '');
          jdetail.style.opacity = 1;
        }, 200);
      };
      journey.appendChild(el);
    });
    journey.children[0].click();

    /* ---------------- marquee ---------------- */
    const allChecks = [...PHASES[0].checks, ...PHASES[2].checks, ...PHASES[3].checks];
    function fillMq(id, items) {
      document.getElementById(id).innerHTML = [...items, ...items].map(c => `<span>${c}</span>`).join('');
    }
    fillMq('mq1', allChecks.slice(0, 23));
    fillMq('mq2', allChecks.slice(23));

    /* ---------------- techniques grid (tilt) ---------------- */
    const TAG_LABEL = { flagship: ['special', '特級 special grade'], new: ['new', '新 new'], wave: ['grade1', '1級 grade 1'] };
    const fgrid = document.getElementById('fgrid');
    fgrid.innerHTML = '';
    FEATURES.forEach(f => {
      const el = document.createElement('div');
      el.className = 'fcard rv';
      const [cls, label] = TAG_LABEL[f.tag] || TAG_LABEL.wave;
      el.innerHTML = `<span class="tag ${cls}">${label}</span>
        <span class="fic">${f.icon}</span><h3>${f.title}</h3><p>${f.text}</p>`;
      el.addEventListener('mousemove', e => {
        const r = el.getBoundingClientRect();
        const rx = ((e.clientY - r.top) / r.height - .5) * -8;
        const ry = ((e.clientX - r.left) / r.width - .5) * 8;
        el.style.transform = `perspective(700px) rotateX(${rx}deg) rotateY(${ry}deg) translateY(-4px)`;
      });
      el.addEventListener('mouseleave', () => el.style.transform = '');
      fgrid.appendChild(el);
      rio.observe(el);
    });

    /* ---------------- vs table ---------------- */
    const VS = [
      "Browser-verified DOM XSS (real Chromium execution)",
      "IAST gray-box agent (canary → sink, file + line)",
      "gRPC reflection probing (native HTTP/2 + protobuf)",
      "HTTP request smuggling (timing-differential)",
      "Race-condition testing (last-byte sync)",
      "Public OAST callback infrastructure",
      "Certificate-transparency subdomain enum",
      "Manifest SCA (requirements / lockfiles → live CVE)",
      "Web cache deception",
      "Password-reset poisoning",
      "Multi-account BOLA (A/B/anon proof)",
      "Cloud config + metadata SSRF",
      "LLM prompt-injection canaries",
      "Port scanning with service classification",
      "Attack-path chaining (kill-chain narratives)",
      "Regression diff → webhook alerting",
      "Fix re-verification command (46 checks)",
      "SARIF 2.1.0 output",
      "Issue-tracker export (finding → ticket)",
    ];
    const vsTable = document.getElementById('vsTable');
    vsTable.innerHTML = `<div class="vs-row head">
      <div class="vs-cell">Technique</div>
      <div class="vs-cell center itadori">虎杖 Itadori</div>
      <div class="vs-cell center sukuna">宿儺 Sukuna</div></div>` +
      VS.map(v => `<div class="vs-row"><div class="vs-cell">${v}</div>
        <div class="vs-cell center itadori"><span class="yes">✓</span></div>
        <div class="vs-cell center sukuna"><span class="no">✕</span></div></div>`).join('');

    /* ---------------- findings explorer + modal + black flash ---------------- */
    const cardsEl = document.getElementById('cards');
    const modalBg = document.getElementById('modalBg');
    const modal = document.getElementById('modal');
    const VERBAL = { confirmed: '黒閃 black flash', rejected: '祓 exorcised', inconclusive: '潜 lurking' };
    function renderCards(filter) {
      cardsEl.innerHTML = '';
      const rows = FINDINGS.filter(f => filter === 'all' || f.status === filter);
      if (!rows.length) { cardsEl.innerHTML = '<div class="empty">no curses in this bucket</div>'; return; }
      rows.forEach((f, i) => {
        const el = document.createElement('div');
        el.className = 'card rv';
        el.style.transitionDelay = (i * 40) + 'ms';
        el.innerHTML = `
          <span class="stamp ${f.status}"><span class="pulse"></span><span class="kj">${VERBAL[f.status]}</span></span>
          <h3>${f.t}</h3><p>${f.d}</p>
          <div class="foot"><span>${f.check}</span><span class="sev ${f.sev}">${f.sev === 'none' ? '—' : f.sev}</span></div>`;
        el.addEventListener('mousemove', e => {
          const r = el.getBoundingClientRect();
          el.style.setProperty('--mx', (e.clientX - r.left) + 'px');
          el.style.setProperty('--my', (e.clientY - r.top) + 'px');
        });
        el.onclick = e => { if (f.status === 'confirmed') flashBurst(e); openModal(f); };
        cardsEl.appendChild(el);
        rio.observe(el);
      });
    }
    function openModal(f) {
      modal.innerHTML = `
        <button class="mclose" onclick="closeModal()">✕</button>
        <span class="stamp ${f.status}"><span class="pulse"></span><span class="kj">${VERBAL[f.status]}</span></span>
        <h3>${f.t}</h3>
        <div class="md">${f.d}</div>
        <div class="mlabel">Verification predicate</div>
        <div class="pred">${f.pred}</div>
        <div class="mlabel">Evidence</div>
        <div class="ev">${f.ev}</div>
        ${f.chain ? `<div class="mlabel">Part of domain amplification</div><div class="pred" style="color:var(--flash);border-color:rgba(255,49,49,.35);background:rgba(255,49,49,.06)">⛓ ${f.chain}</div>` : ''}
        <div class="mactions">
          <button class="sbtn primary" onclick="note('Re-verifying ${f.id}… (re-exorcism)')">⟳ Re-verify</button>
          <button class="sbtn" onclick="note('Issue drafted for ${f.id} (dry-run)')">↗ Export issue</button>
          <button class="sbtn" onclick="location.href='${API.live && RUN.id ? '/report?run=' + encodeURIComponent(RUN.id) : '/report'}#${f.id}'">Read in report →</button>
        </div>`;
      modalBg.classList.add('open');
      document.body.style.overflow = 'hidden';
    }
    function closeModal() { modalBg.classList.remove('open'); document.body.style.overflow = ''; }
    window.closeModal = closeModal;
    cleanups.push(() => { delete window.closeModal; document.body.style.overflow = ''; });
    on(modalBg, 'click', e => { if (e.target === modalBg) closeModal(); });
    on(window, 'keydown', e => { if (e.key === 'Escape') { closeModal(); closePal(); } });
    document.querySelectorAll('.fchip').forEach(c => c.onclick = e => {
      document.querySelectorAll('.fchip').forEach(x => x.classList.remove('on'));
      c.classList.add('on');
      // sword slash wipes across the findings area on filter change
      const r = cardsEl.getBoundingClientRect();
      slashAt(r.left + r.width * .2, r.top + r.height * .5, -12, r.width * .9);
      renderCards(c.dataset.f);
    });
    renderCards('all');

    /* ---------------- chain stepper ---------------- */
    const STEP_KJ = ["壱", "弐", "参"];
    let step = 0;
    const stepBar = document.getElementById('stepBar');
    const stepCard = document.getElementById('stepCard');
    const chainVerdict = document.getElementById('chainVerdict');
    stepBar.innerHTML = '';
    CHAIN.steps.forEach(() => { const sb = document.createElement('div'); sb.className = 'sb'; sb.innerHTML = '<i></i>'; stepBar.appendChild(sb); });
    function showStep() {
      const s = CHAIN.steps[step];
      stepCard.style.opacity = 0;
      setTimeout(() => {
        stepCard.innerHTML = `<div class="step-num-bg">${STEP_KJ[step]}</div><h3>${s.h}</h3><p>${s.p}</p><div class="step-ref">${s.ref}</div>`;
        stepCard.style.transition = 'opacity .4s';
        stepCard.style.opacity = 1;
      }, 180);
      [...stepBar.children].forEach((sb, i) => sb.classList.toggle('done', i <= step));
      document.getElementById('prevBtn').disabled = step === 0;
      document.getElementById('nextBtn').textContent = step === CHAIN.steps.length - 1 ? 'Chain verdict ⛓' : 'Next step →';
      document.getElementById('stepCount').textContent = `step ${step + 1} / ${CHAIN.steps.length}`;
    }
    document.getElementById('prevBtn').onclick = () => { if (step > 0) { step--; chainVerdict.classList.remove('show'); showStep(); } };
    document.getElementById('nextBtn').onclick = e => {
      if (step < CHAIN.steps.length - 1) { step++; showStep(); }
      else {
        flashBurst(e, true);
        flashText('黒閃・連鎖', e.clientX - 80, e.clientY - 120, 40);
        chainVerdict.innerHTML = `<span class="kj">黒閃・連鎖</span>chain verdict — <b>${CHAIN.verdict}</b><br>combined severity: ${CHAIN.severity} · evidence trail: f-001 → f-014`;
        chainVerdict.classList.add('show');
      }
    };
    showStep();

    /* ---------------- ⌘K palette (21st.dev-style) ---------------- */
    const palBg = document.getElementById('palBg');
    const palInput = document.getElementById('palInput');
    const palList = document.getElementById('palList');
    const PAL_ITEMS = [
      ...sections.map(s => ({ t: { terminal: 'Live Run terminal', runs: 'Run history', chain: 'Domain Expansion journey', features: 'Cursed Techniques grid', proof: 'Findings explorer', story: 'Attack-chain stepper' }[s], s: 'section', go: () => location.hash = s })),
      { t: 'Editorial report page', s: 'page', go: () => location.href = '/report' },
      ...FEATURES.map(f => ({ t: f.title, s: 'technique', go: () => location.hash = 'features' })),
      ...FINDINGS.map(f => ({ t: f.t, s: f.status, go: () => { renderCards('all'); openModal(f); } })),
    ];
    let palSel = 0, palMatches = [];
    function openPal() {
      palBg.classList.add('open');
      palInput.value = '';
      renderPal('');
      setTimeout(() => palInput.focus(), 50);
      document.body.style.overflow = 'hidden';
    }
    function closePal() { palBg.classList.remove('open'); document.body.style.overflow = ''; }
    function renderPal(q) {
      const query = q.toLowerCase();
      palMatches = PAL_ITEMS.filter(i => i.t.toLowerCase().includes(query)).slice(0, 9);
      palSel = 0;
      palList.innerHTML = palMatches.map((i, idx) => `
        <div class="pal-item ${idx === palSel ? 'sel' : ''}" data-idx="${idx}">
          <span class="pi-ico">${i.s === 'section' ? '§' : i.s === 'page' ? '↗' : i.s === 'technique' ? '術' : '呪'}</span>
          <span class="pi-t">${i.t}</span><span class="pi-s">${i.s}</span>
        </div>`).join('') || '<div style="padding:20px;text-align:center;color:var(--muted);font-family:var(--mono);font-size:12px">no curses match</div>';
      palList.querySelectorAll('.pal-item').forEach(el => el.onclick = () => { palMatches[+el.dataset.idx].go(); closePal(); });
    }
    on(palInput, 'input', () => renderPal(palInput.value));
    on(palInput, 'keydown', e => {
      if (e.key === 'ArrowDown') { palSel = Math.min(palSel + 1, palMatches.length - 1); }
      else if (e.key === 'ArrowUp') { palSel = Math.max(palSel - 1, 0); }
      else if (e.key === 'Enter' && palMatches[palSel]) { palMatches[palSel].go(); closePal(); return; }
      else return;
      e.preventDefault();
      renderPal(palInput.value);
      palList.querySelectorAll('.pal-item').forEach((el, idx) => el.classList.toggle('sel', idx === palSel));
    });
    on(window, 'keydown', e => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); openPal(); }
    });
    on(palBg, 'click', e => { if (e.target === palBg) closePal(); });
    window.openPal = openPal;
    cleanups.push(() => { delete window.openPal; });

    /* ---------------- toast ---------------- */
    function note(msg) {
      const t = document.createElement('div');
      t.style.cssText = 'position:fixed;bottom:24px;right:24px;background:#0d0a16;border:1px solid var(--cursed);color:var(--fg);font-family:var(--mono);font-size:11px;padding:12px 18px;border-radius:10px;z-index:99;box-shadow:0 8px 30px rgba(0,0,0,.5)';
      t.textContent = msg;
      document.body.appendChild(t);
      setTimeout(() => { t.style.opacity = '0'; t.style.transition = 'opacity .4s'; setTimeout(() => t.remove(), 400); }, 2600);
    }
    window.note = note;
    cleanups.push(() => { delete window.note; });

    /* ---------------- live backend wiring (no design changes) ---------------- */
    const badge = document.createElement('div');
    badge.className = 'live-badge';
    badge.textContent = '… probing dashboard';
    document.body.appendChild(badge);
    cleanups.push(() => badge.remove());

    function paint() {
      const A = API;
      if (!A.live) {
        badge.innerHTML = '<span style="color:#e8b23a">○</span> demo dataset — backend offline (challenger dashboard --port 8000)';
        return;
      }
      badge.innerHTML = '<span style="color:#39d98a">●</span> live — ' + RUN.id + ' · ' + RUN.target.replace(/^https?:\/\//, '');

      // hero counters
      [['.hstat .n.red', RUN.stats.confirmed],
       ['.hstat .n.violet', RUN.stats.rejected],
       ['.hstat .n.cyan', RUN.stats.inconclusive]].forEach(([sel, v]) => {
        const el = document.querySelector(sel);
        if (el) { el.dataset.count = v; el.textContent = v; }
      });
      const donut = document.querySelector('.donut-center .big');
      if (donut) { donut.dataset.count = FINDINGS.length; donut.textContent = FINDINGS.length; }
      drawDonut();

      // filter chips
      const counts = { confirmed: 0, rejected: 0, inconclusive: 0 };
      FINDINGS.forEach(f => { if (counts[f.status] != null) counts[f.status]++; });
      const chipText = { all: 'All · ' + FINDINGS.length, confirmed: 'Black Flash · ' + counts.confirmed,
                         rejected: 'Exorcised · ' + counts.rejected, inconclusive: 'Lurking · ' + counts.inconclusive };
      document.querySelectorAll('.fchip').forEach(c => { chipText[c.dataset.f] && (c.textContent = chipText[c.dataset.f]); });

      const cur = document.querySelector('.fchip.on')?.dataset.f || 'all';
      renderCards(cur);

      // palette: rebuild finding entries in place (sections/techniques keep order)
      const fixed = PAL_ITEMS.filter(i => i.s !== 'confirmed' && i.s !== 'rejected' && i.s !== 'inconclusive');
      PAL_ITEMS.length = 0;
      fixed.forEach(i => PAL_ITEMS.push(i));
      FINDINGS.forEach(f => PAL_ITEMS.push({ t: f.t, s: f.status, go: () => { renderCards('all'); openModal(f); } }));
    }
    function syncAuthUi() {
      setSessionUser(API.user);
      setAuthReq(!!API.capabilities?.auth_required);
      if (API.isAdmin()) {
        API.adminOverview().then(setAdminOverview).catch(() => setAdminOverview(null));
      } else {
        setAdminOverview(null);
      }
    }
    on(document, 'itadori:data', paint);
    on(document, 'itadori:data', syncAuthUi);
    API.ready.then(() => { paint(); syncAuthUi(); });   // in case the bridge resolved before this effect ran

    /* ---------------- run history (live backend) ---------------- */
    const runCards = document.getElementById('runCards');
    const runsNote = document.getElementById('runsNote');
    let RUNS_CACHE = [];
    const runCounts = (r) => r.counts_by_status || r.counts || {};
    const shortRun = (id) => (id || '').replace(/^run-/, '').slice(0, 8) || '—';
    const fmtWhen = (s) => {
      if (!s) return '—';
      try { return new Date(s).toLocaleString(); } catch (_) { return s; }
    };
    function renderRuns(runs) {
      RUNS_CACHE = runs || [];
      if (!runCards) return;
      if (!RUNS_CACHE.length) {
        runCards.innerHTML = '<div class="empty">no runs stored yet — deploy a hunt from the console</div>';
        if (runsNote) runsNote.textContent = 'run store is reachable but empty';
        return;
      }
      runCards.innerHTML = '';
      RUNS_CACHE.slice(0, 12).forEach((r, i) => {
        const c = runCounts(r);
        const targets = Array.isArray(r.targets_scanned) ? r.targets_scanned : [];
        const target = targets[0] ? String(targets[0]).replace(/^https?:\/\//, '') : 'unknown target';
        const el = document.createElement('div');
        el.className = 'card rv run-card' + (API.run && API.run.run_id === r.run_id ? ' active-run' : '');
        el.dataset.run = r.run_id;
        el.style.transitionDelay = (i * 35) + 'ms';
        el.innerHTML = `
          <span class="stamp rejected"><span class="pulse"></span><span class="kj">履 run</span></span>
          <h3>${shortRun(r.run_id)} · ${target}</h3>
          <p>${r.run_id}<br>${fmtWhen(r.started_at)} → ${fmtWhen(r.finished_at)}</p>
          <div class="foot"><span>黒 ${c.confirmed || 0} · 祓 ${c.rejected || 0} · 潜 ${(c.inconclusive || 0) + (c.candidate || 0)} · err ${c.error || 0}</span><span class="sev none">${i === 0 ? 'latest' : 'run'}</span></div>`;
        el.addEventListener('mousemove', e => {
          const rect = el.getBoundingClientRect();
          el.style.setProperty('--mx', (e.clientX - rect.left) + 'px');
          el.style.setProperty('--my', (e.clientY - rect.top) + 'px');
        });
        el.onclick = () => loadRun(r);
        runCards.appendChild(el);
        rio.observe(el);
      });
      if (runsNote) runsNote.textContent = RUNS_CACHE.length + ' runs in store · click a run to load it into the dashboard';
    }
    async function refreshRuns() {
      if (runsNote) runsNote.textContent = '… loading run history';
      try {
        const d = await API.get('/api/runs');
        renderRuns(d.runs || []);
      } catch (e) {
        if (runCards) runCards.innerHTML = '<div class="empty">run history unavailable: ' + e.message + '</div>';
        if (runsNote) runsNote.textContent = 'backend offline';
      }
    }
    async function loadRun(r) {
      if (!r || !r.run_id) return;
      if (runsNote) runsNote.textContent = '… loading ' + r.run_id;
      try {
        await API.loadRun(r);
        paint();
        renderRuns(RUNS_CACHE);
        if (runsNote) runsNote.textContent = r.run_id + ' loaded — opening report';
        note('Opening report for run ' + shortRun(r.run_id));
        navigate('/report?run=' + encodeURIComponent(r.run_id));
      } catch (e) {
        if (runsNote) runsNote.textContent = 'load failed: ' + e.message;
      }
    }
    on(document.getElementById('runsRefresh'), 'click', refreshRuns);
    refreshRuns();

    // lazy real evidence in the modal
    const origOpen = openModal;
    openModal = function (f) {
      origOpen(f);
      if (f._live && !f.ev) {
        const evEl = modal.querySelector('.ev');
        if (evEl) evEl.textContent = 'fetching evidence from run store…';
        API.evidence(f).then(() => { if (evEl) evEl.textContent = f.ev; });
      }
    };

    // bind static onclick equivalents
    on(document.getElementById('brandHome'), 'click', () => scrollTo({ top: 0, behavior: 'smooth' }));
    on(document.getElementById('palBtn'), 'click', openPal);
    on(document.getElementById('bfCta'), 'click', e => { flashBurst(e, true); slashAt(e.clientX, e.clientY, -30, 500); });
    on(document.querySelector('.term-restart'), 'click', () => playTerminal(true));

    return () => { cleanups.forEach(fn => { try { fn(); } catch (_) {} }); };
  }, []);

  return (
    <>
      <div id="progress"></div>
      <canvas id="net"></canvas>
      <canvas id="sparks"></canvas>
      <div className="glow a"></div>
      <div className="glow b"></div>

      <nav className="z">
        <div className="brand" id="brandHome"><span className="kj">虎杖</span>ITAD<em>O</em>RI</div>
        <div className="spacer"></div>
        <a href="#terminal">Live Run</a>
        <a href="#runs">Run History</a>
        <a href="#chain">Domain</a>
        <a href="#features">Techniques</a>
        <a href="#proof">Exorcisms</a>
        <a href="#story">Chain</a>
        <button className="kbd-btn" id="palBtn"><span>Search</span><kbd>⌘K</kbd></button>
        <Link className="pill" to="/scan">New Hunt 展開</Link>
        <Link className="pill" to="/report">Report ↗</Link>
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

      <header className="hero z">
        <div className="kanji-bg">虎</div>
        <canvas id="fight"></canvas>
        <div className="kicker"><span className="kj">黒閃</span> a vessel · 46 techniques · one binding vow</div>
        <h1 id="heroTitle"></h1>
        <p className="hero-sub">Itadori swallowed the curse and became its <b>vessel</b> — power held in check by a vow. This scanner houses 46 hostile techniques and binds them the same way: every payload scoped, every probe logged, and every claim backed by evidence. Curses are <b>confirmed</b> or <b>untriggered</b> — never guessed. <span className="kj">推測ではなく証拠を。</span></p>
        <div className="hero-cta">
          <a className="cta solid magnetic" href="#proof">See the exorcisms</a>
          <a className="cta flash magnetic" href="#story" id="bfCta">Black Flash ⛓</a>
          <Link className="cta ghost magnetic" to="/report">Read the report</Link>
        </div>
        <div className="hero-stats">
          <div className="hstat"><div className="n red" data-count="23">0</div><div className="l">curses confirmed</div></div>
          <div className="hstat"><div className="n violet" data-count="131">0</div><div className="l">curses exorcised</div></div>
          <div className="hstat"><div className="n cyan" data-count="14">0</div><div className="l">still lurking</div></div>
          <div className="hstat"><div className="n" data-count="46">0</div><div className="l">techniques</div></div>
        </div>
        <div className="scroll-hint">SCROLL ↓</div>
      </header>

      <section className="z" style={{ paddingTop: 60, paddingBottom: 60 }}>
        <div className="vow rv">
          <div className="seal">誓</div>
          <div>
            <h3>The Binding Vow <span style={{ fontFamily: 'var(--jp)', color: 'var(--gold)', fontSize: 15, marginLeft: 6 }}>縛り</span></h3>
            <p>Power accepted limits. Itadori gained strength by housing the King of Curses under a vow; this scanner gains trust the same way — the kill chain <b>stops at exploitation confirmation</b>. Installation, persistence, command-and-control: struck through, hard-coded, recorded in every report. The vow is the product.</p>
          </div>
        </div>
      </section>

      <section id="terminal" className="z" style={{ paddingTop: 40 }}>
        <div className="sec-head rv">
          <div className="sec-tag"><span className="kj">起</span>01 — The hunt</div>
          <h2>Watch it hunt.</h2>
          <p className="sec-sub">A replay of run-7f3a9c21 against staging.app.example. Every line is an audit-logged event; the red marks are moments a technique connected.</p>
        </div>
        <div className="term rv">
          <div className="term-bar">
            <span className="term-dot"></span><span className="term-dot"></span><span className="term-dot"></span>
            <span className="term-title">itadori — run-7f3a9c21.log</span>
            <button className="term-restart">↻ replay</button>
          </div>
          <div className="term-body" id="termBody"></div>
        </div>
      </section>

      <section id="runs" className="z" style={{ paddingTop: 40 }}>
        <div className="sec-head rv">
          <div className="sec-tag"><span className="kj">履</span>Run history</div>
          <h2>Every hunt, recalled.</h2>
          <p className="sec-sub">The dashboard store keeps every completed run. Click one to reload its verdicts, counts and evidence into this page — no mock data.</p>
        </div>
        {sessionUser?.role === 'admin' && adminOverview && (
          <div className="runtype-admin-strip" id="runTypesBreakdown">
            <div className="runtype-strip-head">
              <div className="runtype-strip-title">
                管 Admin Run-Type Totals · {adminOverview.totals?.runs || 0} runs · {adminOverview.totals?.findings || 0} findings across all 11 weapons
              </div>
              <Link className="pill admin-pill" to="/admin">Open Full Admin Console →</Link>
            </div>
            <div className="runtype-strip-grid">
              {(adminOverview.run_types || []).map((rt) => (
                <div key={rt.type} className={`runtype-mini ${rt.count > 0 ? 'has-runs' : ''}`}>
                  <span className="rt-name">{rt.type}</span>
                  <span className="rt-cnt">{rt.count}</span>
                  <span className="rt-sub">{rt.findings} findings · ✓ {rt.confirmed} · ? {rt.candidate}</span>
                </div>
              ))}
            </div>
          </div>
        )}
        <div className="filter-row rv">
          <button className="fchip on" data-f="all" id="runsRefresh">↻ Refresh runs</button>
          <span className="runs-note" id="runsNote">… loading run history</span>
        </div>
        <div className="cards" id="runCards"></div>
      </section>

      <section id="stats" className="z" style={{ paddingTop: 40 }}>
        <div className="stats-grid">
          <div className="donut-wrap rv">
            <svg width="340" height="340" viewBox="0 0 340 340">
              <circle className="donut-track" cx="170" cy="170" r="140"></circle>
              <circle className="donut-seg" id="segR" cx="170" cy="170" r="140" stroke="#34d399"></circle>
              <circle className="donut-seg" id="segC" cx="170" cy="170" r="140" stroke="#ff3131"></circle>
              <circle className="donut-seg" id="segI" cx="170" cy="170" r="140" stroke="#fbbf24"></circle>
            </svg>
            <div className="donut-center"><div className="big" data-count="171">0</div><div className="kj">呪</div><div className="small">curses found</div></div>
          </div>
          <div className="legend">
            <div className="leg rv"><span className="sw" style={{ background: 'var(--flash)' }}></span><span className="n" style={{ color: 'var(--flash)' }}>23</span><span className="d"><b>Black Flash</b> — confirmed. The technique connected with evidence; reproducible on demand.</span><span className="kj">黒閃</span></div>
            <div className="leg rv"><span className="sw" style={{ background: 'var(--exorcised)' }}></span><span className="n" style={{ color: 'var(--exorcised)' }}>131</span><span className="d"><b>Exorcised</b> — rejected with proof. Defenses verified, not assumed.</span><span className="kj">祓</span></div>
            <div className="leg rv"><span className="sw" style={{ background: 'var(--lurking)' }}></span><span className="n" style={{ color: 'var(--lurking)' }}>14</span><span className="d"><b>Still lurking</b> — honestly inconclusive. Budget or evidence ran out; we say so.</span><span className="kj">潜</span></div>
            <div className="leg rv"><span className="sw" style={{ background: 'var(--cursed)' }}></span><span className="n" style={{ color: 'var(--cursed)' }}>3,798→171</span><span className="d"><b>Deduplicated</b> — semantic fingerprints collapse echoes into real curses.</span><span className="kj">術</span></div>
          </div>
        </div>
      </section>

      <section id="chain" className="z">
        <div className="sec-head rv">
          <div className="sec-tag"><span className="kj">領</span>02 — Domain expansion</div>
          <h2>Inside the domain,<br />every technique lands a verdict.</h2>
          <p className="sec-sub">A run is a domain: enclosed, scoped, and honest. Click a phase. The last two sit under the Binding Vow — struck through by design.</p>
        </div>
        <div className="domain-wrap">
          <svg className="domain-ring" viewBox="0 0 600 480">
            <g className="spin" style={{ transformOrigin: '300px 240px' }}>
              <circle cx="300" cy="240" r="200" fill="none" stroke="rgba(124,92,255,.25)" strokeWidth="1" strokeDasharray="4 8" />
              <defs><path id="ringPath" d="M 300,40 a 200,200 0 1,1 -0.01,0" /></defs>
              <text><textPath href="#ringPath">呪術廻戦・領域展開・黒閃・縛り・祓・虎杖悠仁・証拠・呪術廻戦・領域展開・黒閃・縛り・</textPath></text>
            </g>
            <g className="spin rev" style={{ transformOrigin: '300px 240px' }}>
              <circle cx="300" cy="240" r="150" fill="none" stroke="rgba(255,49,49,.18)" strokeWidth="1" strokeDasharray="2 10" />
            </g>
          </svg>
          <div className="journey rv" id="journey"></div>
        </div>
        <div className="jdetail rv" id="jdetail"></div>
      </section>

      <div className="marquee-sec z">
        <div className="mq" id="mq1"></div>
        <div className="mq rev" id="mq2"></div>
      </div>

      <section id="features" className="z">
        <div className="sec-head rv">
          <div className="sec-tag"><span className="kj">術</span>03 — Cursed techniques</div>
          <h2>46 techniques in the vessel.<br />19 the King doesn't have.</h2>
          <p className="sec-sub">Everything native Python — no borrowed tools, no wrappers. Special-grade cards are the ones nobody in this weight class ships.</p>
        </div>
        <div className="fgrid" id="fgrid"></div>
      </section>

      <section id="vs" className="z">
        <div className="sec-head rv">
          <div className="sec-tag"><span className="kj">対</span>04 — The vessel and the King</div>
          <h2>Itadori vs Sukuna.</h2>
          <p className="sec-sub">The rival scanner is named after the King of Curses for a reason. Here's the technique ledger, audited from both codebases — who has what.</p>
        </div>
        <div className="vs-table rv" id="vsTable"></div>
        <div className="vs-score rv">technique count this wave — <b>ITADORI 19</b> · SUKUNA 0 <span style={{ fontFamily: 'var(--jp)', marginLeft: 8 }}>虎杖の勝ち</span></div>
      </section>

      <section id="proof" className="z">
        <div className="sec-head rv">
          <div className="sec-tag"><span className="kj">黒</span>05 — Exorcisms &amp; black flashes</div>
          <h2>Verdicts with receipts.</h2>
          <p className="sec-sub">Filter by verdict, click any card for the full predicate and evidence trail. Confirmed cards open with a Black Flash.</p>
        </div>
        <div className="filter-row rv">
          <button className="fchip on" data-f="all">All</button>
          <button className="fchip" data-f="confirmed">Black Flash · 23</button>
          <button className="fchip" data-f="rejected">Exorcised · 131</button>
          <button className="fchip" data-f="inconclusive">Lurking · 14</button>
        </div>
        <div className="cards" id="cards"></div>
      </section>

      <section id="story" className="z">
        <div className="sec-head rv" style={{ textAlign: 'center', marginLeft: 'auto', marginRight: 'auto' }}>
          <div className="sec-tag"><span className="kj">連</span>06 — Domain amplification</div>
          <h2>Chain: Session Hijack via XSS</h2>
          <p className="sec-sub" style={{ marginLeft: 'auto', marginRight: 'auto' }}>Medium curses don't stay medium when they hold hands. Step through the combined technique.</p>
        </div>
        <div className="stepper rv">
          <div className="step-bar" id="stepBar"></div>
          <div className="step-card" id="stepCard"></div>
          <div className="step-nav">
            <button className="sbtn" id="prevBtn">← Back</button>
            <button className="sbtn primary" id="nextBtn">Next step →</button>
            <span className="step-count" id="stepCount"></span>
          </div>
          <div className="chain-verdict" id="chainVerdict"></div>
        </div>
      </section>

      <section className="z" style={{ paddingTop: 40 }}>
        <div className="report-cta rv">
          <div className="sec-tag"><span className="kj">巻</span>07 — The scroll</div>
          <h2>Prefer it on paper?</h2>
          <p>The same curses, typeset like a broadsheet — verdict margins, serif headlines, evidence blocks. Built for managers, clients and auditors.</p>
          <Link className="cta solid magnetic" to="/report">Open the editorial report ↗</Link>
        </div>
      </section>

      <footer className="z">
        <div className="big">Confirmed. Rejected. Inconclusive. Never "maybe".</div>
        <span className="kj">証拠のみ、推測なし。</span>
        <div className="mono">ITADORI 虎杖 · run-7f3a9c21 · dedupe 3798 → 171 · binding vow: kill-chain capped at exploitation_confirmation</div>
      </footer>

      <div className="modal-bg" id="modalBg"><div className="modal" id="modal"></div></div>

      <div className="pal-bg" id="palBg">
        <div className="pal">
          <div className="pal-input"><span className="kj">探</span><input id="palInput" placeholder="Search findings, techniques, sections…" autoComplete="off" /></div>
          <div className="pal-list" id="palList"></div>
          <div className="pal-foot"><span><kbd>↑↓</kbd> navigate</span><span><kbd>↵</kbd> open</span><span><kbd>esc</kbd> close</span></div>
        </div>
      </div>
    </>
  );
}
