/* ITADORI shared micro-interactions.
   Vanilla adaptations of 21st.dev "Motion Primitives" components (@ibelick):
   Magnetic, Text Scramble, Animated Number, Spotlight, Disclosure, Animated Tabs.
   Plus a toast system and command palette. No framework, no build step. */

(function () {
  'use strict';
  const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  /* --- Magnetic (motion-primitives/Magnetic): CTA buttons lean to cursor --- */
  function magnetic(el, strength = 0.35) {
    if (reduced) return;
    el.addEventListener('pointermove', (e) => {
      const r = el.getBoundingClientRect();
      const x = e.clientX - r.left - r.width / 2;
      const y = e.clientY - r.top - r.height / 2;
      el.style.transform = `translate(${x * strength}px, ${y * strength}px)`;
    });
    el.addEventListener('pointerleave', () => {
      el.style.transition = 'transform .45s cubic-bezier(.22,1,.36,1)';
      el.style.transform = 'translate(0,0)';
      setTimeout(() => (el.style.transition = ''), 450);
    });
  }

  /* --- Text Scramble (motion-primitives/Text Scramble) --- */
  const GLYPHS = '!<>-_\\/[]{}=+*^?#アイウエオカキクケコ';
  function scramble(el, finalText, duration = 900) {
    if (reduced) { el.textContent = finalText; return; }
    const start = performance.now();
    const len = finalText.length;
    (function frame(now) {
      const p = Math.min(1, (now - start) / duration);
      let out = '';
      for (let i = 0; i < len; i++) {
        const reveal = i / len < p * 1.3 - 0.15;
        out += reveal ? finalText[i]
          : (finalText[i] === ' ' ? ' ' : GLYPHS[(Math.random() * GLYPHS.length) | 0]);
      }
      el.textContent = out;
      if (p < 1) requestAnimationFrame(frame);
      else el.textContent = finalText;
    })(start);
  }

  /* --- Animated Number (motion-primitives/Animated Number) --- */
  function countUp(el, target, { duration = 1200, format } = {}) {
    const fmt = format || ((v) => Math.round(v).toLocaleString());
    if (reduced) { el.textContent = fmt(target); return; }
    const start = performance.now();
    (function frame(now) {
      const p = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - p, 3);
      el.textContent = fmt(target * eased);
      if (p < 1) requestAnimationFrame(frame);
    })(start);
  }

  /* --- Spotlight (motion-primitives/Spotlight): radial hover glow on cards --- */
  function spotlight(el, color = 'rgba(226,67,46,0.10)') {
    el.style.position = el.style.position || 'relative';
    el.addEventListener('pointermove', (e) => {
      const r = el.getBoundingClientRect();
      el.style.background = `radial-gradient(320px circle at ${e.clientX - r.left}px ${e.clientY - r.top}px, ${color}, transparent 70%)`;
    });
    el.addEventListener('pointerleave', () => { el.style.background = ''; });
  }

  /* --- Disclosure (motion-primitives/Disclosure): smooth expand/collapse --- */
  function disclosure(trigger, panel, onToggle) {
    panel.style.overflow = 'hidden';
    panel.style.transition = 'max-height .4s cubic-bezier(.22,1,.36,1)';
    const open = () => {
      panel.style.maxHeight = panel.scrollHeight + 'px';
      trigger.setAttribute('aria-expanded', 'true');
    };
    const close = () => {
      panel.style.maxHeight = '0px';
      trigger.setAttribute('aria-expanded', 'false');
    };
    close();
    trigger.addEventListener('click', () => {
      const isOpen = trigger.getAttribute('aria-expanded') === 'true';
      isOpen ? close() : open();
      if (onToggle) onToggle(!isOpen);
    });
    return { open, close };
  }

  /* --- Animated Tabs (motion-primitives/Animated Tabs): sliding indicator --- */
  function animatedTabs(container, onChange) {
    const tabs = [...container.querySelectorAll('[role=tab]')];
    const ink = document.createElement('span');
    ink.className = 'tab-ink';
    container.appendChild(ink);
    function move(tab) {
      tabs.forEach((t) => t.setAttribute('aria-selected', t === tab ? 'true' : 'false'));
      ink.style.left = tab.offsetLeft + 'px';
      ink.style.width = tab.offsetWidth + 'px';
      if (onChange) onChange(tab.dataset.value || tab.textContent.trim());
    }
    tabs.forEach((t) => t.addEventListener('click', () => move(t)));
    if (tabs[0]) requestAnimationFrame(() => move(tabs.find(t => t.getAttribute('aria-selected') === 'true') || tabs[0]));
    return { select: (v) => { const t = tabs.find((x) => (x.dataset.value || x.textContent.trim()) === v); if (t) move(t); } };
  }

  /* --- Toast notifications --- */
  function toast(message, kind = 'info') {
    let host = document.querySelector('.toast-host');
    if (!host) {
      host = document.createElement('div');
      host.className = 'toast-host';
      document.body.appendChild(host);
    }
    const el = document.createElement('div');
    el.className = `toast toast-${kind}`;
    el.textContent = message;
    host.appendChild(el);
    requestAnimationFrame(() => el.classList.add('in'));
    setTimeout(() => { el.classList.remove('in'); setTimeout(() => el.remove(), 400); }, 4200);
  }

  /* --- Command palette (Ctrl/Cmd+K) --- */
  function commandPalette(items) {
    let overlay;
    function open() {
      overlay = document.createElement('div');
      overlay.className = 'cmdk-overlay';
      overlay.innerHTML = `
        <div class="cmdk" role="dialog" aria-label="Command palette">
          <input class="cmdk-input" type="text" placeholder="Jump to module, finding, action…" aria-label="Command palette input">
          <div class="cmdk-list" role="listbox"></div>
        </div>`;
      document.body.appendChild(overlay);
      const input = overlay.querySelector('.cmdk-input');
      const list = overlay.querySelector('.cmdk-list');
      function render(q = '') {
        const ql = q.toLowerCase();
        const matches = items.filter((i) => i.label.toLowerCase().includes(ql)).slice(0, 12);
        list.innerHTML = matches.map((m, i) =>
          `<button class="cmdk-item ${i === 0 ? 'active' : ''}" data-i="${items.indexOf(m)}" role="option">
             <span>${m.label}</span><span class="cmdk-hint">${m.hint || ''}</span>
           </button>`).join('') || '<div class="cmdk-empty">No matches</div>';
        list.querySelectorAll('.cmdk-item').forEach((b) =>
          b.addEventListener('click', () => { items[+b.dataset.i].action(); close(); }));
      }
      input.addEventListener('input', () => render(input.value));
      input.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          const first = list.querySelector('.cmdk-item');
          if (first) { items[+first.dataset.i].action(); close(); }
        }
        if (e.key === 'Escape') close();
      });
      overlay.addEventListener('click', (e) => { if (e.target === overlay) close(); });
      render();
      input.focus();
    }
    function close() { if (overlay) { overlay.remove(); overlay = null; } }
    window.addEventListener('keydown', (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); overlay ? close() : open(); }
    });
    return { open, close };
  }

  /* --- copy button helper for evidence blocks --- */
  function copyable(pre) {
    const btn = document.createElement('button');
    btn.className = 'copy-btn';
    btn.textContent = 'copy';
    btn.addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(pre.textContent); btn.textContent = 'copied'; }
      catch { btn.textContent = 'select+copy'; }
      setTimeout(() => (btn.textContent = 'copy'), 1500);
    });
    pre.parentElement.style.position = 'relative';
    pre.parentElement.appendChild(btn);
  }

  window.ITADORI_UI = { magnetic, scramble, countUp, spotlight, disclosure, animatedTabs, toast, commandPalette, copyable };
})();
