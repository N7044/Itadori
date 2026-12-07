import { useEffect, useState } from 'react';
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import { RUN, FINDINGS } from '../data.js';
import API from '../api.js';
import '../styles/report.css';

const W1 = [
  'zero', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine',
  'ten', 'eleven', 'twelve', 'thirteen', 'fourteen', 'fifteen', 'sixteen',
  'seventeen', 'eighteen', 'nineteen',
];
const W10 = ['', '', 'twenty', 'thirty', 'forty', 'fifty', 'sixty', 'seventy', 'eighty', 'ninety'];

function words(n) {
  const num = Math.max(0, Math.round(Number(n) || 0));
  if (num < 20) return W1[num];
  if (num < 100) return W10[Math.floor(num / 10)] + (num % 10 ? '-' + W1[num % 10] : '');
  if (num < 1000) return W1[Math.floor(num / 100)] + ' hundred' + (num % 100 ? ' ' + words(num % 100) : '');
  return num.toLocaleString('en-US');
}

const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);

function escHtml(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatShortDate(raw) {
  if (!raw) return '—';
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return String(raw);
  return d.toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });
}

function formatDateTime(raw) {
  if (!raw) return '—';
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return String(raw);
  return d.toISOString().slice(0, 19).replace('T', ' ') + ' UTC';
}

function formatRefs(refs) {
  if (!refs) return '';
  if (Array.isArray(refs)) return refs.join(', ');
  if (typeof refs === 'object') {
    const parts = [];
    if (Array.isArray(refs.cwe_ids) && refs.cwe_ids.length) parts.push('CWE: ' + refs.cwe_ids.join(', '));
    if (Array.isArray(refs.owasp_2021) && refs.owasp_2021.length) parts.push('OWASP: ' + refs.owasp_2021.join(', '));
    return parts.join(' · ');
  }
  return String(refs);
}

function triggerDownload(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function isExploitableByAnyone(f) {
  if (!f) return false;
  if (typeof f.exploitableByAnyone === 'boolean') return f.exploitableByAnyone;
  if (f.status !== 'confirmed' || f.authContext !== 'unauthenticated') return false;
  if (f.sev !== 'high' && f.sev !== 'critical') return false;
  const rid = f.ruleId || '';
  const rc = f.reasonCode || '';
  const timingOnly =
    rid === 'cmdi_time_based' ||
    rid === 'sqli_time_based' ||
    rid === 'request_smuggling_desync' ||
    rc === 'cmdi_time_differential' ||
    rc === 'sqli_time_differential' ||
    rc === 'desync_timing_differential';
  if (!timingOnly) return true;
  const rat = String(f.t || '').toLowerCase();
  return rat.includes('serial timing re-verification') || rat.includes('serially re-verified');
}

function isKnownVulnCandidate(f) {
  return Boolean(f && f.status === 'candidate' && f.reasonCode === 'known_vulnerable_version_candidate');
}

const COVERAGE_BUCKETS = [
  ['ran_with_findings', 'Ran with findings'],
  ['ran_clean', 'Ran clean'],
  ['needs_setup', 'Needs setup'],
  ['disabled', 'Disabled'],
  ['skipped', 'Skipped'],
];

function getCoverageGroups(checkCoverage) {
  if (!checkCoverage || !Array.isArray(checkCoverage.checks)) return [];
  const counts = checkCoverage.counts || {};
  return COVERAGE_BUCKETS.map(([key, label]) => {
    const items = checkCoverage.checks.filter((c) => c.status === key);
    return { key, label, count: counts[key] ?? items.length, items };
  });
}

function buildBroadsheetHtml({ run, hostDisplay, dateShort, dateTime, checksCount, durationDisplay, counts, p1Count, findings, pullquote }) {
  const exploitableList = (findings || []).filter(isExploitableByAnyone);
  const candidateList = (findings || []).filter(isKnownVulnCandidate);
  const confirmedList = (findings || []).filter((f) => f.status === 'confirmed');
  const allConfirmedHigh =
    confirmedList.length > 0 && confirmedList.every((f) => f.confidence === 'high');
  const entriesHtml = findings.map((f) => {
    const refsStr = formatRefs(f.references);
    return `
      <article class="entry open" id="${escHtml(f.id)}">
        <div class="verdict-col"><div class="verdict ${escHtml(f.status)}">${escHtml(f.status)}</div></div>
        <div>
          <h2>${escHtml(f.t)}</h2>
          <p class="dek">${escHtml(f.d)}</p>
          <div class="meta">
            <span>${escHtml(f.id)}</span>
            <span>${escHtml(f.check)}</span>
            ${f.ruleId && f.ruleId !== f.check ? `<span>rule: ${escHtml(f.ruleId)}</span>` : ''}
            <span>${escHtml(f.url || f.origin || run.target)}</span>
            ${f.timestamp ? `<span>${escHtml(formatDateTime(f.timestamp))}</span>` : ''}
            <span class="sev-${escHtml(f.sev)}">${f.sev === 'none' ? 'no severity' : 'severity: ' + escHtml(f.sev)}</span>
          </div>
          <div class="body">
            <div class="detail-kv">
              <div><span>Target / Host</span><strong>${escHtml(f.url || f.origin || run.target)}</strong></div>
              <div><span>Recorded</span><strong>${escHtml(formatDateTime(f.timestamp || run.startedAt || run.when))}</strong></div>
              <div><span>Phase</span><strong>${escHtml(f.phase || '—')}</strong></div>
              <div><span>Confidence</span><strong>${escHtml(f.confidence || 'medium')}</strong></div>
              ${f.authContext ? `<div><span>Auth Context</span><strong>${escHtml(f.authContext)}</strong></div>` : ''}
              ${f.reasonCode ? `<div><span>Reason Code</span><strong>${escHtml(f.reasonCode)}</strong></div>` : ''}
              ${refsStr ? `<div><span>Taxonomy</span><strong>${escHtml(refsStr)}</strong></div>` : ''}
              ${f.fingerprint ? `<div><span>Fingerprint</span><strong>${escHtml(f.fingerprint)}</strong></div>` : ''}
            </div>
            <h4>Verification predicate</h4>
            <div class="pred">${escHtml(f.pred)}</div>
            <h4>Evidence</h4>
            <div class="ev">${escHtml(f.ev || 'no observations stored for this finding')}</div>
            ${f.chain ? `<div class="chain-note">⛓ part of attack chain: ${escHtml(f.chain)}</div>` : ''}
          </div>
        </div>
      </article>`;
  }).join('\n');

  const limitationsHtml = Array.isArray(run.limitations) && run.limitations.length
    ? `<section class="limitations"><h3>Mandatory Limitations</h3><ul>${run.limitations.map((l) => `<li>${escHtml(l)}</li>`).join('')}</ul></section>`
    : '';

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>The Itadori Report — ${escHtml(hostDisplay)} (${escHtml(run.id)})</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link href="https://fonts.googleapis.com/css2?family=Newsreader:ital,opsz,wght@0,6..72,400;0,6..72,600;1,6..72,400&family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500&family=Shippori+Mincho:wght@600;800&display=swap" rel="stylesheet" />
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    :root {
      --paper: #faf8f4; --card: #ffffff; --ink: #1c1a16; --soft: #5c574d; --faint: #a39c8e; --rule: #e4ded2;
      --confirmed: #b3352f; --rejected: #2e7d4f; --inconclusive: #9a6b12; --accent: #33529e;
      --serif: "Newsreader", Georgia, serif; --sans: "Inter", -apple-system, sans-serif; --mono: "JetBrains Mono", monospace;
    }
    body { background: var(--paper); color: var(--ink); font-family: var(--sans); font-size: 15px; line-height: 1.6; }
    .page { max-width: 1080px; margin: 0 auto; padding: 0 32px 100px; }
    header { padding: 40px 0 32px; border-bottom: 3px double var(--rule); display: flex; align-items: baseline; justify-content: space-between; flex-wrap: wrap; gap: 16px; }
    .nameplate { font-family: var(--serif); font-size: 28px; font-weight: 600; }
    .nameplate em { font-style: italic; color: var(--accent); }
    .nameplate .kj { font-family: "Shippori Mincho", serif; font-weight: 800; font-size: 22px; color: var(--confirmed); margin-right: 8px; }
    .doc-meta { font-family: var(--mono); font-size: 11px; color: var(--faint); text-align: right; line-height: 1.8; }
    .lede { padding: 44px 0; border-bottom: 1px solid var(--rule); display: grid; grid-template-columns: 1.4fr 1fr; gap: 48px; }
    .lede h1 { font-family: var(--serif); font-size: clamp(32px, 4.5vw, 50px); font-weight: 600; line-height: 1.08; }
    .lede h1 .stamp-word { color: var(--confirmed); font-style: italic; }
    .lede .standfirst { margin-top: 20px; font-family: var(--serif); font-size: 17px; font-style: italic; color: var(--soft); line-height: 1.7; }
    .summary-box { background: var(--card); border: 1px solid var(--rule); border-radius: 4px; padding: 24px 28px; align-self: start; }
    .summary-box h3 { font-family: var(--mono); font-size: 10px; letter-spacing: .2em; text-transform: uppercase; color: var(--faint); margin-bottom: 16px; font-weight: 500; }
    .srow { display: flex; justify-content: space-between; align-items: baseline; gap: 12px; padding: 8px 0; border-bottom: 1px solid var(--rule); font-size: 14px; }
    .srow:last-child { border-bottom: none; }
    .srow .k { color: var(--soft); }
    .srow .v { font-family: var(--mono); font-size: 13px; text-align: right; word-break: break-all; }
    .srow .v.confirmed { color: var(--confirmed); font-weight: 600; }
    .srow .v.rejected { color: var(--rejected); }
    .srow .v.inconclusive { color: var(--inconclusive); }
    .pullquote { margin: 48px 0 16px; padding: 44px; background: var(--ink); color: var(--paper); border-radius: 4px; text-align: center; }
    .pullquote .pq-tag { font-family: var(--mono); font-size: 10px; letter-spacing: .3em; text-transform: uppercase; color: var(--faint); }
    .pullquote blockquote { font-family: var(--serif); font-size: clamp(20px, 3vw, 32px); font-style: italic; line-height: 1.3; margin: 18px auto; max-width: 720px; }
    .pullquote .attr { font-family: var(--mono); font-size: 11px; color: var(--faint); }
    .entry { border-bottom: 1px solid var(--rule); padding: 32px 0; display: grid; grid-template-columns: 120px 1fr; gap: 32px; }
    .verdict-col { text-align: right; padding-top: 6px; }
    .verdict { font-family: var(--mono); font-size: 10px; font-weight: 500; letter-spacing: .18em; text-transform: uppercase; }
    .verdict.confirmed { color: var(--confirmed); } .verdict.rejected { color: var(--rejected); }
    .verdict.inconclusive, .verdict.candidate { color: var(--inconclusive); } .verdict.error { color: var(--confirmed); }
    .verdict::after { content: ""; display: block; width: 32px; height: 2px; background: currentColor; margin: 8px 0 0 auto; }
    .entry h2 { font-family: var(--serif); font-size: 24px; font-weight: 600; line-height: 1.2; margin-bottom: 10px; }
    .entry .dek { color: var(--soft); max-width: 640px; }
    .entry .meta { margin-top: 14px; display: flex; gap: 20px; font-family: var(--mono); font-size: 11px; color: var(--faint); flex-wrap: wrap; }
    .entry .meta .sev-critical, .entry .meta .sev-high { color: var(--confirmed); font-weight: 600; }
    .entry .meta .sev-medium { color: var(--inconclusive); }
    .entry .body { margin-top: 24px; background: var(--card); border: 1px solid var(--rule); border-left: 3px solid var(--accent); border-radius: 4px; padding: 24px 28px; }
    .detail-kv { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px 18px; margin-bottom: 18px; padding-bottom: 14px; border-bottom: 1px solid var(--rule); font-family: var(--mono); font-size: 11px; }
    .detail-kv div span { display: block; font-size: 9px; letter-spacing: .16em; text-transform: uppercase; color: var(--faint); margin-bottom: 2px; }
    .detail-kv div strong { font-weight: 500; color: var(--ink); word-break: break-all; }
    .body h4 { font-family: var(--mono); font-size: 10px; letter-spacing: .2em; text-transform: uppercase; color: var(--faint); margin: 18px 0 8px; font-weight: 500; }
    .body h4:first-of-type { margin-top: 0; }
    .body .pred { font-family: var(--mono); font-size: 12px; color: var(--accent); background: #f4f1ea; padding: 10px 14px; border-radius: 3px; word-break: break-word; }
    .body .ev { font-family: var(--mono); font-size: 12px; background: #26231e; color: #d8e8d0; padding: 16px 18px; border-radius: 4px; white-space: pre-wrap; line-height: 1.7; overflow-wrap: anywhere; }
    .chain-note { margin-top: 16px; font-family: var(--mono); font-size: 11px; color: var(--confirmed); border: 1px dashed rgba(179,53,47,.4); border-radius: 4px; padding: 10px 14px; }
    .limitations { margin-top: 40px; padding: 24px 28px; background: var(--card); border: 1px solid var(--rule); border-radius: 4px; }
    .limitations h3 { font-family: var(--mono); font-size: 10px; letter-spacing: .2em; text-transform: uppercase; color: var(--faint); margin-bottom: 12px; }
    .limitations ul { padding-left: 20px; color: var(--soft); font-size: 13px; }
    footer { margin-top: 72px; padding-top: 24px; border-top: 3px double var(--rule); display: flex; justify-content: space-between; font-family: var(--mono); font-size: 10px; letter-spacing: .14em; color: var(--faint); text-transform: uppercase; flex-wrap: wrap; gap: 12px; }
    @media (max-width: 800px) { .lede { grid-template-columns: 1fr; } .entry { grid-template-columns: 1fr; gap: 12px; } .verdict-col { text-align: left; } .verdict::after { margin: 8px auto 0 0; } }
  </style>
</head>
<body>
  <div class="page">
    <header>
      <div class="nameplate"><span class="kj">虎杖</span>The Itadori <em>Report</em></div>
      <div class="doc-meta">${escHtml(String(run.id).toUpperCase())} · ${escHtml(hostDisplay.toUpperCase())}<br />${escHtml(dateShort.toUpperCase())} · <span${run.checksWithFindings != null ? ` title="${escHtml(`${run.checksWithFindings} checks with findings`)}"` : ''}>${escHtml(checksCount)} CHECKS</span> · ${escHtml(String(durationDisplay).toUpperCase())}</div>
    </header>
    <section class="lede">
      <div>
        <h1>${counts.candidate > 0 && counts.confirmed === 0 && counts.rejected === 0
          ? `${escHtml(cap(words(counts.candidate)))} candidate findings, <span class="stamp-word">flagged</span> for review.`
          : `${escHtml(cap(words(counts.confirmed)))} findings, <span class="stamp-word">${allConfirmedHigh ? 'proven' : 'confirmed'}</span>. ${escHtml(cap(words(counts.rejected)))} probes did not trigger.`}</h1>
        <p class="standfirst">An authorised assessment of ${escHtml(hostDisplay)} (${escHtml(dateTime)}), conducted under a binding vow — the kill chain stops at exploitation confirmation. Every claim herein carries its evidence and the precise condition under which it would break: we report what we can defend, and we retract what we cannot. 証拠のみ、推測なし。</p>
      </div>
      <aside class="summary-box">
        <h3>Verdict Summary</h3>
        <div class="srow"><span class="k">Target host</span><span class="v">${escHtml(hostDisplay)}</span></div>
        <div class="srow"><span class="k">Scan date</span><span class="v">${escHtml(dateTime)}</span></div>
        <div class="srow"><span class="k">Duration</span><span class="v">${escHtml(durationDisplay)}</span></div>
        <div class="srow"><span class="k">Confirmed</span><span class="v confirmed">${counts.confirmed}</span></div>
        <div class="srow"><span class="k">Rejected</span><span class="v rejected">${counts.rejected}</span></div>
        ${counts.candidate > 0 ? `<div class="srow"><span class="k">Candidates</span><span class="v inconclusive">${counts.candidate}</span></div>` : ''}
        <div class="srow"><span class="k">Inconclusive</span><span class="v inconclusive">${counts.inconclusive}</span></div>
        <div class="srow"><span class="k">Check errors</span><span class="v">${counts.error}</span></div>
        <div class="srow"><span class="k">High / Critical</span><span class="v">${p1Count}</span></div>
        <div class="srow"><span class="k">Total findings</span><span class="v">${findings.length}</span></div>
      </aside>
    </section>
    <aside class="pullquote">
      <div class="pq-tag">${escHtml(pullquote.tag)}</div>
      <blockquote>${escHtml(pullquote.quote)}</blockquote>
      <div class="attr">${escHtml(pullquote.attr)}</div>
    </aside>
    <section class="limitations" style="margin-bottom:24px">
      <h4>Exploitable by Anyone (${exploitableList.length})</h4>
      ${exploitableList.length
        ? `<ol>${exploitableList.map((f) => `<li><strong>[${escHtml(String(f.sev).toUpperCase())}] ${escHtml(f.ruleId || f.check)}</strong> (<code>${escHtml(f.url || f.origin || run.target)}</code>): ${escHtml(f.t)}</li>`).join('')}</ol>`
        : '<p style="font-size:12px;margin:4px 0">None confirmed.</p>'}
    </section>
    <section class="limitations" style="margin-bottom:24px">
      <h4>Known-vulnerable components (unverified) (${candidateList.length})</h4>
      ${candidateList.length
        ? `<ol>${candidateList.map((f) => `<li><strong>[CANDIDATE] ${escHtml(f.ruleId || f.check)}</strong> (<code>${escHtml(f.url || f.origin || run.target)}</code>): ${escHtml(f.t)}</li>`).join('')}</ol>`
        : '<p style="font-size:12px;margin:4px 0">None identified.</p>'}
    </section>
    ${(() => {
      const covGroups = getCoverageGroups(run.checkCoverage);
      if (!covGroups.length) return '';
      return `<section class="limitations" style="margin-bottom:24px">
        <h4>Check Coverage</h4>
        <p style="font-size:12px;margin:4px 0 8px">${covGroups.map((g) => `<strong>${escHtml(g.label)}:</strong> ${g.count}`).join(' &middot; ')}</p>
        ${covGroups.filter((g) => g.items.length).map((g) => g.key === 'needs_setup'
          ? `<div><strong>${escHtml(g.label)} (${g.count}):</strong><ul>${g.items.map((c) => `<li><code>${escHtml(c.check)}</code>${c.detail ? ' — ' + escHtml(c.detail) : ''}${c.setup_hint ? ' <strong>(Setup:</strong> ' + escHtml(c.setup_hint) + '<strong>)</strong>' : ''}</li>`).join('')}</ul></div>`
          : `<p style="font-size:12px;margin:4px 0"><strong>${escHtml(g.label)} (${g.count}):</strong> ${g.items.map((c) => escHtml(c.check)).join(', ')}</p>`
        ).join('')}
      </section>`;
    })()}
    ${Array.isArray(run.attackChains) && run.attackChains.length ? `
    <section class="limitations" style="margin-bottom:24px">
      <h4>Demonstrated Attack Chains (${run.attackChains.length})</h4>
      <ol>
        ${run.attackChains.map((c) => `<li><strong>[${escHtml(String(c.severity || 'medium').toUpperCase())}] ${escHtml(c.name || c.chain_id)}</strong>: ${escHtml(c.narrative || '')}</li>`).join('')}
      </ol>
    </section>` : ''}
    ${run.enrichment ? `
    <section class="limitations" style="margin-bottom:24px">
      <h4>Threat Intelligence Overlay (Advisory Intelligence — Not Verified Findings)</h4>
      <p style="font-size:12px;margin:4px 0 8px">Advisory CPE/CVE/KEV/EPSS cues only; items below are intelligence, not verified findings.</p>
      ${Array.isArray(run.enrichment.kev_hits) && run.enrichment.kev_hits.length ? `<p><strong>CISA KEV Hits:</strong> ${escHtml(run.enrichment.kev_hits.join(', '))}</p>` : ''}
      <ol>
        ${(run.enrichment.tech_exposures || []).map((t) => `<li><strong>${escHtml(t.tech_name || 'Tech')} ${escHtml(t.version || '')}</strong>: ${escHtml((t.cves || []).map((c) => `${c.cve_id} (CVSS ${c.cvss_score ?? '-'}${c.in_kev ? ', IN KEV' : ''})`).join(', ') || t.cpe || '')}</li>`).join('')}
      </ol>
    </section>` : ''}
    <main>${entriesHtml || '<div style="padding:36px 0;color:#a39c8e;font-family:monospace">No findings recorded for this run.</div>'}</main>
    ${limitationsHtml}
    <footer>
      <span>Itadori 虎杖 · proof-driven assessment</span>
      <span>binding vow 縛り · kill-chain capped at exploitation confirmation</span>
      <span>run ${escHtml(run.id)}</span>
    </footer>
  </div>
</body>
</html>`;
}

function buildMarkdownReport({ run, hostDisplay, dateTime, checksCount, durationDisplay, counts, findings }) {
  const lines = [
    `# The Itadori Report — ${hostDisplay}`,
    '',
    `- **Run ID:** \`${run.id}\``,
    `- **Target Host:** \`${run.target}\``,
    `- **Scan Date:** ${dateTime}`,
    `- **Duration:** ${durationDisplay}`,
    `- **Checks:** ${checksCount}`,
    `- **Verdicts:** ${counts.confirmed} confirmed · ${counts.rejected} rejected · ${counts.inconclusive} inconclusive · ${counts.error} error`,
    '',
  ];
  const exploitableList = (findings || []).filter(isExploitableByAnyone);
  const candidateList = (findings || []).filter(isKnownVulnCandidate);
  lines.push(`## Exploitable by Anyone (${exploitableList.length})`);
  if (!exploitableList.length) {
    lines.push('_None confirmed._');
  } else {
    exploitableList.forEach((f) => {
      lines.push(`- **[${String(f.sev).toUpperCase()}] \`${f.ruleId || f.check}\`** (\`${f.url || f.origin || run.target}\`): ${f.t}`);
    });
  }
  lines.push('');
  lines.push(`## Known-vulnerable components (unverified) (${candidateList.length})`);
  if (!candidateList.length) {
    lines.push('_None identified._');
  } else {
    candidateList.forEach((f) => {
      lines.push(`- **[CANDIDATE / UNVERIFIED] \`${f.ruleId || f.check}\`** (\`${f.url || f.origin || run.target}\`): ${f.t}`);
    });
  }
  lines.push('');
  const mdCovGroups = getCoverageGroups(run.checkCoverage);
  if (mdCovGroups.length) {
    lines.push('## Check Coverage');
    lines.push(mdCovGroups.map((g) => `**${g.label}:** ${g.count}`).join(' · '));
    lines.push('');
    mdCovGroups.filter((g) => g.items.length).forEach((g) => {
      if (g.key === 'needs_setup') {
        lines.push(`### ${g.label} (${g.count})`);
        g.items.forEach((c) => {
          const det = c.detail ? ` — ${c.detail}` : '';
          const hint = c.setup_hint ? ` (Setup: ${c.setup_hint})` : '';
          lines.push(`- \`${c.check}\`${det}${hint}`);
        });
      } else {
        lines.push(`- **${g.label} (${g.count}):** ${g.items.map((c) => `\`${c.check}\``).join(', ')}`);
      }
    });
    lines.push('');
  }
  if (Array.isArray(run.attackChains) && run.attackChains.length) {
    lines.push(`## Demonstrated Attack Chains (${run.attackChains.length})`);
    run.attackChains.forEach((c) => {
      lines.push(`- **[${String(c.severity || 'medium').toUpperCase()}] ${c.name || c.chain_id}** (\`${c.chain_id || ''}\`): ${c.narrative || ''}`);
    });
    lines.push('');
  }
  if (run.enrichment) {
    lines.push('## Threat Intelligence Overlay (Advisory Intelligence — Not Verified Findings)');
    lines.push('_Advisory CPE/CVE/KEV/EPSS cues only; items below are intelligence, not verified findings._');
    if (Array.isArray(run.enrichment.kev_hits) && run.enrichment.kev_hits.length) {
      lines.push(`- **CISA KEV Hits:** ${run.enrichment.kev_hits.join(', ')}`);
    }
    (run.enrichment.tech_exposures || []).forEach((t) => {
      const cves = (t.cves || []).map((c) => `${c.cve_id} (CVSS ${c.cvss_score ?? '-'}${c.in_kev ? ', IN KEV' : ''})`).join(', ');
      lines.push(`- **${t.tech_name || 'Tech'} ${t.version || ''}**: ${cves || t.cpe || '-'}`);
    });
    lines.push('');
  }
  lines.push('## Findings', '');
  findings.forEach((f) => {
    lines.push(`### [${f.status.toUpperCase()}] ${f.t}`);
    lines.push(`- **ID:** \`${f.id}\` | **Check:** \`${f.check}\` | **Severity:** ${f.sev} | **Confidence:** ${f.confidence || 'medium'}${f.authContext ? ` | **Auth:** \`${f.authContext}\`` : ''}`);
    lines.push(`- **Host / URL:** \`${f.url || f.origin || run.target}\``);
    if (f.timestamp) lines.push(`- **Timestamp:** ${formatDateTime(f.timestamp)}`);
    const refsStr = formatRefs(f.references);
    if (refsStr) lines.push(`- **Taxonomy:** ${refsStr}`);
    lines.push(`- **Predicate:** \`${f.pred}\``);
    lines.push('');
    lines.push('```text');
    lines.push(f.ev || 'no observations stored for this finding');
    lines.push('```');
    lines.push('');
  });
  return lines.join('\n');
}

export default function Report() {
  const [searchParams] = useSearchParams();
  const location = useLocation();
  const navigate = useNavigate();

  const [, setTick] = useState(0);
  const [filter, setFilter] = useState('all');
  const [openIds, setOpenIds] = useState(() => {
    const h = location.hash ? decodeURIComponent(location.hash.slice(1)) : '';
    return h ? new Set([h]) : new Set();
  });
  const [dismissedHashIds, setDismissedHashIds] = useState(() => new Set());
  const [downloadFmt, setDownloadFmt] = useState('html');
  const [downloading, setDownloading] = useState(false);
  const [printing, setPrinting] = useState(false);
  const [toast, setToast] = useState(null);

  const requestedRunId = searchParams.get('run');
  const requestedJobId = searchParams.get('job');
  const hashId = location.hash ? decodeURIComponent(location.hash.slice(1)) : '';

  function showNote(msg) {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 2600);
  }

  useEffect(() => {
    let alive = true;
    const bump = () => { if (alive) setTick((t) => t + 1); };
    document.addEventListener('itadori:data', bump);

    (async () => {
      await API.ready;
      if (!alive) return;
      if ((requestedRunId || requestedJobId) && (!API.live || (requestedRunId && RUN.id !== requestedRunId))) {
        try {
          await API.loadRun(requestedRunId || requestedJobId, requestedJobId);
        } catch (e) {
          showNote('Could not load run ' + (requestedRunId || requestedJobId) + ': ' + e.message);
        }
      }
      bump();
    })();

    return () => {
      alive = false;
      document.removeEventListener('itadori:data', bump);
    };
  }, [requestedRunId, requestedJobId]);

  // Deep-link hash support (#f-001 or #<findingId>): fetch lazy evidence + scroll
  useEffect(() => {
    if (!hashId) return;
    const match = FINDINGS.find((f) => f.id === hashId);
    if (!match) return;
    if (match._live && !match.ev) {
      API.evidence(match).then(() => setTick((t) => t + 1));
    }
    const timer = setTimeout(() => {
      const el = document.getElementById(hashId);
      if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }, 100);
    return () => clearTimeout(timer);
  }, [hashId]);

  const counts = {
    all: FINDINGS.length,
    confirmed: 0,
    rejected: 0,
    inconclusive: 0,
    candidate: 0,
    error: 0,
  };
  FINDINGS.forEach((f) => {
    if (counts[f.status] != null) counts[f.status]++;
  });
  if (API.live) {
    if (RUN.stats.confirmed != null) counts.confirmed = RUN.stats.confirmed;
    if (RUN.stats.rejected != null) counts.rejected = RUN.stats.rejected;
    if (RUN.stats.errors != null) counts.error = RUN.stats.errors;
  }

  const p1Count = API.live
    ? FINDINGS.filter((f) => (f.status === 'confirmed' || f.status === 'candidate') && (f.sev === 'critical' || f.sev === 'high')).length
    : (RUN.stats.p1 ?? 0);

  const hostDisplay = (RUN.target || 'unknown-target').replace(/^https?:\/\//, '');
  const dateShort = API.live ? formatShortDate(RUN.startedAt || RUN.when) : '1 November 2026';
  const dateTime = API.live ? formatDateTime(RUN.startedAt || RUN.when) : (RUN.when || '2026-11-01 19:42 UTC');
  const durationDisplay = RUN.duration || '—';
  const checksCount = RUN.checks != null ? RUN.checks : 46;
  const checksWithFindings = RUN.checksWithFindings != null ? RUN.checksWithFindings : null;
  const activeJobId = requestedJobId || API.jobForRun(RUN.id);

  useEffect(() => {
    document.title = `Scan Report — ${hostDisplay} — Itadori 虎杖`;
  }, [hostDisplay]);

  let pullquote;
  if (!API.live) {
    pullquote = {
      tag: 'Attack Chain · Session Hijack via XSS',
      quote: '"A browser-verified XSS and a script-readable session cookie. Separately, medium. Together: any user\'s account, one pasted link away."',
      attr: 'f-001 → f-014 · assembled by the chaining engine · severity HIGH',
    };
  } else {
    const confirmedList = FINDINGS.filter((f) => f.status === 'confirmed');
    const candidateList = FINDINGS.filter((f) => f.status === 'candidate');
    const rank = { critical: 4, high: 3, medium: 2, low: 1, informational: 0, none: 0 };
    if (confirmedList.length > 0) {
      const top = [...confirmedList].sort((a, b) => (rank[b.sev] || 0) - (rank[a.sev] || 0))[0];
      pullquote = {
        tag: `Top Confirmed Finding · ${top.check}`,
        quote: `"${top.t}"`,
        attr: `${top.id} · ${top.url || hostDisplay} · severity ${String(top.sev || 'none').toUpperCase()}`,
      };
    } else if (candidateList.length > 0) {
      const top = [...candidateList].sort((a, b) => (rank[b.sev] || 0) - (rank[a.sev] || 0))[0];
      pullquote = {
        tag: `Top Candidate Finding · ${top.ruleId || top.check}`,
        quote: `"${top.t}"`,
        attr: `${top.id} · ${top.url || hostDisplay} · severity ${String(top.sev || 'none').toUpperCase()} · static candidate`,
      };
    } else {
      pullquote = {
        tag: `Assessment Verdict · ${hostDisplay}`,
        quote: `"No exploitable vulnerabilities were confirmed across ${checksCount} checks; ${counts.rejected} probes did not trigger (a rejected result is not evidence of safety)."`,
        attr: `${RUN.id} · ${dateTime}`,
      };
    }
  }

  const visibleFindings = FINDINGS.filter((f) => filter === 'all' || f.status === filter);

  function toggleEntry(f) {
    const currentlyOpen = openIds.has(f.id) || (hashId === f.id && !dismissedHashIds.has(f.id));
    if (currentlyOpen) {
      setOpenIds((prev) => {
        const next = new Set(prev);
        next.delete(f.id);
        return next;
      });
      if (hashId === f.id) {
        setDismissedHashIds((prev) => new Set(prev).add(f.id));
      }
    } else {
      setOpenIds((prev) => new Set(prev).add(f.id));
      if (hashId === f.id) {
        setDismissedHashIds((prev) => {
          const next = new Set(prev);
          next.delete(f.id);
          return next;
        });
      }
      if (f._live && !f.ev) {
        API.evidence(f).then(() => setTick((t) => t + 1));
      }
    }
  }

  async function handleDownload() {
    if (downloading) return;
    setDownloading(true);
    const slugHost = hostDisplay.replace(/[^A-Za-z0-9.-]+/g, '_').slice(0, 48) || 'target';
    const slugRun = (RUN.id || 'report').replace(/[^A-Za-z0-9_-]+/g, '_');

    try {
      if (downloadFmt === 'pdf' && activeJobId) {
        const res = await fetch(`/api/scan/${encodeURIComponent(activeJobId)}/report?format=pdf`, {
          headers: API.authHeaders(),
        });
        if (res.ok) {
          const blob = await res.blob();
          triggerDownload(`itadori-report-${slugHost}-${slugRun}.pdf`, blob, 'application/pdf');
          showNote('Downloaded PDF report');
          return;
        }
        showNote('Backend PDF unavailable for this job — use Print / PDF or HTML download');
        return;
      }

      if (API.live) {
        await API.ensureAllEvidence(FINDINGS);
        setTick((t) => t + 1);
      }

      if (downloadFmt === 'json') {
        const payload = {
          run_id: RUN.id,
          target: RUN.target,
          started_at: RUN.startedAt || RUN.when,
          finished_at: RUN.finishedAt || null,
          duration: durationDisplay,
          checks: checksCount,
          check_coverage: RUN.checkCoverage || null,
          counts,
          findings: FINDINGS.map((f) => ({
            id: f.id,
            status: f.status,
            severity: f.sev,
            check: f.check,
            rule_id: f.ruleId || f.check,
            phase: f.phase,
            target: f.url || f.origin || RUN.target,
            timestamp: f.timestamp || null,
            rationale: f.t,
            summary: f.d,
            verification_predicate: f.pred,
            reason_code: f.reasonCode || null,
            fingerprint: f.fingerprint || null,
            references: f.references || [],
            evidence: f.ev || '',
          })),
        };
        triggerDownload(
          `itadori-report-${slugHost}-${slugRun}.json`,
          JSON.stringify(payload, null, 2),
          'application/json;charset=utf-8'
        );
        showNote('Downloaded JSON report');
        return;
      }

      if (downloadFmt === 'md') {
        const md = buildMarkdownReport({
          run: RUN,
          hostDisplay,
          dateTime,
          checksCount,
          durationDisplay,
          counts,
          findings: FINDINGS,
        });
        triggerDownload(
          `itadori-report-${slugHost}-${slugRun}.md`,
          md,
          'text/markdown;charset=utf-8'
        );
        showNote('Downloaded Markdown report');
        return;
      }

      const html = buildBroadsheetHtml({
        run: RUN,
        hostDisplay,
        dateShort,
        dateTime,
        checksCount,
        durationDisplay,
        counts,
        p1Count,
        findings: FINDINGS,
        pullquote,
      });
      triggerDownload(
        `itadori-report-${slugHost}-${slugRun}.html`,
        html,
        'text/html;charset=utf-8'
      );
      showNote('Downloaded broadsheet HTML report');
    } catch (e) {
      showNote('Download failed: ' + e.message);
    } finally {
      setDownloading(false);
    }
  }

  async function handlePrint() {
    if (printing) return;
    setPrinting(true);
    try {
      if (API.live) {
        try {
          await API.ensureAllEvidence(FINDINGS);
        } catch {
          // Print gracefully with fallback text below instead of hanging.
        }
        for (const f of FINDINGS) {
          if (f && f._live && (f.ev == null || String(f.ev).startsWith('evidence fetch failed:'))) {
            f.ev = 'evidence unavailable';
          }
        }
        setTick((t) => t + 1);
        await new Promise((resolve) => {
          if (typeof requestAnimationFrame === 'function') {
            requestAnimationFrame(() => requestAnimationFrame(resolve));
          } else {
            setTimeout(resolve, 32);
          }
        });
      }
      window.print();
    } finally {
      setPrinting(false);
    }
  }

  return (
    <div className="report-page">
      <div className="page">
        <header>
          <div className="nameplate">
            <Link to="/"><span className="kj">虎杖</span>The Itadori <em>Report</em></Link>
          </div>
          <div className="doc-meta">
            {String(RUN.id || '').toUpperCase()} · {hostDisplay.toUpperCase()}
            <br />
            {dateShort.toUpperCase()} ·{' '}
            <span title={checksWithFindings != null ? `${checksWithFindings} checks with findings` : undefined}>
              {checksCount} CHECKS
            </span>{' '}
            · {String(durationDisplay).toUpperCase()}
          </div>
        </header>

        <Link className="back" to="/">← back to the cinematic dashboard</Link>
        <Link className="back" to="/scan" style={{ marginLeft: 24 }}>deploy a new hunt 展開 →</Link>
        {API.isAdmin() && (
          <Link className="back" to="/admin" style={{ marginLeft: 24, color: '#9a3412' }}>admin console 管 →</Link>
        )}
        {API.user && API.capabilities?.auth_required && (
          <button
            type="button"
            className="back"
            onClick={() => API.logout()}
            style={{ marginLeft: 24, background: 'none', border: 0, cursor: 'pointer', padding: 0 }}
          >
            sign out ({API.user.username})
          </button>
        )}

        <section className="lede">
          <div>
            <h1>
              {counts.candidate > 0 && counts.confirmed === 0 && counts.rejected === 0 ? (
                <>
                  {cap(words(counts.candidate))} candidate findings, <span className="stamp-word">flagged</span> for review.
                </>
              ) : (
                <>
                  {cap(words(counts.confirmed))} findings,{' '}
                  <span className="stamp-word">
                    {counts.confirmed > 0 &&
                    FINDINGS.filter((f) => f.status === 'confirmed').every((f) => f.confidence === 'high')
                      ? 'proven'
                      : 'confirmed'}
                  </span>
                  . {cap(words(counts.rejected))} probes did not trigger.
                </>
              )}
            </h1>
            <p className="standfirst">
              An authorised assessment of {hostDisplay} ({dateTime}), conducted under a binding vow — the kill chain stops at exploitation confirmation. Every claim herein carries its evidence and the precise condition under which it would break: we report what we can defend, and we retract what we cannot.{' '}
              <span style={{ fontFamily: "'Shippori Mincho',serif", fontStyle: 'normal' }}>証拠のみ、推測なし。</span>
            </p>
          </div>
          <aside className="summary-box">
            <h3>Verdict Summary</h3>
            <div className="srow"><span className="k">Target host</span><span className="v">{hostDisplay}</span></div>
            <div className="srow"><span className="k">Scan date</span><span className="v">{dateTime}</span></div>
            <div className="srow"><span className="k">Duration</span><span className="v">{durationDisplay}</span></div>
            <div className="srow"><span className="k">Confirmed</span><span className="v confirmed">{counts.confirmed}</span></div>
            <div className="srow"><span className="k">Rejected</span><span className="v rejected">{counts.rejected}</span></div>
            {counts.candidate > 0 && (
              <div className="srow"><span className="k">Candidates</span><span className="v inconclusive">{counts.candidate}</span></div>
            )}
            <div className="srow"><span className="k">Inconclusive</span><span className="v inconclusive">{counts.inconclusive}</span></div>
            <div className="srow"><span className="k">Check errors</span><span className="v">{counts.error}</span></div>
            <div className="srow"><span className="k">High / Critical</span><span className="v">{p1Count}</span></div>
            <div className="srow">
              <span className="k">{API.live ? 'Total findings' : 'Raw → deduplicated'}</span>
              <span className="v">{API.live ? FINDINGS.length : `${RUN.dedupe?.raw || 3798} → ${RUN.dedupe?.final || 171}`}</span>
            </div>
          </aside>
        </section>

        <aside className="pullquote">
          <div className="pq-tag">{pullquote.tag}</div>
          <blockquote>{pullquote.quote}</blockquote>
          <div className="attr">{pullquote.attr}</div>
        </aside>

        <section className="pullquote" style={{ marginTop: 0 }}>
          <div className="pq-tag">Exploitable by Anyone ({FINDINGS.filter(isExploitableByAnyone).length})</div>
          {FINDINGS.filter(isExploitableByAnyone).length === 0 ? (
            <div className="attr">None confirmed.</div>
          ) : (
            <ul style={{ margin: '8px 0 0', paddingLeft: 18 }}>
              {FINDINGS.filter(isExploitableByAnyone).map((f, idx) => (
                <li key={`exp-${f.id}-${idx}`} style={{ marginBottom: 6 }}>
                  <strong>[{String(f.sev).toUpperCase()}] {f.ruleId || f.check}</strong> ({f.url || f.origin || RUN.target}): {f.t}
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="pullquote" style={{ marginTop: 0 }}>
          <div className="pq-tag">Known-vulnerable components (unverified) ({FINDINGS.filter(isKnownVulnCandidate).length})</div>
          <div className="attr" style={{ marginBottom: 6 }}>
            Version-inferred CPE candidates only (versions may be backported or spoofed; kept strictly separate from verified findings).
          </div>
          {FINDINGS.filter(isKnownVulnCandidate).length === 0 ? (
            <div className="attr">None identified.</div>
          ) : (
            <ul style={{ margin: '6px 0 0', paddingLeft: 18 }}>
              {FINDINGS.filter(isKnownVulnCandidate).map((f, idx) => (
                <li key={`cand-${f.id}-${idx}`} style={{ marginBottom: 6 }}>
                  <strong>[CANDIDATE] {f.ruleId || f.check}</strong> ({f.url || f.origin || RUN.target}): {f.t}
                </li>
              ))}
            </ul>
          )}
        </section>

        {RUN.executesSample && (
          <section className="pullquote" style={{ marginTop: 0, borderColor: 'rgba(255,49,49,0.55)' }}>
            <div className="pq-tag" style={{ color: 'var(--red, #ff3131)' }}>⚠ Behavioral Execution Warning</div>
            <div style={{ fontSize: 13 }}>
              This run used <strong>runtime-scan</strong> (<code>{RUN.executionWarning || 'executes the sample'}</code>). Findings represent observed live process behavior.
            </div>
          </section>
        )}

        {RUN.recoveryCoverage && (
          <section className="pullquote" style={{ marginTop: 0 }}>
            <div className="pq-tag">Code Recovery Coverage</div>
            <div className="attr" style={{ marginBottom: 8 }}>
              Backend: <code>{RUN.recoveryCoverage.backend}</code> · Recovered: <strong>{RUN.recoveryCoverage.recovered_pct}%</strong> · Partial: {RUN.recoveryCoverage.partial_pct}% · Failed: {RUN.recoveryCoverage.failed_pct}% ({RUN.recoveryCoverage.units_recovered}/{RUN.recoveryCoverage.units_total} units)
            </div>
            {RUN.recoveryCoverage.scope_disclosure && (
              <div style={{ fontSize: 12, opacity: 0.88, marginBottom: 6 }}>
                {RUN.recoveryCoverage.scope_disclosure}
              </div>
            )}
            {RUN.recoveryCoverage.complete_enough_for_clean_verdict === false && (
              <div style={{ fontSize: 12, color: '#fbbf24', fontWeight: 600 }}>
                ⚠ INCOMPLETE COVERAGE — DO NOT TREAT AS CLEAN
                {Array.isArray(RUN.recoveryCoverage.coverage_warnings) && RUN.recoveryCoverage.coverage_warnings.length > 0
                  ? `: ${RUN.recoveryCoverage.coverage_warnings.join('; ')}`
                  : ''}
              </div>
            )}
          </section>
        )}

        {getCoverageGroups(RUN.checkCoverage).length > 0 && (
          <section className="pullquote" style={{ marginTop: 0 }}>
            <div className="pq-tag">Check Coverage</div>
            <div className="attr" style={{ marginBottom: 8 }}>
              {getCoverageGroups(RUN.checkCoverage).map((g) => `${g.label}: ${g.count}`).join(' · ')}
            </div>
            {getCoverageGroups(RUN.checkCoverage)
              .filter((g) => g.items.length > 0)
              .map((g) => (
                <div key={g.key} style={{ marginBottom: 8, fontSize: 13 }}>
                  <strong>{g.label} ({g.count}):</strong>{' '}
                  {g.key === 'needs_setup' ? (
                    <ul style={{ margin: '4px 0 0', paddingLeft: 18 }}>
                      {g.items.map((c) => (
                        <li key={c.check} style={{ marginBottom: 4 }}>
                          <code>{c.check}</code>
                          {c.detail ? ` — ${c.detail}` : ''}
                          {c.setup_hint ? (
                            <>
                              {' '}
                              <strong>(Setup:</strong> {c.setup_hint}
                              <strong>)</strong>
                            </>
                          ) : null}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <span>{g.items.map((c) => c.check).join(', ')}</span>
                  )}
                </div>
              ))}
          </section>
        )}

        {Array.isArray(RUN.warnings) && RUN.warnings.length > 0 && (
          <section className="pullquote" style={{ marginTop: 0 }}>
            <div className="pq-tag">Scan Warnings ({RUN.warnings.length})</div>
            <ul style={{ margin: '8px 0 0', paddingLeft: 18 }}>
              {RUN.warnings.map((w, idx) => (
                <li key={`warn-${idx}`} style={{ marginBottom: 4 }}>
                  <code>{w.error_class || 'Warning'}</code> — <code>{w.url || '-'}</code>
                  {w.message ? `: ${w.message}` : ''}
                </li>
              ))}
            </ul>
          </section>
        )}

        {Array.isArray(RUN.attackChains) && RUN.attackChains.length > 0 && (
          <section className="pullquote" style={{ marginTop: 0 }}>
            <div className="pq-tag">Demonstrated Attack Chains ({RUN.attackChains.length})</div>
            <ul style={{ margin: '8px 0 0', paddingLeft: 18 }}>
              {RUN.attackChains.map((c, idx) => (
                <li key={c.chain_id || idx} style={{ marginBottom: 6 }}>
                  <strong>[{String(c.severity || 'medium').toUpperCase()}] {c.name || c.chain_id}</strong>
                  {c.narrative ? ` — ${c.narrative}` : ''}
                </li>
              ))}
            </ul>
          </section>
        )}

        {RUN.enrichment && (
          <section className="pullquote" style={{ marginTop: 0 }}>
            <div className="pq-tag">Threat Intelligence Overlay · Advisory Intelligence — Not Verified Findings</div>
            <div className="attr" style={{ marginBottom: 8 }}>
              Advisory threat-intel overlay from CPE/CVE/KEV/EPSS lookup; items here are intelligence cues, not verified findings.
            </div>
            {Array.isArray(RUN.enrichment.kev_hits) && RUN.enrichment.kev_hits.length > 0 && (
              <div style={{ marginBottom: 6 }}>
                <strong>CISA KEV Hits:</strong> {RUN.enrichment.kev_hits.join(', ')}
              </div>
            )}
            {Array.isArray(RUN.enrichment.tech_exposures) && RUN.enrichment.tech_exposures.length > 0 && (
              <ul style={{ margin: 0, paddingLeft: 18 }}>
                {RUN.enrichment.tech_exposures.map((t, idx) => (
                  <li key={`${t.tech_name || 'tech'}-${idx}`}>
                    <strong>{t.tech_name || 'Technology'} {t.version || ''}</strong>:{' '}
                    {(t.cves || [])
                      .map((c) => `${c.cve_id} (CVSS ${c.cvss_score ?? '-'}${c.in_kev ? ', IN KEV' : ''})`)
                      .join(', ') || t.cpe || '-'}
                  </li>
                ))}
              </ul>
            )}
          </section>
        )}

        <nav className="filter-bar">
          <span className="lbl">Verdict</span>
          <button className={`ftab ${filter === 'all' ? 'on' : ''}`} onClick={() => setFilter('all')}>
            All <span className="n">{counts.all}</span>
          </button>
          <button className={`ftab ${filter === 'confirmed' ? 'on' : ''}`} onClick={() => setFilter('confirmed')}>
            Confirmed <span className="n">{counts.confirmed}</span>
          </button>
          <button className={`ftab ${filter === 'rejected' ? 'on' : ''}`} onClick={() => setFilter('rejected')}>
            Rejected <span className="n">{counts.rejected}</span>
          </button>
          <button className={`ftab ${filter === 'inconclusive' ? 'on' : ''}`} onClick={() => setFilter('inconclusive')}>
            Inconclusive <span className="n">{counts.inconclusive}</span>
          </button>
          {counts.candidate > 0 && (
            <button className={`ftab ${filter === 'candidate' ? 'on' : ''}`} onClick={() => setFilter('candidate')}>
              Candidate <span className="n">{counts.candidate}</span>
            </button>
          )}
          {counts.error > 0 && (
            <button className={`ftab ${filter === 'error' ? 'on' : ''}`} onClick={() => setFilter('error')}>
              Errors <span className="n">{counts.error}</span>
            </button>
          )}

          <div className="bar-actions">
            <select
              className="fmt-select"
              aria-label="Report download format"
              value={downloadFmt}
              onChange={(e) => setDownloadFmt(e.target.value)}
            >
              <option value="html">HTML (Broadsheet)</option>
              <option value="json">JSON</option>
              <option value="md">Markdown</option>
              {activeJobId && <option value="pdf">PDF (Backend)</option>}
            </select>
            <button className="dl-btn" onClick={handleDownload} disabled={downloading}>
              {downloading ? 'Preparing…' : '⬇ Download Report'}
            </button>
            <button className="print-btn" onClick={handlePrint} disabled={printing}>
              {printing ? 'Preparing report…' : '⎙ Print / PDF'}
            </button>
          </div>
        </nav>

        <main id="entries">
          {visibleFindings.length === 0 ? (
            <div className="empty-entries">No findings in the "{filter}" verdict bucket for {RUN.id}.</div>
          ) : (
            visibleFindings.map((f, idx) => {
              const isOpen = openIds.has(f.id) || (hashId === f.id && !dismissedHashIds.has(f.id));
              const refsStr = formatRefs(f.references);
              const findingHost = f.url || f.origin || RUN.target;
              const findingDate = formatDateTime(f.timestamp || RUN.startedAt || RUN.when);
              return (
                <article
                  key={`${f.id}-${idx}`}
                  id={f.id}
                  className={`entry ${isOpen ? 'open' : ''}`}
                  onClick={() => toggleEntry(f)}
                >
                  <div className="verdict-col">
                    <div className={`verdict ${f.status}`}>{f.status}</div>
                  </div>
                  <div>
                    <h2>{f.t}</h2>
                    <p className="dek">{f.d}</p>
                    <div className="meta">
                      <span>{f.id}</span>
                      <span>{f.check}</span>
                      {f.ruleId && f.ruleId !== f.check && <span>rule: {f.ruleId}</span>}
                      <span>{findingHost}</span>
                      {f.timestamp && <span>{findingDate}</span>}
                      <span className={`sev-${f.sev}`}>
                        {f.sev === 'none' ? 'no severity' : `severity: ${f.sev}`}
                      </span>
                    </div>
                    <div className="more">▼ read evidence &amp; predicate</div>
                    <div className="body" onClick={(e) => e.stopPropagation()}>
                      <div className="detail-kv">
                        <div><span>Target / Host</span><strong>{findingHost}</strong></div>
                        <div><span>Date / Time</span><strong>{findingDate}</strong></div>
                        <div><span>Kill-Chain Phase</span><strong>{f.phase || '—'}</strong></div>
                        <div><span>Confidence</span><strong>{f.confidence || 'medium'}</strong></div>
                        {f.authContext && <div><span>Auth Context</span><strong>{f.authContext}</strong></div>}
                        {f.reasonCode && <div><span>Reason Code</span><strong>{f.reasonCode}</strong></div>}
                        {refsStr && <div><span>Taxonomy</span><strong>{refsStr}</strong></div>}
                        {f.fingerprint && <div><span>Fingerprint</span><strong>{f.fingerprint}</strong></div>}
                        {f.groupId && <div><span>Group ID</span><strong>{f.groupId}</strong></div>}
                        {f.reachability && <div><span>Reachability</span><strong>{f.reachability}</strong></div>}
                        {f.recoveryOrigin && (
                          <div>
                            <span>Recovered Unit</span>
                            <strong>{[f.recoveryOrigin.unit, f.recoveryOrigin.address, f.recoveryOrigin.source_fidelity].filter(Boolean).join(' · ')}</strong>
                          </div>
                        )}
                      </div>
                      <h4>Verification predicate</h4>
                      <div className="pred">{f.pred}</div>
                      <h4>Evidence</h4>
                      <div className="ev">
                        {f.ev != null
                          ? f.ev
                          : (f._live ? 'fetching evidence from run store…' : 'no evidence recorded')}
                      </div>
                      {f.chain && <div className="chain-note">⛓ part of attack chain: {f.chain}</div>}
                      <div className="actions">
                        <button
                          className="btn"
                          onClick={(e) => {
                            e.stopPropagation();
                            showNote(`Re-verify via CLI: challenger verify ${f.fingerprint || f.id}`);
                          }}
                        >
                          ⟳ Re-verify
                        </button>
                        <button
                          className="btn ghost"
                          onClick={(e) => {
                            e.stopPropagation();
                            triggerDownload(
                              `${f.id}.json`,
                              JSON.stringify(f, null, 2),
                              'application/json;charset=utf-8'
                            );
                            showNote(`Exported ${f.id}.json`);
                          }}
                        >
                          ↗ Export JSON
                        </button>
                        <button
                          className="btn ghost"
                          onClick={(e) => {
                            e.stopPropagation();
                            navigate('/#proof');
                          }}
                        >
                          View in dashboard →
                        </button>
                      </div>
                    </div>
                  </div>
                </article>
              );
            })
          )}
        </main>

        <footer>
          <span>Itadori 虎杖 · proof-driven assessment</span>
          <span>binding vow 縛り · kill-chain capped at exploitation confirmation</span>
          <span>re-verify any finding: challenger verify &lt;id&gt;</span>
        </footer>
      </div>

      <div className="live-badge">
        {API.live
          ? `● live — ${RUN.id} · ${hostDisplay}`
          : '○ demo dataset — backend offline (challenger dashboard --port 8000)'}
      </div>

      {toast && (
        <div
          style={{
            position: 'fixed',
            bottom: 24,
            right: 24,
            background: 'var(--ink)',
            color: 'var(--paper)',
            fontFamily: 'var(--mono)',
            fontSize: 11,
            padding: '12px 18px',
            borderRadius: 4,
            zIndex: 99,
          }}
        >
          {toast}
        </div>
      )}
    </div>
  );
}
