#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runBatchOAuthDoctor } from '../packages/mcp-passport-cli/src/doctor.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const SERVERS_FILE = resolve(ROOT, 'scorecard/servers.json');
const OUT_DIR = resolve(ROOT, 'docs/scorecard');
const LATEST_JSON = resolve(OUT_DIR, 'latest.json');
const LATEST_MD = resolve(OUT_DIR, 'README.md');
const LATEST_HTML = resolve(OUT_DIR, 'index.html');
const CLI_PKG = JSON.parse(readFileSync(resolve(ROOT, 'packages/mcp-passport-cli/package.json'), 'utf8'));

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function escapeMd(value) {
  return String(value ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

function rankKey(entry) {
  const tier = entry.summary.fail > 0 ? 2 : entry.summary.warn > 0 ? 1 : 0;
  return [tier, entry.summary.fail, entry.summary.warn, -entry.summary.pass, entry.order];
}

function compareEntries(a, b) {
  const ka = rankKey(a);
  const kb = rankKey(b);
  for (let i = 0; i < ka.length; i++) {
    if (ka[i] !== kb[i]) return ka[i] - kb[i];
  }
  return 0;
}

function checkStatusMap(entry) {
  return Object.fromEntries(entry.checks.map(c => [c.id, c.status]));
}

function computeChanges(prevSnapshot, nextEntries) {
  if (!prevSnapshot || !Array.isArray(prevSnapshot.servers)) return [];
  const prevById = new Map(prevSnapshot.servers.map(s => [s.id, s]));
  const changes = [];

  for (const next of nextEntries) {
    const prev = prevById.get(next.id);
    if (!prev) {
      changes.push({
        id: next.id,
        name: next.name,
        kind: 'added',
        summary: `Added to scorecard (${next.summary.pass}P / ${next.summary.warn}W / ${next.summary.fail}F)`,
      });
      continue;
    }

    const prevChecks = checkStatusMap(prev);
    const nextChecks = checkStatusMap(next);
    const checkDiffs = [];
    for (const check of next.checks) {
      const before = prevChecks[check.id];
      if (before && before !== check.status) {
        checkDiffs.push(`${check.id}: ${before} -> ${check.status}`);
      }
    }
    if (checkDiffs.length > 0) {
      const improved =
        next.summary.fail < prev.summary.fail ||
        (next.summary.fail === prev.summary.fail && next.summary.warn < prev.summary.warn);
      const regressed =
        next.summary.fail > prev.summary.fail ||
        (next.summary.fail === prev.summary.fail && next.summary.warn > prev.summary.warn);
      changes.push({
        id: next.id,
        name: next.name,
        kind: improved ? 'improved' : regressed ? 'regressed' : 'changed',
        summary: checkDiffs.join('; '),
      });
    }
  }
  return changes;
}

function buildSummary(entries) {
  const total = entries.length;
  const clean = entries.filter(e => e.summary.fail === 0 && e.summary.warn === 0).length;
  const withWarnings = entries.filter(e => e.summary.fail === 0 && e.summary.warn > 0).length;
  const withFailures = entries.filter(e => e.summary.fail > 0).length;

  const byCheck = id => {
    const applicable = entries.filter(e => e.checks.some(c => c.id === id));
    return {
      applicable: applicable.length,
      pass: applicable.filter(e => e.checks.find(c => c.id === id)?.status === 'pass').length,
      warn: applicable.filter(e => e.checks.find(c => c.id === id)?.status === 'warn').length,
      fail: applicable.filter(e => e.checks.find(c => c.id === id)?.status === 'fail').length,
    };
  };

  const probedFootprints = entries.map(e => e.toolFootprint).filter(fp => fp?.probed);
  const heavyFootprints = probedFootprints.filter(fp => fp.grade === 'heavy').length;
  const avgTokens =
    probedFootprints.length > 0
      ? Math.round(probedFootprints.reduce((sum, fp) => sum + (fp.estimatedTokens || 0), 0) / probedFootprints.length)
      : 0;

  return {
    total,
    clean,
    withWarnings,
    withFailures,
    metrics: {
      dcrCimd: byCheck('dcr_cimd'),
      trailingSlash: byCheck('trailing_slash'),
      cors: byCheck('cors'),
      httpMethodSemantics: byCheck('http_method_semantics'),
      contextTax: {
        probed: probedFootprints.length,
        heavy: heavyFootprints,
        avgTokens,
      },
    },
  };
}

function shortFootprintMd(fp) {
  if (!fp || !fp.probed) {
    return fp?.reason === 'auth_required' ? 'Auth req.' : '—';
  }
  const tok = fp.estimatedTokens >= 1000
    ? `~${(fp.estimatedTokens / 1000).toFixed(1)}k tok`
    : `~${fp.estimatedTokens} tok`;
  return `${fp.toolCount} tools (${tok})`;
}

function shortStatusMd(status) {
  if (status === 'pass') return 'Pass';
  if (status === 'warn') return 'Warn';
  if (status === 'fail') return '**Fail**';
  return '—';
}

function shortNotes(entry) {
  const issues = entry.checks.filter(c => c.status !== 'pass');
  if (issues.length === 0) return 'All checks passed cleanly';
  return issues
    .slice(0, 3)
    .map(c => {
      if (c.id === 'dcr_cimd') return 'No DCR/CIMD';
      if (c.id === 'trailing_slash') return 'Trailing `/` 404';
      if (c.id === 'cors') return 'CORS preflight gap';
      if (c.id === 'http_method_semantics') return 'GET/405 Allow gap';
      if (c.id === 'www_authenticate') return '401 challenge gap';
      if (c.id === 'rfc9728') return 'RFC 9728 mismatch';
      if (c.id === 'rfc8414') return 'RFC 8414 missing';
      if (c.id === 'pkce') return 'PKCE S256 missing';
      if (c.id === 'refresh_token') return 'No refresh_token';
      if (c.id === 'context_tax') return 'High Context Tax';
      if (c.id === 'tool_annotations') return 'Missing readOnlyHint';
      return c.title;
    })
    .join(' · ');
}

function renderMarkdown(snapshot) {
  const { summary, servers, changes, generatedAt, cliVersion } = snapshot;
  const dateLabel = generatedAt.slice(0, 10);
  const pct = (n, d) => (d > 0 ? `${Math.round((n / d) * 100)}%` : '0%');
  const lines = [
    '# Official Remote MCP OAuth 2.1 Live Scorecard',
    '',
    `*Auto-updated weekly via GitHub Actions using \`mcp-passport-cli v${cliVersion}\` · Last live probe: **${dateLabel}** (\`${generatedAt}\`)*`,
    '',
    '> Interactive dashboard: **[Live Scorecard Page](https://henrymeihao.github.io/mcp-passport/scorecard/)** · Machine-readable data: [latest.json](./latest.json) · Server list: [scorecard/servers.json](../../scorecard/servers.json)',
    '',
    '## Snapshot Summary',
    '',
    `- **Clean Pass (0 fails, 0 warns):** **${summary.clean} / ${summary.total}** (${pct(summary.clean, summary.total)})`,
    `- **Warnings Only (interoperability traps):** **${summary.withWarnings} / ${summary.total}** (${pct(summary.withWarnings, summary.total)})`,
    `- **Hard Failures (missing discovery / DCR / CIMD):** **${summary.withFailures} / ${summary.total}** (${pct(summary.withFailures, summary.total)})`,
    `- **Missing DCR / CIMD:** ${summary.metrics.dcrCimd.fail} / ${summary.metrics.dcrCimd.applicable} endpoints`,
    `- **Trailing-Slash Trap (\`/.well-known/.../mcp/\`):** ${summary.metrics.trailingSlash.warn} / ${summary.metrics.trailingSlash.applicable} path-based endpoints`,
    `- **Browser CORS Preflight Gaps (\`claude.ai\`):** ${summary.metrics.cors.warn} / ${summary.metrics.cors.applicable} endpoints`,
    `- **Streamable-HTTP GET / 405 \`Allow\` Gaps:** ${summary.metrics.httpMethodSemantics.warn} / ${summary.metrics.httpMethodSemantics.applicable} endpoints`,
    ...(summary.metrics.contextTax?.probed > 0
      ? [
          `- **Tool Schema Context Tax (Unauthenticated / Probed):** ${summary.metrics.contextTax.probed} probed, ${summary.metrics.contextTax.heavy} heavy (avg ~${summary.metrics.contextTax.avgTokens} tokens)`,
        ]
      : []),
    '',
  ];

  if (changes.length > 0) {
    lines.push('## What Changed Since Last Run', '');
    for (const ch of changes) {
      const icon = ch.kind === 'improved' ? 'Improved' : ch.kind === 'regressed' ? 'Regressed' : 'Changed';
      lines.push(`- **${escapeMd(ch.name)}** (${icon}): ${escapeMd(ch.summary)}`);
    }
    lines.push('');
  }

  lines.push(
    '## Live Results Table',
    '',
    '| # | Platform | Endpoint | Score (P/W/F) | DCR / CIMD | Trailing `/` | CORS | GET / 405 | Context Tax | Notes |',
    '| :-: | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |'
  );

  servers.forEach((s, idx) => {
    const byId = checkStatusMap(s);
    const score = `**${s.summary.pass} / ${s.summary.warn} / ${s.summary.fail}**`;
    lines.push(
      `| ${idx + 1} | **${escapeMd(s.name)}** | \`${s.url}\` | ${score} | ${shortStatusMd(byId.dcr_cimd)} | ${shortStatusMd(byId.trailing_slash)} | ${shortStatusMd(byId.cors)} | ${shortStatusMd(byId.http_method_semantics)} | ${escapeMd(shortFootprintMd(s.toolFootprint))} | ${escapeMd(shortNotes(s))} |`
    );
  });

  lines.push(
    '',
    '## Reproduce Locally or Use in Your Own CI',
    '',
    '```bash',
    '# Diagnose any single endpoint in 2 seconds (zero install)',
    'npx mcp-passport-cli https://mcp.slack.com/mcp',
    '',
    '# Use as a CI quality gate in GitHub Actions',
    'npx mcp-passport-cli doctor https://your-mcp.example.com/mcp --fail-on fail --markdown >> "$GITHUB_STEP_SUMMARY"',
    '',
    '# Re-run this entire 20-server benchmark',
    'npx mcp-passport-cli doctor --file scorecard/servers.json --format markdown --fail-on never',
    '```',
    '',
    'Want to add an official remote MCP endpoint or correct a URL? Edit [`scorecard/servers.json`](../../scorecard/servers.json) and open a PR.',
    ''
  );

  return lines.join('\n');
}

function renderHtml(snapshot) {
  const safeJson = JSON.stringify(snapshot).replace(/</g, '\\u003c');
  const { summary, generatedAt, cliVersion } = snapshot;
  const dateLabel = generatedAt.slice(0, 10);
  const pct = (n, d) => (d > 0 ? Math.round((n / d) * 100) : 0);

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Remote MCP OAuth 2.1 Live Scorecard · MCP Passport</title>
  <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%23059669'/%3E%3Cpath d='M9 16.5l4.5 4.5L23 11.5' stroke='%23fff' stroke-width='3' fill='none' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E" />
  <meta name="description" content="Weekly automated OAuth 2.1, RFC 9728, RFC 8414, PKCE S256, DCR/CIMD, trailing-slash, CORS, and Streamable-HTTP compliance audit of 20 official remote MCP servers." />
  <style>
    :root {
      color-scheme: light dark;
      --bg: #f8fafc;
      --surface: #ffffff;
      --surface-2: #f1f5f9;
      --border: #e2e8f0;
      --text: #0f172a;
      --muted: #475569;
      --subtle: #64748b;
      --accent: #059669;
      --accent-soft: rgba(5, 150, 105, 0.12);
      --pass-bg: rgba(16, 185, 129, 0.13);
      --pass-fg: #047857;
      --warn-bg: rgba(245, 158, 11, 0.15);
      --warn-fg: #b45309;
      --fail-bg: rgba(239, 68, 68, 0.14);
      --fail-fg: #b91c1c;
      --radius: 12px;
      --shadow: 0 1px 2px rgba(15, 23, 42, 0.05);
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #0b1120;
        --surface: #111827;
        --surface-2: #1e293b;
        --border: #1f2937;
        --text: #f1f5f9;
        --muted: #cbd5e1;
        --subtle: #94a3b8;
        --accent: #10b981;
        --accent-soft: rgba(16, 185, 129, 0.16);
        --pass-bg: rgba(16, 185, 129, 0.18);
        --pass-fg: #34d399;
        --warn-bg: rgba(245, 158, 11, 0.2);
        --warn-fg: #fbbf24;
        --fail-bg: rgba(239, 68, 68, 0.2);
        --fail-fg: #f87171;
        --shadow: 0 1px 3px rgba(0, 0, 0, 0.35);
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }
    a { color: var(--accent); text-decoration: none; }
    a:hover { text-decoration: underline; }
    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 0.85em;
    }
    .wrap {
      max-width: 1120px;
      margin: 0 auto;
      padding: 32px 20px 64px;
    }
    header {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-start;
      gap: 16px;
      margin-bottom: 24px;
    }
    .eyebrow {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      font-size: 12px;
      font-weight: 600;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      color: var(--accent);
      background: var(--accent-soft);
      padding: 4px 10px;
      border-radius: 999px;
      margin-bottom: 10px;
    }
    h1 {
      margin: 0 0 8px;
      font-size: clamp(1.6rem, 3vw, 2.15rem);
      line-height: 1.2;
      letter-spacing: -0.02em;
    }
    .subtitle {
      margin: 0;
      color: var(--muted);
      max-width: 68ch;
      font-size: 0.96rem;
    }
    .header-actions {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      align-items: center;
    }
    .btn {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 8px 14px;
      border-radius: 8px;
      font-size: 0.875rem;
      font-weight: 600;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      cursor: pointer;
    }
    .btn-primary {
      background: var(--accent);
      border-color: var(--accent);
      color: #ffffff;
    }
    .btn:hover { opacity: 0.92; text-decoration: none; }
    .cards {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
      gap: 12px;
      margin-bottom: 22px;
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 16px;
      box-shadow: var(--shadow);
    }
    .card-label {
      font-size: 0.78rem;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--subtle);
      margin-bottom: 6px;
    }
    .card-value {
      font-size: 1.7rem;
      font-weight: 700;
      letter-spacing: -0.02em;
    }
    .card-sub {
      font-size: 0.82rem;
      color: var(--muted);
      margin-top: 4px;
    }
    .changes-banner {
      background: var(--surface);
      border: 1px solid var(--border);
      border-left: 4px solid var(--accent);
      border-radius: var(--radius);
      padding: 14px 16px;
      margin-bottom: 20px;
    }
    .changes-banner h2 {
      margin: 0 0 6px;
      font-size: 0.95rem;
    }
    .changes-banner ul {
      margin: 0;
      padding-left: 18px;
      font-size: 0.88rem;
      color: var(--muted);
    }
    .toolbar {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      margin-bottom: 14px;
    }
    .filters {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
    }
    .pill {
      padding: 6px 12px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--muted);
      font-size: 0.82rem;
      font-weight: 600;
      cursor: pointer;
    }
    .pill[aria-pressed="true"] {
      background: var(--accent);
      border-color: var(--accent);
      color: #ffffff;
    }
    .search {
      padding: 7px 12px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      font-size: 0.88rem;
      min-width: 220px;
    }
    .table-wrap {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      overflow-x: auto;
      box-shadow: var(--shadow);
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.88rem;
    }
    th {
      text-align: left;
      padding: 12px 14px;
      font-size: 0.76rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--subtle);
      border-bottom: 1px solid var(--border);
      background: var(--surface-2);
      white-space: nowrap;
    }
    td {
      padding: 12px 14px;
      border-bottom: 1px solid var(--border);
      vertical-align: middle;
    }
    tr.data-row {
      cursor: pointer;
      transition: background 0.12s ease;
    }
    tr.data-row:hover { background: var(--surface-2); }
    tr.data-row:focus-visible { outline: 2px solid var(--accent); outline-offset: -2px; }
    tr.detail-row td {
      background: var(--surface-2);
      padding: 16px 18px;
    }
    .platform-name { font-weight: 700; display: block; }
    .platform-meta { font-size: 0.78rem; color: var(--subtle); }
    .badge {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 700;
      white-space: nowrap;
    }
    .badge-pass { background: var(--pass-bg); color: var(--pass-fg); }
    .badge-warn { background: var(--warn-bg); color: var(--warn-fg); }
    .badge-fail { background: var(--fail-bg); color: var(--fail-fg); }
    .badge-na { background: transparent; color: var(--subtle); font-weight: 500; }
    .score-num { font-variant-numeric: tabular-nums; font-weight: 700; white-space: nowrap; }
    .checks-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
      gap: 10px;
      margin-bottom: 12px;
    }
    .check-item {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 12px;
    }
    .check-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
      margin-bottom: 4px;
      font-weight: 600;
      font-size: 0.82rem;
    }
    .check-detail {
      font-size: 0.79rem;
      color: var(--muted);
      word-break: break-word;
    }
    .repro-bar {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 10px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 8px 12px;
      font-size: 0.82rem;
    }
    .copy-btn {
      padding: 4px 10px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--text);
      font-size: 0.78rem;
      font-weight: 600;
      cursor: pointer;
    }
    .cta-box {
      margin-top: 28px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 20px;
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
      gap: 18px;
    }
    .cta-box h3 { margin: 0 0 6px; font-size: 1rem; }
    .cta-box p { margin: 0 0 10px; color: var(--muted); font-size: 0.88rem; }
    pre {
      margin: 0;
      padding: 10px 12px;
      border-radius: 8px;
      background: var(--surface-2);
      border: 1px solid var(--border);
      overflow-x: auto;
      font-size: 0.8rem;
    }
    footer {
      margin-top: 28px;
      font-size: 0.82rem;
      color: var(--subtle);
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 12px;
    }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <div class="eyebrow">Live Weekly Benchmark · mcp-passport-cli v${escapeHtml(cliVersion)}</div>
        <h1>Official Remote MCP OAuth 2.1 Scorecard</h1>
        <p class="subtitle">
          Automated weekly live probes of <strong>${summary.total}</strong> official first-party remote MCP servers for RFC 9728, RFC 8414, PKCE S256, DCR/CIMD, trailing-slash tolerance, browser CORS preflight, and Streamable-HTTP GET/405 semantics. Click any row to inspect all checks.
        </p>
      </div>
      <div class="header-actions">
        <a class="btn" href="./latest.json">JSON Data</a>
        <a class="btn" href="https://github.com/henrymeihao/mcp-passport/blob/main/scorecard/servers.json">Add / Fix Server</a>
        <a class="btn btn-primary" href="https://github.com/henrymeihao/mcp-passport">GitHub · MCP Passport</a>
      </div>
    </header>

    <section class="cards" aria-label="Summary metrics">
      <div class="card">
        <div class="card-label">Clean Pass</div>
        <div class="card-value" style="color: var(--pass-fg)">${summary.clean} / ${summary.total}</div>
        <div class="card-sub">${pct(summary.clean, summary.total)}% pass with 0 warns, 0 fails</div>
      </div>
      <div class="card">
        <div class="card-label">Hard Failures</div>
        <div class="card-value" style="color: var(--fail-fg)">${summary.withFailures} / ${summary.total}</div>
        <div class="card-sub">${summary.metrics.dcrCimd.fail} lack DCR &amp; CIMD registration</div>
      </div>
      <div class="card">
        <div class="card-label">Trailing-Slash Trap</div>
        <div class="card-value" style="color: var(--warn-fg)">${summary.metrics.trailingSlash.warn} / ${summary.metrics.trailingSlash.applicable}</div>
        <div class="card-sub">${pct(summary.metrics.trailingSlash.warn, summary.metrics.trailingSlash.applicable)}% of path endpoints 404 on <code>/</code></div>
      </div>
      <div class="card">
        <div class="card-label">Browser CORS Gaps</div>
        <div class="card-value" style="color: var(--warn-fg)">${summary.metrics.cors.warn} / ${summary.metrics.cors.applicable}</div>
        <div class="card-sub">${pct(summary.metrics.cors.warn, summary.metrics.cors.applicable)}% block <code>claude.ai</code> preflight</div>
      </div>
      <div class="card">
        <div class="card-label">GET / 405 Allow Gaps</div>
        <div class="card-value" style="color: var(--warn-fg)">${summary.metrics.httpMethodSemantics.warn} / ${summary.metrics.httpMethodSemantics.applicable}</div>
        <div class="card-sub">RFC 9110 Streamable-HTTP GET probe</div>
      </div>
    </section>

    <div id="changes-root"></div>

    <div class="toolbar">
      <div class="filters" role="group" aria-label="Filter servers">
        <button class="pill" data-filter="all" aria-pressed="true">All (${summary.total})</button>
        <button class="pill" data-filter="clean" aria-pressed="false">Clean Pass (${summary.clean})</button>
        <button class="pill" data-filter="warn" aria-pressed="false">Warnings Only (${summary.withWarnings})</button>
        <button class="pill" data-filter="fail" aria-pressed="false">Hard Fail (${summary.withFailures})</button>
        <button class="pill" data-filter="no-dcr" aria-pressed="false">No DCR/CIMD (${summary.metrics.dcrCimd.fail})</button>
        <button class="pill" data-filter="slash" aria-pressed="false">Trailing / Trap (${summary.metrics.trailingSlash.warn})</button>
        <button class="pill" data-filter="cors" aria-pressed="false">CORS Gap (${summary.metrics.cors.warn})</button>
      </div>
      <input id="search-input" class="search" type="search" placeholder="Filter by platform or URL..." aria-label="Filter by platform or URL" />
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>#</th>
            <th>Platform</th>
            <th>Score (P/W/F)</th>
            <th>DCR / CIMD</th>
            <th>Trailing /</th>
            <th>CORS</th>
            <th>GET / 405</th>
            <th>Context Tax</th>
            <th>Key Finding</th>
          </tr>
        </thead>
        <tbody id="scorecard-body"></tbody>
      </table>
    </div>

    <section class="cta-box">
      <div>
        <h3>Run as a CI Quality Gate (Zero Install)</h3>
        <p>Audit your own remote MCP server locally or gate PRs in GitHub Actions with <code>mcp-passport-cli</code>:</p>
        <pre><code>npx mcp-passport-cli doctor https://your-mcp.example.com/mcp \\
  --fail-on fail --markdown &gt;&gt; "$GITHUB_STEP_SUMMARY"</code></pre>
      </div>
      <div>
        <h3>Need to Bridge Non-DCR Servers or Multi-Account Logins?</h3>
        <p>Deploy <strong>MCP Passport</strong> on Cloudflare Workers free tier for isolated per-account aliases, Entra/Slack DCR bridging, rotating refresh-token renewal, and fail-closed read-only guardrails.</p>
        <a class="btn btn-primary" href="https://github.com/henrymeihao/mcp-passport">Explore MCP Passport &rarr;</a>
      </div>
    </section>

    <footer>
      <span>Last live probe: <strong>${escapeHtml(dateLabel)}</strong> (<code>${escapeHtml(generatedAt)}</code>)</span>
      <span>MIT License · Built with <a href="https://www.npmjs.com/package/mcp-passport-cli">mcp-passport-cli</a></span>
    </footer>
  </div>

  <script>
    const SNAPSHOT = ${safeJson};
    let activeFilter = 'all';
    let searchTerm = '';
    const expandedIds = new Set();

    function esc(v) {
      return String(v ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
    }

    function badge(status) {
      if (status === 'pass') return '<span class="badge badge-pass">Pass</span>';
      if (status === 'warn') return '<span class="badge badge-warn">Warn</span>';
      if (status === 'fail') return '<span class="badge badge-fail">Fail</span>';
      return '<span class="badge badge-na">&mdash;</span>';
    }

    function checkMap(server) {
      const m = {};
      for (const c of server.checks) m[c.id] = c;
      return m;
    }

    function findingSummary(server) {
      const issues = server.checks.filter(c => c.status !== 'pass');
      if (!issues.length) return 'All checks passed cleanly';
      return issues.slice(0, 3).map(c => {
        if (c.id === 'dcr_cimd') return 'No DCR/CIMD';
        if (c.id === 'trailing_slash') return 'Trailing / 404';
        if (c.id === 'cors') return 'CORS gap';
        if (c.id === 'http_method_semantics') return 'GET/405 Allow gap';
        if (c.id === 'www_authenticate') return '401 challenge gap';
        if (c.id === 'rfc9728') return 'RFC 9728 mismatch';
        if (c.id === 'rfc8414') return 'RFC 8414 missing';
        return c.title;
      }).join(' · ');
    }

    function matchesFilter(server) {
      const m = checkMap(server);
      if (activeFilter === 'clean' && !(server.summary.fail === 0 && server.summary.warn === 0)) return false;
      if (activeFilter === 'warn' && !(server.summary.fail === 0 && server.summary.warn > 0)) return false;
      if (activeFilter === 'fail' && server.summary.fail === 0) return false;
      if (activeFilter === 'no-dcr' && m.dcr_cimd?.status !== 'fail') return false;
      if (activeFilter === 'slash' && m.trailing_slash?.status !== 'warn') return false;
      if (activeFilter === 'cors' && m.cors?.status !== 'warn') return false;
      if (searchTerm) {
        const hay = (server.name + ' ' + server.url + ' ' + (server.category || '')).toLowerCase();
        if (!hay.includes(searchTerm)) return false;
      }
      return true;
    }

    function renderChanges() {
      const root = document.getElementById('changes-root');
      if (!SNAPSHOT.changes || SNAPSHOT.changes.length === 0) {
        root.innerHTML = '';
        return;
      }
      const items = SNAPSHOT.changes
        .map(ch => '<li><strong>' + esc(ch.name) + '</strong> (' + esc(ch.kind) + '): ' + esc(ch.summary) + '</li>')
        .join('');
      root.innerHTML = '<section class="changes-banner"><h2>What Changed Since Last Probe</h2><ul>' + items + '</ul></section>';
    }

    function footprintCell(fp) {
      if (!fp || !fp.probed) {
        return '<span class="badge badge-na">' + (fp?.reason === 'auth_required' ? 'Auth req.' : '&mdash;') + '</span>';
      }
      const tok = fp.estimatedTokens >= 1000
        ? '~' + (fp.estimatedTokens / 1000).toFixed(1) + 'k tok'
        : '~' + fp.estimatedTokens + ' tok';
      const cls = fp.grade === 'heavy' ? 'badge-warn' : 'badge-pass';
      return '<span class="badge ' + cls + '">' + fp.toolCount + ' tools · ' + tok + '</span>';
    }

    function renderTable() {
      const tbody = document.getElementById('scorecard-body');
      const rows = SNAPSHOT.servers.filter(matchesFilter);
      if (!rows.length) {
        tbody.innerHTML = '<tr><td colspan="9" style="text-align:center;color:var(--subtle);padding:24px;">No matching servers.</td></tr>';
        return;
      }

      const html = [];
      rows.forEach((s, idx) => {
        const m = checkMap(s);
        const isOpen = expandedIds.has(s.id);
        const scoreColor = s.summary.fail > 0 ? 'var(--fail-fg)' : s.summary.warn > 0 ? 'var(--warn-fg)' : 'var(--pass-fg)';
        html.push(
          '<tr class="data-row" tabindex="0" data-id="' + esc(s.id) + '" aria-expanded="' + isOpen + '">' +
            '<td>' + (idx + 1) + '</td>' +
            '<td><span class="platform-name">' + esc(s.name) + '</span><span class="platform-meta"><code>' + esc(s.url) + '</code></span></td>' +
            '<td class="score-num" style="color:' + scoreColor + '">' + s.summary.pass + ' / ' + s.summary.warn + ' / ' + s.summary.fail + '</td>' +
            '<td>' + badge(m.dcr_cimd?.status) + '</td>' +
            '<td>' + badge(m.trailing_slash?.status) + '</td>' +
            '<td>' + badge(m.cors?.status) + '</td>' +
            '<td>' + badge(m.http_method_semantics?.status) + '</td>' +
            '<td>' + footprintCell(s.toolFootprint) + '</td>' +
            '<td style="color:var(--muted);font-size:0.82rem;">' + esc(findingSummary(s)) + '</td>' +
          '</tr>'
        );

        if (isOpen) {
          const checkCards = s.checks.map(c =>
            '<div class="check-item">' +
              '<div class="check-head"><span>' + esc(c.title) + '</span>' + badge(c.status) + '</div>' +
              '<div class="check-detail">' + esc(c.detail) + '</div>' +
            '</div>'
          ).join('');
          const fpNote = s.toolFootprint?.probed
            ? '<div class="repro-bar" style="margin-bottom:10px"><span><strong>Context Tax:</strong> ' + s.toolFootprint.toolCount + ' tools · ' + (s.toolFootprint.totalBytes / 1024).toFixed(1) + ' KB (~' + s.toolFootprint.estimatedTokens + ' tokens) · readOnlyHint ' + Math.round((s.toolFootprint.annotationsCoverage || 0) * 100) + '%</span></div>'
            : '<div class="repro-bar" style="margin-bottom:10px"><span><strong>Context Tax:</strong> Pass <code>--bearer "$TOKEN"</code> to audit authenticated <code>tools/list</code> schema size.</span></div>';
          const cmd = 'npx mcp-passport-cli ' + s.url;
          html.push(
            '<tr class="detail-row"><td colspan="9">' +
              '<div class="checks-grid">' + checkCards + '</div>' +
              fpNote +
              '<div class="repro-bar">' +
                '<span>Reproduce live: <code>' + esc(cmd) + '</code></span>' +
                '<button type="button" class="copy-btn" data-copy="' + esc(cmd) + '">Copy CLI Command</button>' +
              '</div>' +
            '</td></tr>'
          );
        }
      });

      tbody.innerHTML = html.join('');
    }

    document.querySelectorAll('.pill').forEach(btn => {
      btn.addEventListener('click', () => {
        activeFilter = btn.dataset.filter;
        document.querySelectorAll('.pill').forEach(b => b.setAttribute('aria-pressed', String(b === btn)));
        renderTable();
      });
    });

    document.getElementById('search-input').addEventListener('input', e => {
      searchTerm = e.target.value.trim().toLowerCase();
      renderTable();
    });

    document.getElementById('scorecard-body').addEventListener('click', async e => {
      const copyBtn = e.target.closest('.copy-btn');
      if (copyBtn) {
        e.stopPropagation();
        try {
          await navigator.clipboard.writeText(copyBtn.dataset.copy);
          copyBtn.textContent = 'Copied!';
          setTimeout(() => { copyBtn.textContent = 'Copy CLI Command'; }, 1400);
        } catch {}
        return;
      }
      const row = e.target.closest('tr.data-row');
      if (!row) return;
      const id = row.dataset.id;
      if (expandedIds.has(id)) expandedIds.delete(id);
      else expandedIds.add(id);
      renderTable();
    });

    document.getElementById('scorecard-body').addEventListener('keydown', e => {
      if (e.key !== 'Enter' && e.key !== ' ') return;
      const row = e.target.closest('tr.data-row');
      if (!row) return;
      e.preventDefault();
      const id = row.dataset.id;
      if (expandedIds.has(id)) expandedIds.delete(id);
      else expandedIds.add(id);
      renderTable();
      const next = document.querySelector('tr.data-row[data-id="' + CSS.escape(id) + '"]');
      if (next) next.focus();
    });

    renderChanges();
    renderTable();
  </script>
</body>
</html>
`;
}

async function main() {
  const renderOnly = process.argv.includes('--render-only');
  if (renderOnly) {
    if (!existsSync(LATEST_JSON)) throw new Error(`Missing ${LATEST_JSON}; run without --render-only first.`);
    const snapshot = JSON.parse(readFileSync(LATEST_JSON, 'utf8'));
    writeFileSync(LATEST_MD, renderMarkdown(snapshot), 'utf8');
    writeFileSync(LATEST_HTML, renderHtml(snapshot), 'utf8');
    console.log(`Rendered Markdown & HTML from ${LATEST_JSON}.`);
    return;
  }

  const manifest = JSON.parse(readFileSync(SERVERS_FILE, 'utf8'));
  const prevSnapshot = existsSync(LATEST_JSON) ? JSON.parse(readFileSync(LATEST_JSON, 'utf8')) : null;

  console.log(`Auditing ${manifest.servers.length} official remote MCP servers with mcp-passport-cli v${CLI_PKG.version}...`);
  const rawResults = await runBatchOAuthDoctor(manifest.servers, {
    concurrency: 4,
    timeoutMs: 10000,
    retries: 2,
  });

  const entries = manifest.servers
    .map((meta, idx) => {
      const r = rawResults[idx];
      return {
        id: meta.id,
        name: meta.name,
        url: meta.url,
        category: meta.category,
        order: idx,
        probedAt: r.probedAt,
        durationMs: r.durationMs,
        mcpStatus: r.mcpStatus,
        summary: r.summary,
        checks: r.checks,
        fixes: r.fixes,
        toolFootprint: r.metadata?.toolFootprint || { probed: false, reason: 'unavailable' },
      };
    })
    .sort(compareEntries)
    .map(({ order, ...rest }) => rest);

  const generatedAt = new Date().toISOString();
  const summary = buildSummary(entries);
  const changes = computeChanges(prevSnapshot, entries);

  const prevHistory = Array.isArray(prevSnapshot?.history) ? prevSnapshot.history : [];
  const today = generatedAt.slice(0, 10);
  const historyEntry = {
    date: today,
    total: summary.total,
    clean: summary.clean,
    withWarnings: summary.withWarnings,
    withFailures: summary.withFailures,
  };
  const history = [...prevHistory.filter(h => h.date !== today), historyEntry].slice(-52);

  const snapshot = {
    generatedAt,
    cliVersion: CLI_PKG.version,
    summary,
    changes,
    history,
    servers: entries,
  };

  mkdirSync(OUT_DIR, { recursive: true });
  writeFileSync(LATEST_JSON, `${JSON.stringify(snapshot, null, 2)}\n`, 'utf8');
  writeFileSync(LATEST_MD, renderMarkdown(snapshot), 'utf8');
  writeFileSync(LATEST_HTML, renderHtml(snapshot), 'utf8');

  console.log(
    `Scorecard updated: ${summary.clean}/${summary.total} clean pass, ${summary.withWarnings} warn-only, ${summary.withFailures} hard fail (${changes.length} changes).`
  );
}

await main();
