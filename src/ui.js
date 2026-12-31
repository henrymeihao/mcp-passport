export function htmlEscape(value) {
  return String(value ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
}

const BASE_CSS = `
:root {
  --bg: #0b0f17;
  --panel: #121826;
  --panel-2: #182032;
  --border: #263147;
  --text: #e6edf7;
  --muted: #94a3b8;
  --accent: #10b981;
  --accent-hover: #059669;
  --blue: #38bdf8;
  --warn: #f59e0b;
  --danger: #ef4444;
  --radius: 12px;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font: 14px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
  background: radial-gradient(circle at top right, #132238 0%, var(--bg) 52%);
  color: var(--text);
  min-height: 100vh;
}
a { color: var(--blue); text-decoration: none; }
a:hover { text-decoration: underline; }
a.btn:hover { text-decoration: none; }
code, pre { font-family: var(--mono); font-size: 12.5px; }
.wrap { max-width: 1120px; margin: 0 auto; padding: 28px 20px 64px; }
.card {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 20px;
}
.topbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  margin-bottom: 24px;
  flex-wrap: wrap;
}
.brand { display: flex; align-items: center; gap: 12px; }
.logo {
  width: 38px; height: 38px; border-radius: 10px;
  background: linear-gradient(135deg, #10b981, #0ea5e9);
  display: grid; place-items: center; font-weight: 800; color: #051218; font-size: 16px;
}
.brand h1 { margin: 0; font-size: 20px; letter-spacing: -0.02em; }
.brand p { margin: 2px 0 0; color: var(--muted); font-size: 12.5px; }
.stats {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
  gap: 12px;
  margin-bottom: 20px;
}
.stat {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 14px 16px;
}
.stat .k { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }
.stat .v { font-size: 24px; font-weight: 700; margin-top: 4px; }
.tabs { display: flex; gap: 8px; margin-bottom: 18px; border-bottom: 1px solid var(--border); padding-bottom: 10px; flex-wrap: wrap; }
.tab {
  background: transparent; color: var(--muted); border: 1px solid transparent;
  padding: 8px 14px; border-radius: 8px; cursor: pointer; font-weight: 600; font-size: 13.5px;
}
.tab.active { background: var(--panel-2); color: var(--text); border-color: var(--border); }
.btn {
  display: inline-flex; align-items: center; justify-content: center; gap: 6px;
  padding: 8px 14px; border-radius: 8px; border: 1px solid transparent;
  background: var(--accent); color: #04130d; font-weight: 600; font-size: 13px; cursor: pointer;
}
.btn:hover { background: var(--accent-hover); color: #fff; }
.btn.secondary { background: var(--panel-2); color: var(--text); border-color: var(--border); }
.btn.secondary:hover { background: #222d44; }
.btn.danger { background: rgba(239,68,68,.15); color: #fca5a5; border-color: rgba(239,68,68,.35); }
.btn.danger:hover { background: var(--danger); color: #fff; }
.btn.sm { padding: 5px 10px; font-size: 12px; }
.badge {
  display: inline-flex; align-items: center; gap: 5px;
  padding: 2px 8px; border-radius: 999px; font-size: 11.5px; font-weight: 600;
  border: 1px solid var(--border); background: var(--panel-2); color: var(--muted);
}
.badge.ok { background: rgba(16,185,129,.14); color: #6ee7b7; border-color: rgba(16,185,129,.35); }
.badge.warn { background: rgba(245,158,11,.14); color: #fcd34d; border-color: rgba(245,158,11,.35); }
.badge.err { background: rgba(239,68,68,.14); color: #fca5a5; border-color: rgba(239,68,68,.35); }
.badge.info { background: rgba(56,189,248,.14); color: #7dd3fc; border-color: rgba(56,189,248,.35); }
.grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 14px; }
label.field { display: block; margin-bottom: 12px; }
label.field span { display: block; font-size: 12px; color: var(--muted); margin-bottom: 5px; font-weight: 600; }
input[type=text], input[type=password], input[type=url], select, textarea {
  width: 100%; padding: 9px 11px; border-radius: 8px; border: 1px solid var(--border);
  background: #0d1320; color: var(--text); font: inherit;
}
input:focus, select:focus, textarea:focus { outline: 2px solid rgba(16,185,129,.45); border-color: var(--accent); }
.alias-list { display: grid; gap: 14px; }
.alias-card {
  background: var(--panel); border: 1px solid var(--border); border-radius: var(--radius); padding: 16px 18px;
}
.alias-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.alias-title { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.alias-title strong { font-size: 16px; }
.alias-meta { color: var(--muted); font-size: 12.5px; margin-top: 6px; word-break: break-all; }
.alias-actions { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 12px; }
.codebox {
  background: #080c14; border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px;
  overflow-x: auto; margin: 8px 0 0; color: #cbd5e1; white-space: pre-wrap; word-break: break-all;
}
.notice {
  padding: 11px 14px; border-radius: 9px; margin-bottom: 16px; font-size: 13px;
  border: 1px solid rgba(56,189,248,.35); background: rgba(56,189,248,.1); color: #bae6fd;
}
.notice.warn { border-color: rgba(245,158,11,.4); background: rgba(245,158,11,.12); color: #fde68a; }
.notice.err { border-color: rgba(239,68,68,.4); background: rgba(239,68,68,.12); color: #fecaca; }
.notice.ok { border-color: rgba(16,185,129,.4); background: rgba(16,185,129,.12); color: #a7f3d0; }
.hidden { display: none !important; }
table { width: 100%; border-collapse: collapse; margin-top: 10px; }
th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); font-size: 13px; }
th { color: var(--muted); font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.04em; }
.auth-box { max-width: 580px; margin: 9vh auto; }
.row-inline { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.check-inline { display: inline-flex; align-items: center; gap: 8px; cursor: pointer; font-size: 13px; color: var(--text); }
.check-inline input[type=checkbox] { width: auto; flex: 0 0 auto; margin: 0; }
`;

export function renderPage({ title, body, headers = new Headers(), status = 200, script = '', formAction = "'self'" }) {
  headers.set('Content-Type', 'text/html; charset=utf-8');
  headers.set('Cache-Control', 'no-store');
  headers.set('Referrer-Policy', 'same-origin');
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('X-Frame-Options', 'DENY');
  headers.set(
    'Content-Security-Policy',
    `default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action ${formAction}; base-uri 'none'; frame-ancestors 'none'`
  );
  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>${htmlEscape(title)}</title>
  <style>${BASE_CSS}</style>
</head>
<body>
${body}
${script ? `<script>${script}</script>` : ''}
</body>
</html>`;
  return new Response(html, { status, headers });
}

export function renderLandingPage(origin, aliasCount, bundleCount = 0) {
  return renderPage({
    title: 'MCP Passport · Personal MCP Identity Hub',
    body: `
    <div class="wrap auth-box">
      <div class="card">
        <div class="brand" style="margin-bottom:16px">
          <div class="logo">MP</div>
          <div>
            <h1>MCP Passport</h1>
            <p>Personal MCP Multi-Account Alias, Progressive Disclosure &amp; OAuth 2.1 Gateway</p>
          </div>
        </div>
        <p style="color:var(--muted);margin-top:0">
          Host multiple accounts for the same remote MCP (work + personal), share one upstream login across Claude, Codex, Cursor, and ChatGPT, collapse large toolsets via progressive disclosure, aggregate aliases into unified Hub bundles, and keep refresh tokens alive server-side.
        </p>
        <div class="codebox">Origin: ${htmlEscape(origin)}
Configured Aliases: ${aliasCount} · Unified Bundles: ${bundleCount}
Alias Endpoint Pattern:  ${htmlEscape(origin)}/a/&lt;alias&gt;/mcp
Bundle Hub Pattern:      ${htmlEscape(origin)}/bundle/&lt;bundle&gt;/mcp</div>
        <div class="row-inline" style="margin-top:18px">
          <a class="btn" href="/admin">Open Admin Dashboard</a>
          <a class="btn secondary" href="/health">Health JSON</a>
          <a class="btn secondary" href="/.well-known/oauth-authorization-server">RFC 8414 Metadata</a>
        </div>
      </div>
    </div>`,
  });
}

export function renderAdminLoginPage(errorMsg = '') {
  return renderPage({
    title: 'Sign in · MCP Passport Admin',
    body: `
    <div class="wrap auth-box">
      <div class="card">
        <div class="brand" style="margin-bottom:16px">
          <div class="logo">MP</div>
          <div>
            <h1>MCP Passport Admin</h1>
            <p>Sign in with your Worker's OWNER_LOGIN_SECRET</p>
          </div>
        </div>
        ${errorMsg ? `<div class="notice err">${htmlEscape(errorMsg)}</div>` : ''}
        <form method="post" action="/admin/login">
          <input type="text" name="username" value="passport-owner" autocomplete="username" readonly tabindex="-1" aria-hidden="true" style="position:absolute;left:-9999px;width:1px;height:1px;opacity:0">
          <label class="field">
            <span>Owner Login Secret</span>
            <input type="password" name="owner_secret" maxlength="256" autocomplete="current-password" required autofocus placeholder="Enter OWNER_LOGIN_SECRET">
          </label>
          <button class="btn" type="submit" style="width:100%">Unlock Identity Hub</button>
        </form>
      </div>
    </div>`,
  });
}

export function renderConsentPage({
  alias,
  connection,
  clientName,
  clientDomain,
  redirectUri,
  redirectIsLoopback,
  handle,
  headers,
  formAction,
}) {
  const statusClass = connection?.status === 'connected' || connection?.status === 'ready' ? 'ok' : 'warn';
  const statusLabel =
    connection?.status === 'connected'
      ? 'Upstream linked (zero extra IdP login needed)'
      : connection?.status === 'ready'
        ? 'No upstream auth required'
        : 'Upstream not yet linked — link in /admin after approving';

  return renderPage({
    title: `Authorize ${alias.label} · MCP Passport`,
    headers,
    formAction,
    body: `
    <div class="wrap auth-box">
      <div class="card">
        <div class="brand" style="margin-bottom:14px">
          <div class="logo">MP</div>
          <div>
            <h1>Authorize MCP Client</h1>
            <p>Target Alias: <strong>${htmlEscape(alias.label)}</strong> (<code>${htmlEscape(alias.slug)}</code>)</p>
          </div>
        </div>
        <div class="row-inline" style="margin-bottom:12px">
          <span class="badge ${statusClass}">${htmlEscape(statusLabel)}</span>
          <span class="badge info">Prefix: ${htmlEscape(alias.toolPrefix || '(none)')}</span>
          ${alias.disclosure?.mode === 'progressive' ? '<span class="badge info">Progressive Disclosure</span>' : ''}
          ${alias.policy?.readOnly ? '<span class="badge ok">Read-Only Enforced</span>' : '<span class="badge warn">Read &amp; Write</span>'}
        </div>
        <p style="margin:8px 0"><strong>Client:</strong> ${htmlEscape(clientName)}${clientDomain ? ` <small style="color:var(--muted)">(${htmlEscape(clientDomain)})</small>` : ''}</p>
        <p style="margin:8px 0;word-break:break-all"><strong>Redirect URI:</strong> <code>${htmlEscape(redirectUri)}</code></p>
        <p style="margin:8px 0;word-break:break-all"><strong>Upstream MCP:</strong> <code>${htmlEscape(alias.upstreamUrl)}</code></p>
        ${
          redirectIsLoopback
            ? '<div class="notice warn"><strong>Loopback redirect detected:</strong> approve only if you initiated login from your local CLI/IDE (Claude Code / Codex / Cursor).</div>'
            : ''
        }
        <form method="post" action="/authorize" style="margin-top:16px">
          <input type="hidden" name="handle" value="${htmlEscape(handle)}">
          <input type="hidden" name="alias_slug" value="${htmlEscape(alias.slug)}">
          <input type="text" name="username" value="passport-owner" autocomplete="username" readonly tabindex="-1" aria-hidden="true" style="position:absolute;left:-9999px;width:1px;height:1px;opacity:0">
          <label class="field">
            <span>Owner Login Secret</span>
            <input type="password" name="owner_secret" maxlength="256" autocomplete="current-password" required autofocus placeholder="Enter OWNER_LOGIN_SECRET">
          </label>
          <div class="row-inline">
            <button class="btn" type="submit" name="decision" value="approve">Approve Client Access</button>
            <button class="btn secondary" type="submit" name="decision" value="deny">Deny</button>
          </div>
        </form>
      </div>
    </div>`,
  });
}

export function renderBundleConsentPage({
  bundle,
  members = [],
  clientName,
  clientDomain,
  redirectUri,
  redirectIsLoopback,
  handle,
  headers,
  formAction,
}) {
  const mode = bundle.disclosure?.mode === 'passthrough' ? 'Passthrough' : 'Progressive Disclosure';
  const memberRows = members
    .map(m => {
      if (m.missing) {
        return `<li><code>${htmlEscape(m.slug)}</code> <span class="badge err">Missing</span></li>`;
      }
      const st = m.connection?.status || 'disconnected';
      const stCls = st === 'connected' || st === 'ready' ? 'ok' : 'warn';
      return `<li style="margin:4px 0"><strong>${htmlEscape(m.label)}</strong> (<code>${htmlEscape(m.slug)}</code>) ` +
        `<span class="badge ${stCls}">${htmlEscape(st)}</span> ` +
        `${m.readOnly ? '<span class="badge ok">Read-Only</span>' : '<span class="badge warn">Read &amp; Write</span>'}` +
        `${m.enabled === false ? ' <span class="badge err">Disabled</span>' : ''}</li>`;
    })
    .join('');

  return renderPage({
    title: `Authorize Bundle ${bundle.label} · MCP Passport`,
    headers,
    formAction,
    body: `
    <div class="wrap auth-box">
      <div class="card">
        <div class="brand" style="margin-bottom:14px">
          <div class="logo">MP</div>
          <div>
            <h1>Authorize Unified MCP Hub</h1>
            <p>Target Bundle: <strong>${htmlEscape(bundle.label)}</strong> (<code>/bundle/${htmlEscape(bundle.slug)}/mcp</code>)</p>
          </div>
        </div>
        <div class="row-inline" style="margin-bottom:12px">
          <span class="badge info">${htmlEscape(mode)}</span>
          <span class="badge">${members.length} Member Alias(es)</span>
        </div>
        <p style="margin:8px 0"><strong>Client:</strong> ${htmlEscape(clientName)}${clientDomain ? ` <small style="color:var(--muted)">(${htmlEscape(clientDomain)})</small>` : ''}</p>
        <p style="margin:8px 0;word-break:break-all"><strong>Redirect URI:</strong> <code>${htmlEscape(redirectUri)}</code></p>
        <div style="margin:10px 0">
          <strong>Included Aliases (per-alias OAuth &amp; policy isolation enforced):</strong>
          <ul style="margin:6px 0 0;padding-left:18px">${memberRows}</ul>
        </div>
        ${
          redirectIsLoopback
            ? '<div class="notice warn"><strong>Loopback redirect detected:</strong> approve only if you initiated login from your local CLI/IDE (Claude Code / Codex / Cursor).</div>'
            : ''
        }
        <form method="post" action="/authorize" style="margin-top:16px">
          <input type="hidden" name="handle" value="${htmlEscape(handle)}">
          <input type="hidden" name="bundle_slug" value="${htmlEscape(bundle.slug)}">
          <input type="text" name="username" value="passport-owner" autocomplete="username" readonly tabindex="-1" aria-hidden="true" style="position:absolute;left:-9999px;width:1px;height:1px;opacity:0">
          <label class="field">
            <span>Owner Login Secret</span>
            <input type="password" name="owner_secret" maxlength="256" autocomplete="current-password" required autofocus placeholder="Enter OWNER_LOGIN_SECRET">
          </label>
          <div class="row-inline">
            <button class="btn" type="submit" name="decision" value="approve">Approve Hub Access</button>
            <button class="btn secondary" type="submit" name="decision" value="deny">Deny</button>
          </div>
        </form>
      </div>
    </div>`,
  });
}

export function renderAuthErrorPage(message, status = 400, headers = new Headers()) {
  if (status >= 400) headers.set('Referrer-Policy', 'no-referrer');
  return renderPage({
    title: 'Authorization Error · MCP Passport',
    status,
    headers,
    body: `
    <div class="wrap auth-box">
      <div class="card">
        <h1 style="margin-top:0">Authorization Error</h1>
        <div class="notice err">${htmlEscape(message)}</div>
        <p style="color:var(--muted);margin-bottom:0">Return to your MCP client and restart the connection, or inspect this alias in <a href="/admin">/admin</a>.</p>
      </div>
    </div>`,
  });
}

export function renderAdminDashboard({ origin, flash = '' }) {
  const script = `
const ORIGIN = ${JSON.stringify(origin)};
let state = { aliases: [], bundles: [], grants: [], clients: [] };
let editingSlug = null;
let editingBundleSlug = null;

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function showFlash(msg, kind = 'ok') {
  const el = document.getElementById('flash');
  if (!msg) { el.className = 'hidden'; el.textContent = ''; return; }
  el.className = 'notice ' + kind;
  el.textContent = msg;
}

function switchTab(name) {
  document.querySelectorAll('.tab').forEach(b => b.classList.toggle('active', b.dataset.tab === name));
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.toggle('hidden', p.id !== 'panel-' + name));
}

function updateAuthModeFields() {
  const mode = document.getElementById('f-authMode').value;
  const preset = document.getElementById('f-providerPreset').value;
  document.getElementById('row-preset').classList.toggle('hidden', mode !== 'oauth_preset');
  document.getElementById('row-tenant').classList.toggle('hidden', !(mode === 'oauth_preset' && preset === 'entra'));
  document.getElementById('row-custom-urls').classList.toggle('hidden', !(mode === 'oauth_preset' && preset === 'generic_oauth2'));
  document.getElementById('row-oauth-creds').classList.toggle('hidden', !(mode === 'oauth_preset' || mode === 'upstream_mcp_oauth'));
  document.getElementById('row-static-token').classList.toggle('hidden', !(mode === 'static_bearer' || mode === 'custom_header'));
  document.getElementById('row-custom-header').classList.toggle('hidden', mode !== 'custom_header');
}

function updateDisclosureFields() {
  const mode = document.getElementById('f-disclosureMode').value;
  document.getElementById('row-pinned-tools').classList.toggle('hidden', mode !== 'progressive');
}

function updateBundleDisclosureFields() {
  const mode = document.getElementById('b-disclosureMode').value;
  document.getElementById('row-bundle-pinned').classList.toggle('hidden', mode !== 'progressive');
}

async function loadState() {
  const [aRes, bRes, gRes] = await Promise.all([
    fetch('/admin/api/aliases'),
    fetch('/admin/api/bundles'),
    fetch('/admin/api/clients'),
  ]);
  if (aRes.status === 401) { location.href = '/admin/login'; return; }
  const aData = await aRes.json();
  const bData = bRes.ok ? await bRes.json() : { bundles: [] };
  const gData = gRes.ok ? await gRes.json() : { grants: [], clients: [] };
  state.aliases = aData.aliases || [];
  state.bundles = bData.bundles || [];
  state.grants = gData.grants || [];
  state.clients = gData.clients || [];
  renderStats();
  renderAliases();
  renderBundleAliasPicker();
  renderBundles();
  renderClients();
}

function renderStats() {
  const total = state.aliases.length;
  const connected = state.aliases.filter(a => a.connection?.status === 'connected' || a.connection?.status === 'ready').length;
  document.getElementById('stat-aliases').textContent = String(total);
  document.getElementById('stat-connected').textContent = connected + ' / ' + total;
  document.getElementById('stat-bundles').textContent = String(state.bundles.length);
  document.getElementById('stat-grants').textContent = String(state.grants.length);
  document.getElementById('stat-clients').textContent = String(state.clients.length);
}

function snippetBlock(alias) {
  const url = ORIGIN + '/a/' + alias.slug + '/mcp';
  return [
    '# Claude Code',
    'claude mcp add --transport http ' + alias.slug + ' ' + url,
    '',
    '# OpenAI Codex CLI',
    'codex mcp add ' + alias.slug + ' --url ' + url,
    '',
    '# Cursor (.cursor/mcp.json) / claude.ai Custom Connector URL',
    url,
  ].join('\\n');
}

function bundleSnippetBlock(bundle) {
  const url = ORIGIN + '/bundle/' + bundle.slug + '/mcp';
  return [
    '# Claude Code (single unified Hub endpoint)',
    'claude mcp add --transport http ' + bundle.slug + ' ' + url,
    '',
    '# OpenAI Codex CLI',
    'codex mcp add ' + bundle.slug + ' --url ' + url,
    '',
    '# Cursor / Antigravity (mcp-remote) / ChatGPT Custom Connector URL',
    url,
  ].join('\\n');
}

function renderAliases() {
  const container = document.getElementById('alias-list');
  if (!state.aliases.length) {
    container.innerHTML = '<div class="card" style="color:var(--muted)">No aliases yet. Create your first alias above (for example <code>work-notion</code> and <code>personal-notion</code> pointing to the same upstream URL).</div>';
    return;
  }
  container.innerHTML = state.aliases.map(a => {
    const st = a.connection?.status || 'disconnected';
    const badgeClass = !a.enabled ? 'err' : (st === 'connected' || st === 'ready') ? 'ok' : st === 'refresh_failed' ? 'err' : 'warn';
    const badgeText = !a.enabled ? 'Disabled' : st === 'connected' ? 'Connected' : st === 'ready' ? 'Ready (No Auth)' : st === 'refresh_failed' ? 'Refresh Failed' : 'Disconnected';
    const aliasUrl = ORIGIN + '/a/' + a.slug + '/mcp';
    const expiry = a.connection?.expiresAt ? new Date(a.connection.expiresAt * 1000).toLocaleString() : null;
    const isOAuth = a.authMode === 'oauth_preset' || a.authMode === 'upstream_mcp_oauth';
    const isProg = a.disclosure?.mode === 'progressive';
    const pinnedCount = (a.disclosure?.pinnedTools || []).length;
    return '<div class="alias-card" data-slug="' + esc(a.slug) + '">' +
      '<div class="alias-head">' +
        '<div>' +
          '<div class="alias-title">' +
            '<strong>' + esc(a.label) + '</strong>' +
            '<code>/a/' + esc(a.slug) + '/mcp</code>' +
            '<span class="badge ' + badgeClass + '">' + esc(badgeText) + '</span>' +
            '<span class="badge info">prefix: ' + esc(a.toolPrefix || '(none)') + '</span>' +
            (isProg ? '<span class="badge ok">Progressive' + (pinnedCount ? ' (' + pinnedCount + ' pinned)' : '') + '</span>' : '') +
            (a.policy?.readOnly ? '<span class="badge ok">Read-Only</span>' : '') +
            '<span class="badge">' + esc(a.authMode === 'oauth_preset' ? ('preset:' + a.providerPreset) : a.authMode) + '</span>' +
          '</div>' +
          '<div class="alias-meta">Upstream: <code>' + esc(a.upstreamUrl) + '</code>' +
            (expiry ? ' · Upstream token expires: ' + esc(expiry) : '') +
            (a.connection?.hasRefreshToken ? ' · Auto-refresh active' : '') +
            (a.connection?.lastError ? '<br><span style="color:#fca5a5">Last error: ' + esc(a.connection.lastError) + '</span>' : '') +
          '</div>' +
        '</div>' +
        '<div class="row-inline">' +
          (isOAuth ? '<button class="btn sm" onclick="connectAlias(\\'' + esc(a.slug) + '\\')">Connect Upstream</button>' : '') +
          (isOAuth && a.connection?.hasRefreshToken ? '<button class="btn secondary sm" onclick="refreshAlias(\\'' + esc(a.slug) + '\\')">Refresh Now</button>' : '') +
          '<button class="btn secondary sm" onclick="previewTools(\\'' + esc(a.slug) + '\\')">Preview Tools</button>' +
          '<button class="btn secondary sm" onclick="diagnoseUrl(\\'' + esc(aliasUrl) + '\\')">Run Doctor</button>' +
          '<button class="btn secondary sm" onclick="editAlias(\\'' + esc(a.slug) + '\\')">Edit</button>' +
          '<button class="btn secondary sm" onclick="toggleAlias(\\'' + esc(a.slug) + '\\',' + (!a.enabled) + ')">' + (a.enabled ? 'Disable' : 'Enable') + '</button>' +
          '<button class="btn danger sm" onclick="deleteAlias(\\'' + esc(a.slug) + '\\')">Delete</button>' +
        '</div>' +
      '</div>' +
      '<pre class="codebox">' + esc(snippetBlock(a)) + '</pre>' +
      '<div id="preview-' + esc(a.slug) + '" class="hidden" style="margin-top:12px"></div>' +
    '</div>';
  }).join('');
}

function renderClients() {
  const gBody = document.getElementById('grants-body');
  if (!state.grants.length) {
    gBody.innerHTML = '<tr><td colspan="5" style="color:var(--muted)">No downstream client grants yet. Add an alias URL in Claude Code, Codex, Cursor, or ChatGPT to authorize.</td></tr>';
  } else {
    gBody.innerHTML = state.grants.map(g =>
      '<tr><td><code>' + esc(g.id) + '</code></td><td><code>' + esc(g.clientId) + '</code></td><td>' + esc((g.scope || []).join(', ')) + '</td><td>' + (g.createdAt ? new Date(g.createdAt * 1000).toLocaleString() : '—') + '</td><td><button class="btn danger sm" onclick="revokeGrant(\\'' + esc(g.id) + '\\')">Revoke</button></td></tr>'
    ).join('');
  }
  const cBody = document.getElementById('clients-body');
  if (!state.clients.length) {
    cBody.innerHTML = '<tr><td colspan="4" style="color:var(--muted)">No dynamically registered OAuth clients yet.</td></tr>';
  } else {
    cBody.innerHTML = state.clients.map(c =>
      '<tr><td><strong>' + esc(c.clientName || 'Unnamed Client') + '</strong><br><code>' + esc(c.clientId) + '</code></td><td><code>' + esc((c.redirectUris || []).join(', ')) + '</code></td><td>' + esc(c.tokenEndpointAuthMethod || 'none') + '</td><td><button class="btn danger sm" onclick="deleteClient(\\'' + esc(c.clientId) + '\\')">Delete</button></td></tr>'
    ).join('');
  }
}

async function saveAliasForm(ev) {
  ev.preventDefault();
  const body = {
    slug: document.getElementById('f-slug').value,
    label: document.getElementById('f-label').value,
    upstreamUrl: document.getElementById('f-upstreamUrl').value,
    authMode: document.getElementById('f-authMode').value,
    providerPreset: document.getElementById('f-providerPreset').value,
    tenantId: document.getElementById('f-tenantId').value,
    authorizeUrl: document.getElementById('f-authorizeUrl').value,
    tokenUrl: document.getElementById('f-tokenUrl').value,
    scopes: document.getElementById('f-scopes').value,
    clientId: document.getElementById('f-clientId').value,
    clientSecret: document.getElementById('f-clientSecret').value,
    staticToken: document.getElementById('f-staticToken').value,
    customHeaderName: document.getElementById('f-customHeaderName').value,
    toolPrefix: document.getElementById('f-toolPrefix').value,
    stripTrailingSlashResource: document.getElementById('f-stripSlash').checked,
    policy: {
      readOnly: document.getElementById('f-readOnly').checked,
      allowTools: document.getElementById('f-allowTools').value,
      denyTools: document.getElementById('f-denyTools').value,
    },
    disclosure: {
      mode: document.getElementById('f-disclosureMode').value,
      pinnedTools: document.getElementById('f-pinnedTools').value,
    },
  };
  const res = await fetch('/admin/api/aliases', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const data = await res.json();
  if (!res.ok) {
    showFlash(data.error || 'Failed to save alias', 'err');
    return;
  }
  showFlash('Saved alias "' + data.alias.slug + '".', 'ok');
  resetForm();
  await loadState();
}

function resetForm() {
  editingSlug = null;
  document.getElementById('alias-form').reset();
  document.getElementById('f-slug').readOnly = false;
  document.getElementById('f-stripSlash').checked = true;
  document.getElementById('f-disclosureMode').value = 'passthrough';
  document.getElementById('form-title').textContent = 'Add New Multi-Account Alias';
  updateAuthModeFields();
  updateDisclosureFields();
}

function editAlias(slug) {
  const a = state.aliases.find(x => x.slug === slug);
  if (!a) return;
  editingSlug = slug;
  document.getElementById('form-title').textContent = 'Edit Alias: ' + slug;
  document.getElementById('f-slug').value = a.slug;
  document.getElementById('f-slug').readOnly = true;
  document.getElementById('f-label').value = a.label || '';
  document.getElementById('f-upstreamUrl').value = a.upstreamUrl || '';
  document.getElementById('f-authMode').value = a.authMode || 'oauth_preset';
  document.getElementById('f-providerPreset').value = a.providerPreset || 'entra';
  document.getElementById('f-tenantId').value = a.tenantId || 'common';
  document.getElementById('f-authorizeUrl').value = a.authorizeUrl || '';
  document.getElementById('f-tokenUrl').value = a.tokenUrl || '';
  document.getElementById('f-scopes').value = a.scopes || '';
  document.getElementById('f-clientId').value = a.clientId || '';
  document.getElementById('f-clientSecret').value = '';
  document.getElementById('f-staticToken').value = '';
  document.getElementById('f-customHeaderName').value = a.customHeaderName || 'Authorization';
  document.getElementById('f-toolPrefix').value = a.toolPrefix || '';
  document.getElementById('f-stripSlash').checked = a.stripTrailingSlashResource !== false;
  document.getElementById('f-readOnly').checked = Boolean(a.policy?.readOnly);
  document.getElementById('f-allowTools').value = (a.policy?.allowTools || []).join(', ');
  document.getElementById('f-denyTools').value = (a.policy?.denyTools || []).join(', ');
  document.getElementById('f-disclosureMode').value = a.disclosure?.mode || 'passthrough';
  document.getElementById('f-pinnedTools').value = (a.disclosure?.pinnedTools || []).join(', ');
  updateAuthModeFields();
  updateDisclosureFields();
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

function renderBundleAliasPicker(selected = []) {
  const root = document.getElementById('b-aliases-picker');
  if (!root) return;
  if (!state.aliases.length) {
    root.innerHTML = '<span style="color:var(--muted);font-size:12.5px">Create at least one alias first in the Aliases tab.</span>';
    return;
  }
  const selectedSet = new Set(selected);
  root.innerHTML = state.aliases.map(a =>
    '<label class="check-inline" style="background:#0d1320;border:1px solid var(--border);padding:6px 10px;border-radius:8px">' +
      '<input type="checkbox" class="b-alias-cb" value="' + esc(a.slug) + '"' + (selectedSet.has(a.slug) ? ' checked' : '') + '>' +
      '<span><strong>' + esc(a.label) + '</strong> (<code>' + esc(a.slug) + '</code>)</span>' +
    '</label>'
  ).join('');
}

function renderBundles() {
  const container = document.getElementById('bundle-list');
  if (!container) return;
  if (!state.bundles.length) {
    container.innerHTML = '<div class="card" style="color:var(--muted)">No unified Hub bundles yet. Combine multiple aliases (e.g. <code>ocb</code> + <code>qq-mail</code> + <code>sms</code>) into one single progressive-disclosure endpoint like <code>/bundle/personal/mcp</code>.</div>';
    return;
  }
  container.innerHTML = state.bundles.map(b => {
    const bundleUrl = ORIGIN + '/bundle/' + b.slug + '/mcp';
    const isProg = b.disclosure?.mode !== 'passthrough';
    const pinnedCount = (b.disclosure?.pinnedTools || []).length;
    return '<div class="alias-card" data-bundle="' + esc(b.slug) + '">' +
      '<div class="alias-head">' +
        '<div>' +
          '<div class="alias-title">' +
            '<strong>' + esc(b.label) + '</strong>' +
            '<code>/bundle/' + esc(b.slug) + '/mcp</code>' +
            '<span class="badge ' + (b.enabled ? 'ok' : 'err') + '">' + (b.enabled ? 'Enabled' : 'Disabled') + '</span>' +
            '<span class="badge info">' + (isProg ? 'Progressive' + (pinnedCount ? ' (' + pinnedCount + ' pinned)' : '') : 'Passthrough') + '</span>' +
          '</div>' +
          '<div class="alias-meta">Member Aliases: ' + (b.aliases || []).map(s => '<code>' + esc(s) + '</code>').join(' · ') + '</div>' +
        '</div>' +
        '<div class="row-inline">' +
          '<button class="btn secondary sm" onclick="previewBundle(\\'' + esc(b.slug) + '\\')">Preview Hub Tools</button>' +
          '<button class="btn secondary sm" onclick="diagnoseUrl(\\'' + esc(bundleUrl) + '\\')">Run Doctor</button>' +
          '<button class="btn secondary sm" onclick="editBundle(\\'' + esc(b.slug) + '\\')">Edit</button>' +
          '<button class="btn secondary sm" onclick="toggleBundle(\\'' + esc(b.slug) + '\\',' + (!b.enabled) + ')">' + (b.enabled ? 'Disable' : 'Enable') + '</button>' +
          '<button class="btn danger sm" onclick="deleteBundle(\\'' + esc(b.slug) + '\\')">Delete</button>' +
        '</div>' +
      '</div>' +
      '<pre class="codebox">' + esc(bundleSnippetBlock(b)) + '</pre>' +
      '<div id="bundle-preview-' + esc(b.slug) + '" class="hidden" style="margin-top:12px"></div>' +
    '</div>';
  }).join('');
}

async function saveBundleForm(ev) {
  ev.preventDefault();
  const checkedAliases = [...document.querySelectorAll('.b-alias-cb:checked')].map(el => el.value);
  const body = {
    slug: document.getElementById('b-slug').value,
    label: document.getElementById('b-label').value,
    aliases: checkedAliases,
    disclosure: {
      mode: document.getElementById('b-disclosureMode').value,
      pinnedTools: document.getElementById('b-pinnedTools').value,
    },
  };
  const res = await fetch('/admin/api/bundles', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const data = await res.json();
  if (!res.ok) {
    showFlash(data.error || 'Failed to save bundle', 'err');
    return;
  }
  showFlash('Saved Hub bundle "' + data.bundle.slug + '".', 'ok');
  resetBundleForm();
  await loadState();
}

function resetBundleForm() {
  editingBundleSlug = null;
  document.getElementById('bundle-form').reset();
  document.getElementById('b-slug').readOnly = false;
  document.getElementById('b-disclosureMode').value = 'progressive';
  document.getElementById('bundle-form-title').textContent = 'Create Unified Multi-Alias Hub Bundle';
  renderBundleAliasPicker([]);
  updateBundleDisclosureFields();
}

function editBundle(slug) {
  const b = state.bundles.find(x => x.slug === slug);
  if (!b) return;
  editingBundleSlug = slug;
  document.getElementById('bundle-form-title').textContent = 'Edit Hub Bundle: ' + slug;
  document.getElementById('b-slug').value = b.slug;
  document.getElementById('b-slug').readOnly = true;
  document.getElementById('b-label').value = b.label || '';
  document.getElementById('b-disclosureMode').value = b.disclosure?.mode || 'progressive';
  document.getElementById('b-pinnedTools').value = (b.disclosure?.pinnedTools || []).join(', ');
  renderBundleAliasPicker(b.aliases || []);
  updateBundleDisclosureFields();
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

async function toggleBundle(slug, enabled) {
  const res = await fetch('/admin/api/bundles/' + encodeURIComponent(slug) + '/toggle', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enabled }),
  });
  if (res.ok) {
    showFlash((enabled ? 'Enabled bundle ' : 'Disabled bundle ') + slug, 'ok');
    await loadState();
  }
}

async function deleteBundle(slug) {
  if (!confirm('Delete Hub bundle "' + slug + '"? Member aliases will not be deleted.')) return;
  const res = await fetch('/admin/api/bundles/' + encodeURIComponent(slug), { method: 'DELETE' });
  if (res.ok) {
    showFlash('Deleted bundle "' + slug + '".', 'ok');
    await loadState();
  }
}

async function previewBundle(slug) {
  const box = document.getElementById('bundle-preview-' + slug);
  box.className = '';
  box.innerHTML = '<div class="notice">Aggregating member alias tools/list...</div>';
  const res = await fetch('/admin/api/bundles/' + encodeURIComponent(slug) + '/preview-tools', { method: 'POST' });
  const data = await res.json();
  if (!res.ok) {
    box.innerHTML = '<div class="notice err">' + esc(data.error || 'Bundle preview failed') + '</div>';
    return;
  }
  const cmp = data.disclosureComparison;
  const banner = cmp
    ? '<div class="notice ok"><strong>Context Tax Savings:</strong> Full ' + cmp.full.toolCount + ' tools (~' + cmp.full.estimatedTokens + ' tokens) → Progressive ' + cmp.progressive.toolCount + ' tools (~' + cmp.progressive.estimatedTokens + ' tokens), saving <strong>' + cmp.reductionPct + '%</strong> upfront tokens.</div>'
    : '';
  const warnBox = (data.warnings || []).length
    ? '<div class="notice warn">' + data.warnings.map(w => esc(w.alias + ': ' + w.reason)).join('<br>') + '</div>'
    : '';
  const tools = data.tools || [];
  box.innerHTML = banner + warnBox + (tools.length
    ? '<table><thead><tr><th>Alias</th><th>Exposed Tool</th><th>Read-Only</th><th>Description</th></tr></thead><tbody>' +
      tools.map(t =>
        '<tr><td><code>' + esc(t.alias) + '</code></td><td><code>' + esc(t.exposedName) + '</code></td><td>' +
        (t.readOnly ? '<span class="badge ok">RO</span>' : '<span class="badge warn">RW</span>') +
        '</td><td>' + esc(t.description) + '</td></tr>'
      ).join('') + '</tbody></table>'
    : '<div class="notice warn">No tools available from connected member aliases.</div>');
}

async function toggleAlias(slug, enabled) {
  const res = await fetch('/admin/api/aliases/' + encodeURIComponent(slug) + '/toggle', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enabled }),
  });
  if (res.ok) {
    showFlash((enabled ? 'Enabled ' : 'Disabled ') + slug, 'ok');
    await loadState();
  }
}

async function deleteAlias(slug) {
  if (!confirm('Delete alias "' + slug + '" and its encrypted upstream tokens?')) return;
  const res = await fetch('/admin/api/aliases/' + encodeURIComponent(slug), { method: 'DELETE' });
  if (res.ok) {
    showFlash('Deleted alias "' + slug + '".', 'ok');
    await loadState();
  }
}

async function connectAlias(slug) {
  const res = await fetch('/admin/api/aliases/' + encodeURIComponent(slug) + '/connect', { method: 'POST' });
  const data = await res.json();
  if (!res.ok) {
    showFlash(data.error || 'Could not start upstream OAuth flow', 'err');
    return;
  }
  location.href = data.authorizationUrl;
}

async function refreshAlias(slug) {
  const res = await fetch('/admin/api/aliases/' + encodeURIComponent(slug) + '/refresh', { method: 'POST' });
  const data = await res.json();
  if (!res.ok) {
    showFlash(data.error || 'Refresh failed', 'err');
    await loadState();
    return;
  }
  showFlash('Refreshed upstream token for "' + slug + '".', 'ok');
  await loadState();
}

async function previewTools(slug) {
  const box = document.getElementById('preview-' + slug);
  box.className = '';
  box.innerHTML = '<div class="notice">Querying upstream tools/list...</div>';
  const res = await fetch('/admin/api/aliases/' + encodeURIComponent(slug) + '/preview-tools', { method: 'POST' });
  const data = await res.json();
  if (!res.ok) {
    box.innerHTML = '<div class="notice err">' + esc(data.error || 'Preview failed') + '</div>';
    return;
  }
  const tools = data.tools || [];
  if (!tools.length) {
    box.innerHTML = '<div class="notice warn">Upstream returned 0 tools.</div>';
    return;
  }
  const cmp = data.disclosureComparison;
  const footprintBanner = cmp
    ? '<div class="notice info"><strong>Context Tax:</strong> ' + cmp.full.toolCount + ' allowed tools = ' + (cmp.full.schemaBytes / 1024).toFixed(1) + ' KB (~' + cmp.full.estimatedTokens + ' tokens). Progressive mode exposes ' + cmp.progressive.toolCount + ' tools (~' + cmp.progressive.estimatedTokens + ' tokens, <strong>' + cmp.reductionPct + '% reduction</strong>).</div>'
    : '';
  box.innerHTML = footprintBanner + '<table><thead><tr><th>Raw Upstream Tool</th><th>Exposed Prefixed Tool</th><th>Policy</th><th>Description</th></tr></thead><tbody>' +
    tools.map(t =>
      '<tr><td><code>' + esc(t.rawName) + '</code></td><td><code>' + esc(t.prefixedName) + '</code></td><td>' +
      (t.allowed ? '<span class="badge ok">Allowed</span>' : '<span class="badge err">Blocked: ' + esc(t.reason) + '</span>') +
      '</td><td>' + esc(t.description) + '</td></tr>'
    ).join('') + '</tbody></table>';
}

async function revokeGrant(id) {
  const res = await fetch('/admin/api/grants/' + encodeURIComponent(id), { method: 'DELETE' });
  if (res.ok) { showFlash('Grant revoked.', 'ok'); await loadState(); }
}

async function deleteClient(id) {
  const res = await fetch('/admin/api/clients/' + encodeURIComponent(id), { method: 'DELETE' });
  if (res.ok) { showFlash('Client deleted and grants revoked.', 'ok'); await loadState(); }
}

function diagnoseUrl(url) {
  switchTab('doctor');
  document.getElementById('doctor-url').value = url;
  runDoctor();
}

async function runDoctor(ev) {
  if (ev) ev.preventDefault();
  const url = document.getElementById('doctor-url').value.trim();
  const bearer = (document.getElementById('doctor-bearer')?.value || '').trim();
  if (!url) return;
  const out = document.getElementById('doctor-output');
  out.innerHTML = '<div class="notice">Probing RFC 9728 / RFC 8414 / PKCE / DCR / Trailing-Slash / CORS / Tool Footprint...</div>';
  const res = await fetch('/admin/api/doctor', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url, ...(bearer ? { bearer } : {}) }),
  });
  const data = await res.json();
  if (!res.ok) {
    out.innerHTML = '<div class="notice err">' + esc(data.error || 'Doctor failed') + '</div>';
    return;
  }
  const sum = data.summary || { pass: 0, warn: 0, fail: 0 };
  const rows = (data.checks || []).map(c => {
    const cls = c.status === 'pass' ? 'ok' : c.status === 'warn' ? 'warn' : 'err';
    return '<tr><td><span class="badge ' + cls + '">' + esc(c.status.toUpperCase()) + '</span></td><td><strong>' + esc(c.title) + '</strong></td><td>' + esc(c.detail) + '</td></tr>';
  }).join('');
  const fp = data.metadata?.toolFootprint;
  const fpBox = fp && fp.probed
    ? '<div class="notice info" style="margin-top:12px"><strong>Tool Footprint:</strong> ' + fp.toolCount + ' tools · ' + (fp.totalBytes / 1024).toFixed(1) + ' KB (~' + fp.estimatedTokens + ' tokens) · Annotations: ' + Math.round((fp.annotationsCoverage || 0) * 100) + '% · Grade: <strong>' + esc(fp.grade) + '</strong></div>'
    : '';
  const fixes = (data.fixes || []).length
    ? '<div class="notice warn" style="margin-top:14px"><strong>Recommended Fixes:</strong><ul style="margin:6px 0 0;padding-left:18px">' +
      data.fixes.map(f => '<li>' + esc(f) + '</li>').join('') + '</ul></div>'
    : '<div class="notice ok" style="margin-top:14px">All OAuth 2.1 / MCP checks passed!</div>';
  out.innerHTML = '<div class="row-inline" style="margin-bottom:10px">' +
    '<span class="badge ok">PASS: ' + sum.pass + '</span>' +
    '<span class="badge warn">WARN: ' + sum.warn + '</span>' +
    '<span class="badge err">FAIL: ' + sum.fail + '</span>' +
    '<code>' + esc(data.target) + '</code></div>' +
    '<table><thead><tr><th>Status</th><th>Check</th><th>Details</th></tr></thead><tbody>' + rows + '</tbody></table>' + fpBox + fixes;
}

document.addEventListener('DOMContentLoaded', () => {
  updateAuthModeFields();
  updateDisclosureFields();
  updateBundleDisclosureFields();
  loadState();
});
`;

  return renderPage({
    title: 'MCP Passport · Personal MCP Identity Hub',
    script,
    body: `
    <div class="wrap">
      <div class="topbar">
        <div class="brand">
          <div class="logo">MP</div>
          <div>
            <h1>MCP Passport</h1>
            <p>Multi-Account Alias Gateway · Cross-Client Unified OAuth 2.1 · Server-Side Token Vault</p>
          </div>
        </div>
        <div class="row-inline">
          <span class="badge info">${htmlEscape(origin)}</span>
          <form method="post" action="/admin/logout" style="margin:0">
            <button class="btn secondary sm" type="submit">Sign Out</button>
          </form>
        </div>
      </div>

      <div id="flash" class="${flash ? 'notice ok' : 'hidden'}">${htmlEscape(flash)}</div>

      <div class="stats">
        <div class="stat"><div class="k">Configured Aliases</div><div class="v" id="stat-aliases">0</div></div>
        <div class="stat"><div class="k">Connected Upstreams</div><div class="v" id="stat-connected">0 / 0</div></div>
        <div class="stat"><div class="k">Unified Bundles</div><div class="v" id="stat-bundles">0</div></div>
        <div class="stat"><div class="k">Active Client Grants</div><div class="v" id="stat-grants">0</div></div>
        <div class="stat"><div class="k">Registered AI Clients</div><div class="v" id="stat-clients">0</div></div>
      </div>

      <div class="tabs">
        <button class="tab active" data-tab="aliases" onclick="switchTab('aliases')">Aliases &amp; Upstreams</button>
        <button class="tab" data-tab="bundles" onclick="switchTab('bundles')">Unified Hubs (Bundles)</button>
        <button class="tab" data-tab="clients" onclick="switchTab('clients')">Connected Clients &amp; Grants</button>
        <button class="tab" data-tab="doctor" onclick="switchTab('doctor')">OAuth &amp; Context Doctor</button>
      </div>

      <section id="panel-aliases" class="tab-panel">
        <div class="card" style="margin-bottom:18px">
          <div class="row-inline" style="justify-content:space-between;margin-bottom:12px">
            <h2 id="form-title" style="margin:0;font-size:16px">Add New Multi-Account Alias</h2>
            <button class="btn secondary sm" type="button" onclick="resetForm()">Reset Form</button>
          </div>
          <form id="alias-form" onsubmit="saveAliasForm(event)">
            <div class="grid-2">
              <label class="field">
                <span>Alias Slug (URL Path: /a/&lt;slug&gt;/mcp)</span>
                <input type="text" id="f-slug" required placeholder="work-notion" pattern="[a-z0-9](?:[a-z0-9\\-]{0,38}[a-z0-9])?">
              </label>
              <label class="field">
                <span>Display Label</span>
                <input type="text" id="f-label" required placeholder="Work Notion">
              </label>
              <label class="field">
                <span>Upstream Remote MCP URL</span>
                <input type="url" id="f-upstreamUrl" required placeholder="https://mcp.notion.com/mcp">
              </label>
              <label class="field">
                <span>Tool Name Prefix (prevents cross-account collisions)</span>
                <input type="text" id="f-toolPrefix" placeholder="Auto: work_notion_ (or NONE)">
              </label>
              <label class="field">
                <span>Upstream Auth Mode</span>
                <select id="f-authMode" onchange="updateAuthModeFields()">
                  <option value="oauth_preset">Enterprise / IdP OAuth Preset (Entra, Slack, Google, GitHub)</option>
                  <option value="upstream_mcp_oauth">Upstream MCP Auto-Discovery (RFC 9728 + DCR/PKCE)</option>
                  <option value="static_bearer">Static Bearer Token / API Key</option>
                  <option value="custom_header">Custom Auth Header</option>
                  <option value="none">No Upstream Auth (Public / Internal)</option>
                </select>
              </label>
              <label class="field" id="row-preset">
                <span>IdP Adapter Preset</span>
                <select id="f-providerPreset" onchange="updateAuthModeFields()">
                  <option value="entra">Microsoft Entra ID (DCR Bridge + AADSTS9010010 Fix)</option>
                  <option value="slack">Slack OAuth v2 (DCR Bridge + Token Rotation)</option>
                  <option value="google">Google OAuth 2.0 (Offline Refresh)</option>
                  <option value="github">GitHub OAuth / App</option>
                  <option value="generic_oauth2">Generic Static OAuth 2.0 / 2.1</option>
                </select>
              </label>
            </div>

            <div class="grid-2" id="row-tenant">
              <label class="field">
                <span>Entra Tenant ID (common, organizations, or tenant GUID)</span>
                <input type="text" id="f-tenantId" value="common" placeholder="common">
              </label>
              <div></div>
            </div>

            <div class="grid-2 hidden" id="row-custom-urls">
              <label class="field">
                <span>Upstream Authorize URL</span>
                <input type="url" id="f-authorizeUrl" placeholder="https://idp.example.com/oauth/authorize">
              </label>
              <label class="field">
                <span>Upstream Token URL</span>
                <input type="url" id="f-tokenUrl" placeholder="https://idp.example.com/oauth/token">
              </label>
            </div>

            <div class="grid-2" id="row-oauth-creds">
              <label class="field">
                <span>Upstream Client ID (optional if upstream supports DCR)</span>
                <input type="text" id="f-clientId" placeholder="Static OAuth client_id">
              </label>
              <label class="field">
                <span>Upstream Client Secret (encrypted with AES-256-GCM in KV)</span>
                <input type="password" id="f-clientSecret" placeholder="Leave blank to keep existing">
              </label>
              <label class="field">
                <span>Scopes</span>
                <input type="text" id="f-scopes" placeholder="e.g. openid profile offline_access User.Read">
              </label>
              <div style="display:flex;align-items:flex-end;padding-bottom:14px">
                <label class="check-inline">
                  <input type="checkbox" id="f-stripSlash" checked>
                  <span>Normalize RFC 8707 resource indicator (strip trailing slash)</span>
                </label>
              </div>
            </div>

            <div class="grid-2 hidden" id="row-static-token">
              <label class="field">
                <span>Static Secret / API Key (encrypted in KV)</span>
                <input type="password" id="f-staticToken" placeholder="Leave blank to keep existing">
              </label>
              <label class="field hidden" id="row-custom-header">
                <span>Custom Header Name</span>
                <input type="text" id="f-customHeaderName" value="X-API-Key" placeholder="X-API-Key">
              </label>
            </div>

            <div class="grid-2">
              <label class="field">
                <span>Allow Tools (optional comma/glob list, e.g. search_*, get_*)</span>
                <input type="text" id="f-allowTools" placeholder="Leave empty to allow all">
              </label>
              <label class="field">
                <span>Deny Tools (optional comma/glob list, e.g. delete_*, send_*)</span>
                <input type="text" id="f-denyTools" placeholder="Takes precedence over Allow Tools">
              </label>
            </div>

            <div class="grid-2">
              <label class="field">
                <span>Tool Disclosure Mode</span>
                <select id="f-disclosureMode" onchange="updateDisclosureFields()">
                  <option value="passthrough">Passthrough (expose all allowed upstream tools directly)</option>
                  <option value="progressive">Progressive Disclosure (pinned tools + discover_tools / invoke_tool)</option>
                </select>
              </label>
              <label class="field hidden" id="row-pinned-tools">
                <span>Pinned Tools (always visible in Progressive mode, comma/glob list)</span>
                <input type="text" id="f-pinnedTools" placeholder="e.g. recall_memory, get_activity_context">
              </label>
            </div>

            <div class="row-inline" style="justify-content:space-between;margin-top:4px">
              <label class="check-inline">
                <input type="checkbox" id="f-readOnly">
                <span><strong>Enforce Read-Only Guardrail</strong> (blocks mutating tools on both tools/list &amp; tools/call)</span>
              </label>
              <button class="btn" type="submit">Save Alias</button>
            </div>
          </form>
        </div>

        <div id="alias-list" class="alias-list"></div>
      </section>

      <section id="panel-bundles" class="tab-panel hidden">
        <div class="card" style="margin-bottom:18px">
          <div class="row-inline" style="justify-content:space-between;margin-bottom:12px">
            <h2 id="bundle-form-title" style="margin:0;font-size:16px">Create Unified Multi-Alias Hub Bundle</h2>
            <button class="btn secondary sm" type="button" onclick="resetBundleForm()">Reset Form</button>
          </div>
          <p style="color:var(--muted);margin-top:0">
            Combine multiple aliases behind a single <code>/bundle/&lt;slug&gt;/mcp</code> endpoint with progressive disclosure. Each member alias retains its own encrypted OAuth token and read-only/allow/deny guardrails.
          </p>
          <form id="bundle-form" onsubmit="saveBundleForm(event)">
            <div class="grid-2">
              <label class="field">
                <span>Bundle Slug (URL Path: /bundle/&lt;slug&gt;/mcp)</span>
                <input type="text" id="b-slug" required placeholder="personal" pattern="[a-z0-9](?:[a-z0-9\\-]{0,38}[a-z0-9])?">
              </label>
              <label class="field">
                <span>Display Label</span>
                <input type="text" id="b-label" required placeholder="Personal Hub">
              </label>
              <label class="field">
                <span>Disclosure Mode</span>
                <select id="b-disclosureMode" onchange="updateBundleDisclosureFields()">
                  <option value="progressive">Progressive Disclosure (Recommended: pinned + discover_tools / invoke_tool)</option>
                  <option value="passthrough">Passthrough (expose all member tools directly)</option>
                </select>
              </label>
              <label class="field" id="row-bundle-pinned">
                <span>Pinned Tools (comma/glob list across members)</span>
                <input type="text" id="b-pinnedTools" placeholder="e.g. ocb_recall_memory, qq_mail_search_emails">
              </label>
            </div>
            <label class="field">
              <span>Included Aliases (select at least one)</span>
              <div id="b-aliases-picker" class="row-inline" style="margin-top:6px"></div>
            </label>
            <div class="row-inline" style="justify-content:flex-end;margin-top:6px">
              <button class="btn" type="submit">Save Hub Bundle</button>
            </div>
          </form>
        </div>

        <div id="bundle-list" class="alias-list"></div>
      </section>

      <section id="panel-clients" class="tab-panel hidden">
        <div class="card" style="margin-bottom:16px">
          <h2 style="margin-top:0;font-size:16px">Active Downstream Client Grants</h2>
          <p style="color:var(--muted);margin-top:0">Revoking a grant disconnects that AI client without affecting your upstream accounts or other clients.</p>
          <table>
            <thead><tr><th>Grant ID</th><th>Client ID</th><th>Scopes</th><th>Created</th><th>Action</th></tr></thead>
            <tbody id="grants-body"></tbody>
          </table>
        </div>
        <div class="card">
          <h2 style="margin-top:0;font-size:16px">Registered OAuth Clients (DCR)</h2>
          <table>
            <thead><tr><th>Client</th><th>Redirect URIs</th><th>Auth Method</th><th>Action</th></tr></thead>
            <tbody id="clients-body"></tbody>
          </table>
        </div>
      </section>

      <section id="panel-doctor" class="tab-panel hidden">
        <div class="card">
          <h2 style="margin-top:0;font-size:16px">MCP OAuth 2.1 &amp; Context Tax Doctor</h2>
          <p style="color:var(--muted);margin-top:0">Probe any remote MCP server (or your own alias/bundle endpoints) for RFC 9728, RFC 8414, PKCE S256, DCR/CIMD, trailing-slash traps, CORS compliance, and Tool Schema Context Tax.</p>
          <form onsubmit="runDoctor(event)" class="grid-2" style="margin-bottom:16px;align-items:end">
            <label class="field" style="margin-bottom:0">
              <span>Remote MCP Endpoint URL</span>
              <input type="url" id="doctor-url" required placeholder="https://mcp.example.com/mcp">
            </label>
            <label class="field" style="margin-bottom:0">
              <span>Optional Bearer Token (to also audit tools/list Context Tax)</span>
              <input type="password" id="doctor-bearer" placeholder="Optional: Bearer token for authenticated tools/list">
            </label>
            <div>
              <button class="btn" type="submit">Run Diagnostics</button>
            </div>
          </form>
          <div id="doctor-output"></div>
        </div>
      </section>
    </div>`,
  });
}
