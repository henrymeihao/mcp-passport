import {
  isValidSecret,
  secretMatches,
  secretsAreDistinct,
  signToken,
  verifyToken,
} from './crypto.js';
import { runOAuthDoctor } from './doctor.js';
import { previewAliasTools, proxyMcpRequest } from './mcp-proxy.js';
import {
  PASSPORT_OWNER,
  PASSPORT_SCOPE,
  aliasResourceUrl,
  apiOriginAllowed,
  configuredOrigin,
  createAliasResourceServer,
  createAuthorizationServer,
  parseAliasFromPathname,
  parseAliasFromResourceUrl,
  parseAliasFromWellKnownPathname,
  redirectAllowed,
} from './oauth.js';
import {
  renderAdminDashboard,
  renderAdminLoginPage,
  renderAuthErrorPage,
  renderConsentPage,
  renderLandingPage,
} from './ui.js';
import {
  UpstreamAuthError,
  beginUpstreamLink,
  finishUpstreamLink,
  refreshExpiringAliases,
  resolveUpstreamAuthHeader,
} from './upstream-oauth.js';
import {
  VaultError,
  deleteAlias,
  getAlias,
  getAliasSecrets,
  getAliasTokenSummary,
  listAliasSlugs,
  listAliases,
  sanitizeAliasForDisplay,
  upsertAlias,
} from './vault.js';

const VERSION = '0.1.0';
const ADMIN_COOKIE_NAME = 'mcp_passport_admin';
const NO_STORE = {
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
};

function sanitizeClientText(value, maxLen = 120) {
  return String(value ?? '')
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .trim()
    .slice(0, maxLen);
}

function getCookie(request, name) {
  const cookieHeader = request.headers.get('Cookie') || '';
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    if (k === name) return part.slice(idx + 1).trim();
  }
  return null;
}

function buildAdminCookie(value, origin, maxAgeSeconds = 43200) {
  const isHttps = origin.startsWith('https://');
  return `${ADMIN_COOKIE_NAME}=${value}; Path=/admin; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSeconds}${isHttps ? '; Secure' : ''}`;
}

async function isAdminAuthenticated(request, env) {
  const token = getCookie(request, ADMIN_COOKIE_NAME);
  if (!token) return false;
  const payload = await verifyToken(token, env.OWNER_LOGIN_SECRET, 'mcp-passport:admin-session');
  return payload?.sub === PASSPORT_OWNER && payload?.epoch === (env.AUTH_EPOCH || '1');
}

async function readBoundedText(request, maxBytes = 65536) {
  const cl = Number(request.headers.get('content-length') || '0');
  if (cl > maxBytes) return { error: 'Request too large', status: 413 };
  const reader = request.body?.getReader();
  if (!reader) return { text: '' };
  let total = 0;
  const chunks = [];
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      return { error: 'Request too large', status: 413 };
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { text: new TextDecoder().decode(bytes) };
}

function normalizeRateLimitIp(raw) {
  return String(raw || 'unknown')
    .trim()
    .slice(0, 64);
}

async function checkRateLimit(request, env, pathname) {
  if (request.method === 'OPTIONS') return null;
  const ip = normalizeRateLimitIp(request.headers.get('CF-Connecting-IP'));
  const tooMany = () =>
    Response.json(
      { error: 'too_many_requests', error_description: 'Rate limit exceeded. Retry after 60 seconds.' },
      { status: 429, headers: { ...NO_STORE, 'Retry-After': '60' } }
    );

  if (pathname === '/oauth/register' && env.OAUTH_REGISTER_LIMITER) {
    const { success } = await env.OAUTH_REGISTER_LIMITER.limit({ key: `pp:reg:${ip}` });
    if (!success) return tooMany();
  }
  if (pathname === '/authorize' && env.OAUTH_AUTHORIZE_LIMITER) {
    const { success } = await env.OAUTH_AUTHORIZE_LIMITER.limit({ key: `pp:auth:${ip}` });
    if (!success) return tooMany();
  }
  if (pathname === '/oauth/token' && env.OAUTH_TOKEN_LIMITER) {
    const { success } = await env.OAUTH_TOKEN_LIMITER.limit({ key: `pp:tok:${ip}` });
    if (!success) return tooMany();
  }
  if (pathname.startsWith('/admin') && env.ADMIN_LIMITER) {
    const { success } = await env.ADMIN_LIMITER.limit({ key: `pp:admin:${ip}` });
    if (!success) return tooMany();
  }
  if (pathname.startsWith('/a/') && env.MCP_LIMITER) {
    const { success } = await env.MCP_LIMITER.limit({ key: `pp:mcp:${ip}` });
    if (!success) return tooMany();
  }
  return null;
}

function corsHeadersFor(request, env) {
  const reqOrigin = request.headers.get('Origin');
  if (!reqOrigin || !apiOriginAllowed(request, env)) return {};
  return {
    'Access-Control-Allow-Origin': reqOrigin,
    'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID',
    'Access-Control-Expose-Headers': 'Mcp-Session-Id, MCP-Protocol-Version, WWW-Authenticate, X-MCP-Passport-Alias',
    'Access-Control-Max-Age': '86400',
    Vary: 'Origin',
  };
}

function withCors(response, request, env) {
  const extra = corsHeadersFor(request, env);
  if (!Object.keys(extra).length) return response;
  const headers = new Headers(response.headers);
  for (const [k, v] of Object.entries(extra)) headers.set(k, v);
  return new Response(response.body, { status: response.status, headers });
}

function secretsConfigured(env) {
  if (!isValidSecret(env.OWNER_LOGIN_SECRET)) {
    return 'OWNER_LOGIN_SECRET must be configured (32-256 chars).';
  }
  if (!isValidSecret(env.VAULT_ENCRYPTION_KEY)) {
    return 'VAULT_ENCRYPTION_KEY must be configured (32-256 chars).';
  }
  if (!secretsAreDistinct(env.OWNER_LOGIN_SECRET, env.VAULT_ENCRYPTION_KEY)) {
    return 'OWNER_LOGIN_SECRET and VAULT_ENCRYPTION_KEY must be distinct secrets.';
  }
  return null;
}

function formActionPolicy(redirectUri, env) {
  const sources = new Set(["'self'"]);
  try {
    const u = new URL(redirectUri);
    if (u.protocol === 'https:' || u.protocol === 'http:') sources.add(u.origin);
    else sources.add(u.protocol);
  } catch {}
  return [...sources].join(' ');
}

async function handleAuthorize(request, env, origin, authServer) {
  const oauth = authServer.getOAuthApi(env);

  if (request.method === 'GET') {
    let authorization;
    try {
      authorization = await oauth.parseAuthRequest(request);
    } catch (err) {
      return renderAuthErrorPage(`Invalid OAuth authorization request: ${err.message}`, 400);
    }

    if (!redirectAllowed(authorization.redirectUri, env)) {
      return renderAuthErrorPage('This client redirect_uri is not allowed by ALLOWED_REDIRECT_ORIGINS.', 403);
    }
    if (authorization.codeChallengeMethod !== 'S256' || !authorization.codeChallenge) {
      return renderAuthErrorPage('MCP OAuth 2.1 requires PKCE S256.', 400);
    }
    if (authorization.scope.some(s => s !== PASSPORT_SCOPE && s !== 'offline_access')) {
      return renderAuthErrorPage('Requested scope is not supported by this gateway.', 400);
    }

    const aliasSlug = parseAliasFromResourceUrl(authorization.resource, origin);
    const alias = aliasSlug ? await getAlias(env.VAULT_KV, aliasSlug) : null;
    if (!alias) {
      return renderAuthErrorPage(
        'Target alias was not found. Connect your MCP client to a configured /a/<alias>/mcp endpoint.',
        404
      );
    }
    if (alias.enabled === false) {
      return renderAuthErrorPage(`Alias "${alias.slug}" is currently disabled in /admin.`, 403);
    }

    const [details, pending, connection] = await Promise.all([
      oauth.describeConsent(authorization),
      oauth.beginConsent(authorization),
      getAliasTokenSummary(env.VAULT_KV, alias.slug, env.VAULT_ENCRYPTION_KEY, alias),
    ]);

    return renderConsentPage({
      alias,
      connection,
      clientName: sanitizeClientText(details.clientName) || 'Unknown MCP Client',
      clientDomain: details.clientDomain || null,
      redirectUri: authorization.redirectUri,
      redirectIsLoopback: Boolean(details.redirectIsLoopback),
      handle: pending.handle,
      headers: pending.headers,
      formAction: formActionPolicy(authorization.redirectUri, env),
    });
  }

  if (request.method !== 'POST') {
    return new Response(null, { status: 405, headers: { ...NO_STORE, Allow: 'GET, POST' } });
  }
  if (request.headers.get('Origin') !== origin) {
    return renderAuthErrorPage('Cross-site authorization POST rejected.', 403);
  }
  const ct = (request.headers.get('content-type') || '').toLowerCase();
  if (!ct.startsWith('application/x-www-form-urlencoded')) {
    return renderAuthErrorPage('Invalid form content type.', 400);
  }
  const read = await readBoundedText(request, 8192);
  if (read.error) return renderAuthErrorPage(read.error, read.status);

  const form = new URLSearchParams(read.text);
  const handle = form.get('handle');
  if (!handle || handle.length > 2048) {
    return renderAuthErrorPage('Missing or malformed consent handle.', 400);
  }

  if (form.get('decision') === 'deny') {
    const denied = await oauth.denyConsent(request, handle);
    if (!redirectAllowed(denied.request.redirectUri, env)) {
      return renderAuthErrorPage('Redirect URI not allowed.', 403, denied.headers);
    }
    denied.headers.set('Cache-Control', 'no-store');
    denied.headers.set('Referrer-Policy', 'no-referrer');
    return new Response(null, { status: 302, headers: denied.headers });
  }

  if (form.get('decision') !== 'approve') {
    return renderAuthErrorPage('Invalid consent decision.', 400);
  }

  // Consume single-use consent handle BEFORE checking secret to prevent brute-force oracles
  const approved = await oauth.approveConsent(request, handle, { scope: [PASSPORT_SCOPE] });
  if (!(await secretMatches(form.get('owner_secret'), env.OWNER_LOGIN_SECRET))) {
    return renderAuthErrorPage('Invalid OWNER_LOGIN_SECRET. Return to your client and try again.', 403, approved.headers);
  }
  if (!redirectAllowed(approved.request.redirectUri, env) || approved.request.codeChallengeMethod !== 'S256') {
    return renderAuthErrorPage('Client parameters failed validation.', 403, approved.headers);
  }

  const aliasSlug = parseAliasFromResourceUrl(approved.request.resource, origin);
  const alias = aliasSlug ? await getAlias(env.VAULT_KV, aliasSlug) : null;
  if (!alias || alias.enabled === false) {
    return renderAuthErrorPage('Target alias no longer exists or is disabled.', 403, approved.headers);
  }

  const { redirectTo } = await oauth.completeAuthorization({
    request: approved.request,
    userId: PASSPORT_OWNER,
    metadata: { alias: alias.slug, label: alias.label },
    scope: [PASSPORT_SCOPE],
    props: {
      owner: PASSPORT_OWNER,
      epoch: env.AUTH_EPOCH || '1',
      alias: alias.slug,
    },
  });

  approved.headers.set('Location', redirectTo);
  approved.headers.set('Cache-Control', 'no-store');
  approved.headers.set('Referrer-Policy', 'no-referrer');
  approved.headers.set('X-Content-Type-Options', 'nosniff');
  return new Response(null, { status: 302, headers: approved.headers });
}

async function handleAdmin(request, env, origin, authServer) {
  const url = new URL(request.url);
  const path = url.pathname;

  if (path === '/admin/login') {
    if (request.method === 'GET') {
      return renderAdminLoginPage();
    }
    if (request.method === 'POST') {
      if (request.headers.get('Origin') && request.headers.get('Origin') !== origin) {
        return renderAdminLoginPage('Cross-site login rejected.');
      }
      const read = await readBoundedText(request, 4096);
      if (read.error) return renderAdminLoginPage(read.error);
      const form = new URLSearchParams(read.text);
      const ok = await secretMatches(form.get('owner_secret'), env.OWNER_LOGIN_SECRET);
      if (!ok) {
        return renderAdminLoginPage('Invalid OWNER_LOGIN_SECRET.');
      }
      const token = await signToken(
        {
          sub: PASSPORT_OWNER,
          epoch: env.AUTH_EPOCH || '1',
          exp: Math.floor(Date.now() / 1000) + 43200,
        },
        env.OWNER_LOGIN_SECRET,
        'mcp-passport:admin-session'
      );
      return new Response(null, {
        status: 302,
        headers: {
          ...NO_STORE,
          Location: '/admin',
          'Set-Cookie': buildAdminCookie(token, origin),
        },
      });
    }
    return new Response(null, { status: 405, headers: NO_STORE });
  }

  if (path === '/admin/logout' && request.method === 'POST') {
    return new Response(null, {
      status: 302,
      headers: {
        ...NO_STORE,
        Location: '/admin/login',
        'Set-Cookie': buildAdminCookie('', origin, 0),
      },
    });
  }

  // Upstream OAuth callback (state is verified against single-use KV token + admin session)
  if (path === '/admin/upstream/callback' && request.method === 'GET') {
    if (!(await isAdminAuthenticated(request, env))) {
      return new Response(null, { status: 302, headers: { ...NO_STORE, Location: '/admin/login' } });
    }
    try {
      const { slug } = await finishUpstreamLink(request.url, env);
      return new Response(null, {
        status: 302,
        headers: {
          ...NO_STORE,
          Location: `/admin?flash=${encodeURIComponent(`Connected upstream account for alias "${slug}"!`)}`,
        },
      });
    } catch (err) {
      return new Response(null, {
        status: 302,
        headers: {
          ...NO_STORE,
          Location: `/admin?flash=${encodeURIComponent(`Upstream link failed: ${err.message}`)}`,
        },
      });
    }
  }

  // Everything else under /admin requires an authenticated admin cookie
  const authed = await isAdminAuthenticated(request, env);
  if (!authed) {
    if (path.startsWith('/admin/api/')) {
      return Response.json({ error: 'unauthorized' }, { status: 401, headers: NO_STORE });
    }
    return new Response(null, { status: 302, headers: { ...NO_STORE, Location: '/admin/login' } });
  }

  if ((path === '/admin' || path === '/admin/') && request.method === 'GET') {
    return renderAdminDashboard({ origin, flash: url.searchParams.get('flash') || '' });
  }

  // Enforce same-origin on mutating Admin API requests (CSRF defense-in-depth)
  if (path.startsWith('/admin/api/') && request.method !== 'GET') {
    const reqOrigin = request.headers.get('Origin');
    if (reqOrigin && reqOrigin !== origin) {
      return Response.json({ error: 'Cross-site request rejected' }, { status: 403, headers: NO_STORE });
    }
  }

  const allowPrivate = env.ALLOW_PRIVATE_UPSTREAM_FOR_TESTS === 'true';

  if (path === '/admin/api/aliases' && request.method === 'GET') {
    const aliases = await listAliases(env.VAULT_KV);
    const detailed = await Promise.all(
      aliases.map(async alias => {
        const [secrets, connection] = await Promise.all([
          getAliasSecrets(env.VAULT_KV, alias.slug, env.VAULT_ENCRYPTION_KEY).catch(() => ({})),
          getAliasTokenSummary(env.VAULT_KV, alias.slug, env.VAULT_ENCRYPTION_KEY, alias),
        ]);
        return sanitizeAliasForDisplay(
          alias,
          { hasClientSecret: Boolean(secrets.clientSecret), hasStaticToken: Boolean(secrets.staticToken) },
          connection
        );
      })
    );
    return Response.json({ aliases: detailed }, { headers: NO_STORE });
  }

  if (path === '/admin/api/aliases' && request.method === 'POST') {
    const read = await readBoundedText(request, 65536);
    if (read.error) return Response.json({ error: read.error }, { status: read.status, headers: NO_STORE });
    let body;
    try {
      body = JSON.parse(read.text);
    } catch {
      return Response.json({ error: 'Invalid JSON body' }, { status: 400, headers: NO_STORE });
    }
    try {
      const { alias, secretMeta } = await upsertAlias(env.VAULT_KV, body, env.VAULT_ENCRYPTION_KEY, { allowPrivate });
      const connection = await getAliasTokenSummary(env.VAULT_KV, alias.slug, env.VAULT_ENCRYPTION_KEY, alias);
      return Response.json(
        { alias: sanitizeAliasForDisplay(alias, secretMeta, connection) },
        { status: 201, headers: NO_STORE }
      );
    } catch (err) {
      const status = err instanceof VaultError ? err.status : 500;
      return Response.json({ error: err.message }, { status, headers: NO_STORE });
    }
  }

  const aliasActionMatch = path.match(/^\/admin\/api\/aliases\/([a-z0-9-]+)(?:\/([a-z-]+))?$/);
  if (aliasActionMatch) {
    const slug = aliasActionMatch[1];
    const action = aliasActionMatch[2] || '';

    if (!action && request.method === 'DELETE') {
      await deleteAlias(env.VAULT_KV, slug);
      return Response.json({ ok: true }, { headers: NO_STORE });
    }

    const alias = await getAlias(env.VAULT_KV, slug);
    if (!alias) return Response.json({ error: `Alias "${slug}" not found.` }, { status: 404, headers: NO_STORE });

    if (action === 'toggle' && request.method === 'POST') {
      const read = await readBoundedText(request, 4096);
      const body = read.text ? JSON.parse(read.text) : {};
      const { alias: updated } = await upsertAlias(
        env.VAULT_KV,
        { ...alias, enabled: Boolean(body.enabled) },
        env.VAULT_ENCRYPTION_KEY,
        { allowPrivate }
      );
      return Response.json({ ok: true, enabled: updated.enabled }, { headers: NO_STORE });
    }

    if (action === 'connect' && request.method === 'POST') {
      try {
        const result = await beginUpstreamLink(alias, origin, env);
        return Response.json(result, { headers: NO_STORE });
      } catch (err) {
        const status = err instanceof UpstreamAuthError ? err.status : 500;
        return Response.json({ error: err.message }, { status, headers: NO_STORE });
      }
    }

    if (action === 'refresh' && request.method === 'POST') {
      try {
        await resolveUpstreamAuthHeader(alias, env, { forceRefresh: true });
        return Response.json({ ok: true }, { headers: NO_STORE });
      } catch (err) {
        const status = err instanceof UpstreamAuthError ? err.status : 500;
        return Response.json({ error: err.message }, { status, headers: NO_STORE });
      }
    }

    if (action === 'preview-tools' && request.method === 'POST') {
      try {
        const tools = await previewAliasTools(alias, env);
        return Response.json({ tools }, { headers: NO_STORE });
      } catch (err) {
        return Response.json({ error: err.message }, { status: 502, headers: NO_STORE });
      }
    }
  }

  if (path === '/admin/api/clients' && request.method === 'GET') {
    const oauth = authServer.getOAuthApi(env);
    const [grantsRes, clientsRes] = await Promise.all([
      oauth.listUserGrants(PASSPORT_OWNER, { limit: 100 }),
      oauth.listClients({ limit: 100 }),
    ]);
    return Response.json(
      {
        grants: grantsRes.items || [],
        clients: clientsRes.items || [],
      },
      { headers: NO_STORE }
    );
  }

  const grantDeleteMatch = path.match(/^\/admin\/api\/grants\/([^/]+)$/);
  if (grantDeleteMatch && request.method === 'DELETE') {
    const oauth = authServer.getOAuthApi(env);
    await oauth.revokeGrant(decodeURIComponent(grantDeleteMatch[1]), PASSPORT_OWNER);
    return Response.json({ ok: true }, { headers: NO_STORE });
  }

  const clientDeleteMatch = path.match(/^\/admin\/api\/clients\/([^/]+)$/);
  if (clientDeleteMatch && request.method === 'DELETE') {
    const oauth = authServer.getOAuthApi(env);
    await oauth.deleteClient(decodeURIComponent(clientDeleteMatch[1]));
    return Response.json({ ok: true }, { headers: NO_STORE });
  }

  if (path === '/admin/api/doctor' && request.method === 'POST') {
    const read = await readBoundedText(request, 8192);
    if (read.error) return Response.json({ error: read.error }, { status: read.status, headers: NO_STORE });
    let body;
    try {
      body = JSON.parse(read.text);
    } catch {
      return Response.json({ error: 'Invalid JSON body' }, { status: 400, headers: NO_STORE });
    }
    const targetUrl = String(body?.url || '').trim();
    if (!targetUrl) return Response.json({ error: 'URL is required' }, { status: 400, headers: NO_STORE });
    // Support diagnosing our own origin locally by routing internal requests back through handleRequest
    const selfFetch = (input, init) => {
      const targetStr = typeof input === 'string' ? input : input.url;
      if (targetStr.startsWith(origin + '/') || targetStr === origin) {
        return handleRequest(new Request(input, init), env, { waitUntil() {}, passThroughOnException() {} });
      }
      return fetch(input, init);
    };
    const report = await runOAuthDoctor(targetUrl, { fetchImpl: selfFetch });
    return Response.json(report, { headers: NO_STORE });
  }

  return Response.json({ error: 'Not found' }, { status: 404, headers: NO_STORE });
}

export async function handleRequest(request, env, ctx) {
  const origin = configuredOrigin(env);
  const reqUrl = new URL(request.url);
  if (!origin || reqUrl.origin !== origin || !env.OAUTH_KV || !env.VAULT_KV) {
    return new Response('MCP Passport is not configured for this origin.', { status: 503, headers: NO_STORE });
  }

  const secretErr = secretsConfigured(env);
  if (secretErr) {
    return Response.json({ error: 'misconfigured', detail: secretErr }, { status: 503, headers: NO_STORE });
  }

  const limited = await checkRateLimit(request, env, reqUrl.pathname);
  if (limited) return limited;

  const pathname = reqUrl.pathname;

  // Handle CORS preflight cleanly for web MCP clients
  if (request.method === 'OPTIONS') {
    if (!apiOriginAllowed(request, env)) {
      return new Response(null, { status: 403, headers: NO_STORE });
    }
    return new Response(null, { status: 204, headers: { ...NO_STORE, ...corsHeadersFor(request, env) } });
  }

  if (pathname === '/health' && request.method === 'GET') {
    const slugs = await listAliasSlugs(env.VAULT_KV);
    return Response.json(
      {
        status: 'ok',
        service: 'mcp-passport',
        version: VERSION,
        aliases: slugs.length,
      },
      { headers: NO_STORE }
    );
  }

  if (pathname === '/' && request.method === 'GET') {
    const slugs = await listAliasSlugs(env.VAULT_KV);
    return renderLandingPage(origin, slugs.length);
  }

  const aliasSlugs = await listAliasSlugs(env.VAULT_KV);

  // Guard against Cloudflare KV edge-cache lag on `passport:aliases:index`:
  // if the request explicitly targets an alias (path or RFC 8707 `resource`), include it if the alias record exists.
  const ensureTargetSlug = async candidateSlug => {
    if (!candidateSlug || aliasSlugs.includes(candidateSlug)) return;
    const found = await getAlias(env.VAULT_KV, candidateSlug);
    if (found) aliasSlugs.push(candidateSlug);
  };

  const pathSlug = parseAliasFromPathname(pathname) || parseAliasFromWellKnownPathname(pathname);
  if (pathSlug) {
    await ensureTargetSlug(pathSlug);
  } else if (pathname === '/authorize' && request.method === 'GET') {
    await ensureTargetSlug(parseAliasFromResourceUrl(reqUrl.searchParams.get('resource'), origin));
  } else if (pathname === '/authorize' && request.method === 'POST') {
    try {
      const peek = await request.clone().text();
      const form = new URLSearchParams(peek);
      const hintSlug = form.get('alias_slug');
      if (hintSlug && /^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$/.test(hintSlug)) {
        await ensureTargetSlug(hintSlug);
      }
    } catch {
      // ignore
    }
  } else if (pathname === '/oauth/token' && request.method === 'POST') {
    try {
      const peek = await request.clone().text();
      const form = new URLSearchParams(peek);
      await ensureTargetSlug(parseAliasFromResourceUrl(form.get('resource'), origin));
    } catch {
      // ignore malformed body; OAuthAuthorizationServer will reject cleanly
    }
  }

  const authServer = createAuthorizationServer(origin, aliasSlugs, env);

  // Admin dashboard & API
  if (pathname === '/admin' || pathname.startsWith('/admin/')) {
    return handleAdmin(request, env, origin, authServer);
  }

  // Downstream OAuth 2.1 consent UI
  if (pathname === '/authorize') {
    return handleAuthorize(request, env, origin, authServer);
  }

  // Authorization server protocol endpoints (RFC 8414, OIDC discovery alias, DCR, Token, Revocation)
  if (
    pathname === '/.well-known/oauth-authorization-server' ||
    pathname === '/.well-known/openid-configuration' ||
    pathname === '/oauth/register' ||
    pathname === '/oauth/token'
  ) {
    const forwardedRequest =
      pathname === '/.well-known/openid-configuration'
        ? new Request(`${origin}/.well-known/oauth-authorization-server`, request)
        : request;
    const res = await authServer.fetch(forwardedRequest, env, ctx);
    return withCors(res, request, env);
  }

  // Per-alias RFC 9728 Protected Resource Metadata (handles both canonical and trailing-slash probes!)
  const wkAliasSlug = parseAliasFromWellKnownPathname(pathname);
  if (wkAliasSlug) {
    const alias = await getAlias(env.VAULT_KV, wkAliasSlug);
    if (!alias) {
      return Response.json({ error: 'alias_not_found' }, { status: 404, headers: NO_STORE });
    }
    const resourceServer = createAliasResourceServer(origin, alias, authServer, {
      fetch: () => new Response('Not found', { status: 404 }),
    });
    const canonicalWellKnown = `${origin}/.well-known/oauth-protected-resource/a/${alias.slug}/mcp`;
    const canonicalReq =
      reqUrl.href === canonicalWellKnown ? request : new Request(canonicalWellKnown, request);
    const res = await resourceServer.fetch(canonicalReq, env, ctx);
    return withCors(res, request, env);
  }

  // Per-alias protected MCP endpoint: /a/:slug/mcp (also tolerates trailing slash)
  const mcpAliasSlug = parseAliasFromPathname(pathname);
  if (mcpAliasSlug) {
    const alias = await getAlias(env.VAULT_KV, mcpAliasSlug);
    if (!alias) {
      return Response.json({ error: 'alias_not_found' }, { status: 404, headers: NO_STORE });
    }
    if (!apiOriginAllowed(request, env)) {
      return new Response('Forbidden origin', { status: 403, headers: NO_STORE });
    }
    const apiHandler = {
      async fetch(req, handlerEnv, handlerCtx) {
        if (
          handlerCtx.props?.owner !== PASSPORT_OWNER ||
          handlerCtx.props?.epoch !== (handlerEnv.AUTH_EPOCH || '1') ||
          handlerCtx.props?.alias !== alias.slug
        ) {
          return new Response('Unauthorized', {
            status: 401,
            headers: {
              ...NO_STORE,
              'WWW-Authenticate': `Bearer realm="OAuth", error="invalid_token", resource_metadata="${origin}/.well-known/oauth-protected-resource/a/${alias.slug}/mcp"`,
            },
          });
        }
        return await proxyMcpRequest(req, alias, handlerEnv);
      },
    };
    const resourceServer = createAliasResourceServer(origin, alias, authServer, apiHandler);
    // Normalize trailing slash on incoming /a/:slug/mcp/ before OAuthResourceServer audience check
    const normalizedReq = pathname.endsWith('/')
      ? new Request(aliasResourceUrl(origin, alias.slug) + reqUrl.search, request)
      : request;
    const res = await resourceServer.fetch(normalizedReq, env, ctx);
    return withCors(res, request, env);
  }

  return new Response('Not found', { status: 404, headers: NO_STORE });
}

export default {
  async fetch(request, env, ctx) {
    return handleRequest(request, env, ctx);
  },
  async scheduled(_controller, env, ctx) {
    ctx.waitUntil(
      (async () => {
        await refreshExpiringAliases(env);
        const origin = configuredOrigin(env);
        if (origin && env.OAUTH_KV && env.VAULT_KV) {
          const slugs = await listAliasSlugs(env.VAULT_KV);
          const authServer = createAuthorizationServer(origin, slugs, env);
          await authServer.purgeExpiredData(env);
        }
      })()
    );
  },
};
