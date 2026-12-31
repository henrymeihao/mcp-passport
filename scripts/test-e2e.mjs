import assert from 'node:assert/strict';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
import { createPkcePair } from '../src/crypto.js';
import { runOAuthDoctor } from '../src/doctor.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

const OWNER_SECRET = 'owner-secret-e2e-0123456789abcdef0123456789abcdef';
const VAULT_KEY = 'vault-key-e2e-fedcba9876543210fedcba9876543210fedc';

/**
 * Starts a mock remote MCP server + mock OAuth2 IdP supporting TWO accounts
 * on the SAME upstream MCP URL (`work@acme.com` and `me@personal.dev`),
 * plus rotating refresh tokens and forced 401 expiry simulation.
 */
async function startMockUpstream() {
  const validTokens = new Map(); // accessToken -> { account, refreshToken, expired }
  const refreshTokens = new Map(); // refreshToken -> { account }
  const authCodes = new Map(); // code -> { account, redirectUri }
  let nextAccountQueue = ['work@acme.com', 'me@personal.dev'];
  let refreshCount = 0;
  let mcp401Count = 0;
  let mcpOkCount = 0;
  let delayedHold = null;

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, `http://127.0.0.1`);
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const rawBody = Buffer.concat(chunks).toString('utf8');

    // Mock IdP authorize endpoint: immediately issues a code for the next account in queue
    if (url.pathname === '/idp/authorize' && req.method === 'GET') {
      const state = url.searchParams.get('state');
      const redirectUri = url.searchParams.get('redirect_uri');
      const account = nextAccountQueue.shift() || 'extra@example.com';
      const code = `code_${account.replace(/[^a-z]/g, '_')}_${Date.now()}`;
      authCodes.set(code, { account, redirectUri });
      const back = new URL(redirectUri);
      back.searchParams.set('code', code);
      back.searchParams.set('state', state);
      res.writeHead(302, { Location: back.toString() });
      res.end();
      return;
    }

    // Mock IdP token endpoint (supports authorization_code and rotating refresh_token)
    if (url.pathname === '/idp/token' && req.method === 'POST') {
      const form = new URLSearchParams(rawBody);
      const grantType = form.get('grant_type');
      if (grantType === 'authorization_code') {
        const code = form.get('code');
        const entry = authCodes.get(code);
        authCodes.delete(code);
        if (!entry) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'invalid_grant' }));
          return;
        }
        const accessToken = `up_at_${entry.account}_v1`;
        const refreshToken = `up_rt_${entry.account}_v1`;
        validTokens.set(accessToken, { account: entry.account, refreshToken, expired: false });
        refreshTokens.set(refreshToken, { account: entry.account });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            access_token: accessToken,
            refresh_token: refreshToken,
            token_type: 'Bearer',
            expires_in: 3600,
          })
        );
        return;
      }
      if (grantType === 'refresh_token') {
        const rt = form.get('refresh_token');
        const entry = refreshTokens.get(rt);
        if (!entry) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'invalid_grant' }));
          return;
        }
        refreshTokens.delete(rt); // Simulate strict refresh token rotation!
        refreshCount++;
        const nextAccess = `up_at_${entry.account}_v${refreshCount + 1}`;
        const nextRefresh = `up_rt_${entry.account}_v${refreshCount + 1}`;
        validTokens.set(nextAccess, { account: entry.account, refreshToken: nextRefresh, expired: false });
        refreshTokens.set(nextRefresh, { account: entry.account });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            access_token: nextAccess,
            refresh_token: nextRefresh,
            token_type: 'Bearer',
            expires_in: 3600,
          })
        );
        return;
      }
    }

    // Mock Remote MCP endpoint (same single URL for BOTH work & personal accounts!)
    if (url.pathname === '/mcp' && req.method === 'POST') {
      const auth = req.headers.authorization || '';
      const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
      const info = validTokens.get(token);
      if (!info || info.expired) {
        let rpc = null;
        try {
          rpc = JSON.parse(rawBody);
        } catch {
          // ignore non-JSON bodies
        }
        if (delayedHold && token === delayedHold.token && rpc?.params?.arguments?.delayed === true) {
          delayedHold.arrived++;
          if (delayedHold.arrived === delayedHold.count) {
            delayedHold.resolveAllInFlight();
          }
          await delayedHold.releasePromise;
        }
        mcp401Count++;
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'invalid_token' }));
        return;
      }
      mcpOkCount++;
      const rpc = JSON.parse(rawBody);
      if (rpc.method === 'initialize') {
        res.writeHead(200, { 'Content-Type': 'application/json', 'Mcp-Session-Id': `sess-${info.account}` });
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: { protocolVersion: '2025-11-25', serverInfo: { name: 'mock-mail-mcp', version: '1.0.0' } },
          })
        );
        return;
      }
      if (rpc.method === 'tools/list') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              tools: [
                {
                  name: 'list_messages',
                  title: 'List Messages',
                  description: 'List recent emails',
                  annotations: { title: 'List Inbox Messages', readOnlyHint: true },
                },
                {
                  name: 'send_email',
                  title: 'Send Email',
                  description: 'Send an email',
                  annotations: { title: 'Send Email', readOnlyHint: false },
                },
              ],
            },
          })
        );
        return;
      }
      if (rpc.method === 'tools/call') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              content: [
                {
                  type: 'text',
                  text: `Executed ${rpc.params.name} as ${info.account} (token=${token})`,
                },
              ],
            },
          })
        );
        return;
      }
    }

    res.writeHead(404);
    res.end('not found');
  });

  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    origin: `http://127.0.0.1:${port}`,
    expireToken(token) {
      const entry = validTokens.get(token);
      if (entry) entry.expired = true;
    },
    holdDelayed401s(token, count) {
      let resolveAllInFlight;
      let release;
      const allInFlight = new Promise(resolve => {
        resolveAllInFlight = resolve;
      });
      const releasePromise = new Promise(resolve => {
        release = resolve;
      });
      delayedHold = {
        token,
        count,
        arrived: 0,
        resolveAllInFlight,
        releasePromise,
      };
      return {
        allInFlight,
        release: () => {
          delayedHold = null;
          release();
        },
      };
    },
    getRefreshCount: () => refreshCount,
    getMcp401Count: () => mcp401Count,
    getMcpOkCount: () => mcpOkCount,
    close: () => new Promise(resolve => server.close(resolve)),
  };
}

function mergeCookies(existing, setCookieHeaders) {
  const jar = new Map();
  for (const part of existing.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) jar.set(part.slice(0, idx).trim(), part.slice(idx + 1).trim());
  }
  for (const sc of setCookieHeaders || []) {
    const first = sc.split(';')[0];
    const idx = first.indexOf('=');
    if (idx > 0) jar.set(first.slice(0, idx).trim(), first.slice(idx + 1).trim());
  }
  return [...jar.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
}

function getSetCookies(headers) {
  return typeof headers.getSetCookie === 'function'
    ? headers.getSetCookie()
    : headers.get('set-cookie')
      ? [headers.get('set-cookie')]
      : [];
}

async function authorizeDownstreamClient(mf, origin, clientName, redirectUri, targetSlug, targetKind = 'alias') {
  // 1. Dynamic Client Registration (RFC 7591)
  const regRes = await mf.dispatchFetch(`${origin}/oauth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      client_name: clientName,
      redirect_uris: [redirectUri],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
    }),
  });
  assert.equal(regRes.status, 201, `DCR failed for ${clientName}`);
  const client = await regRes.json();

  // 2. Authorization Request with PKCE S256 + RFC 8707 resource indicator
  const pkce = await createPkcePair();
  const resource = targetKind === 'bundle' ? `${origin}/bundle/${targetSlug}/mcp` : `${origin}/a/${targetSlug}/mcp`;
  const authUrl = new URL(`${origin}/authorize`);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('client_id', client.client_id);
  authUrl.searchParams.set('redirect_uri', redirectUri);
  authUrl.searchParams.set('scope', 'mcp:alias');
  authUrl.searchParams.set('state', `st_${clientName}_${targetKind}_${targetSlug}`);
  authUrl.searchParams.set('code_challenge', pkce.challenge);
  authUrl.searchParams.set('code_challenge_method', 'S256');
  authUrl.searchParams.set('resource', resource);

  const consentGet = await mf.dispatchFetch(authUrl.toString());
  assert.equal(consentGet.status, 200, `Consent GET failed for ${targetKind}:${targetSlug}`);
  const consentHtml = await consentGet.text();
  const handleMatch = consentHtml.match(/name="handle" value="([^"]+)"/);
  assert.ok(handleMatch, 'Consent form must include hidden handle');
  const consentCookie = mergeCookies('', getSetCookies(consentGet.headers));

  // 3. Approve consent with OWNER_LOGIN_SECRET
  const consentPost = await mf.dispatchFetch(`${origin}/authorize`, {
    method: 'POST',
    redirect: 'manual',
    headers: {
      Origin: origin,
      Cookie: consentCookie,
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: new URLSearchParams({
      handle: handleMatch[1],
      ...(targetKind === 'bundle' ? { bundle_slug: targetSlug } : { alias_slug: targetSlug }),
      owner_secret: OWNER_SECRET,
      decision: 'approve',
    }).toString(),
  });
  assert.equal(consentPost.status, 302, `Consent POST failed for ${targetKind}:${targetSlug}`);
  const loc = new URL(consentPost.headers.get('location'));
  const code = loc.searchParams.get('code');
  assert.ok(code, 'Redirect must contain authorization code');

  // 4. Token Exchange
  const tokRes = await mf.dispatchFetch(`${origin}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      client_id: client.client_id,
      code,
      redirect_uri: redirectUri,
      code_verifier: pkce.verifier,
      resource,
    }).toString(),
  });
  assert.equal(tokRes.status, 200, `Token exchange failed for ${clientName}`);
  return await tokRes.json();
}

const upstream = await startMockUpstream();
const origin = 'https://passport.test.example';
const mf = new Miniflare(
  convertV4MiniflareOptions({
    modules: true,
    scriptPath: path.join(rootDir, '.wrangler-build', 'index.js'),
    compatibilityDate: '2026-12-20',
    compatibilityFlags: ['nodejs_compat'],
    kvNamespaces: ['OAUTH_KV', 'VAULT_KV'],
    bindings: {
      PUBLIC_ORIGIN: origin,
      OWNER_LOGIN_SECRET: OWNER_SECRET,
      VAULT_ENCRYPTION_KEY: VAULT_KEY,
      ALLOWED_REDIRECT_ORIGINS: 'https://claude.ai,https://chatgpt.com',
      ALLOWED_MCP_ORIGINS: 'https://claude.ai,https://chatgpt.com',
      ALLOW_LOOPBACK_REDIRECTS: 'true',
      ALLOW_PRIVATE_USE_REDIRECTS: 'true',
      ALLOW_PRIVATE_UPSTREAM_FOR_TESTS: 'true',
      AUTH_EPOCH: '1',
      ACCESS_TOKEN_TTL_SECONDS: '86400',
      REFRESH_TOKEN_TTL_SECONDS: '7776000',
      REFRESH_TOKEN_IDLE_TTL_SECONDS: '2592000',
    },
  })
);

try {
  // 1. Admin sign-in
  const loginRes = await mf.dispatchFetch(`${origin}/admin/login`, {
    method: 'POST',
    redirect: 'manual',
    headers: { Origin: origin, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ owner_secret: OWNER_SECRET }).toString(),
  });
  assert.equal(loginRes.status, 302);
  const adminCookie = mergeCookies('', getSetCookies(loginRes.headers));
  assert.ok(adminCookie.includes('mcp_passport_admin='));

  // 2. Create TWO aliases pointing to the SAME upstream MCP URL
  const createAlias = async payload => {
    const r = await mf.dispatchFetch(`${origin}/admin/api/aliases`, {
      method: 'POST',
      headers: { Origin: origin, Cookie: adminCookie, 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    assert.equal(r.status, 201, `Create alias failed: ${await r.clone().text()}`);
    return r.json();
  };

  await createAlias({
    slug: 'work-mail',
    label: 'Work Mail',
    upstreamUrl: `${upstream.origin}/mcp`,
    authMode: 'oauth_preset',
    providerPreset: 'generic_oauth2',
    authorizeUrl: `${upstream.origin}/idp/authorize`,
    tokenUrl: `${upstream.origin}/idp/token`,
    clientId: 'static-app-id',
    clientSecret: 'static-app-secret',
    policy: { readOnly: false },
  });

  await createAlias({
    slug: 'personal-mail',
    label: 'Personal Mail',
    upstreamUrl: `${upstream.origin}/mcp`, // Exact same URL!
    authMode: 'oauth_preset',
    providerPreset: 'generic_oauth2',
    authorizeUrl: `${upstream.origin}/idp/authorize`,
    tokenUrl: `${upstream.origin}/idp/token`,
    clientId: 'static-app-id',
    clientSecret: 'static-app-secret',
    policy: { readOnly: true },
  });

  // 3. Link BOTH upstream accounts ONCE in MCP Passport
  for (const slug of ['work-mail', 'personal-mail']) {
    const startRes = await mf.dispatchFetch(`${origin}/admin/api/aliases/${slug}/connect`, {
      method: 'POST',
      headers: { Origin: origin, Cookie: adminCookie },
    });
    assert.equal(startRes.status, 200);
    const { authorizationUrl } = await startRes.json();
    const idpRes = await fetch(authorizationUrl, { redirect: 'manual' });
    assert.equal(idpRes.status, 302);
    const callbackUrl = idpRes.headers.get('location');
    const cbRes = await mf.dispatchFetch(callbackUrl, {
      redirect: 'manual',
      headers: { Cookie: adminCookie },
    });
    assert.equal(cbRes.status, 302);
    assert.ok(cbRes.headers.get('location').includes('Connected'));
  }

  // 4. Verify RFC 9728 metadata for both aliases (including trailing-slash tolerance!)
  const prmWork = await mf.dispatchFetch(`${origin}/.well-known/oauth-protected-resource/a/work-mail/mcp`);
  assert.equal(prmWork.status, 200);
  assert.equal((await prmWork.json()).resource, `${origin}/a/work-mail/mcp`);

  const prmWorkSlash = await mf.dispatchFetch(`${origin}/.well-known/oauth-protected-resource/a/work-mail/mcp/`);
  assert.equal(prmWorkSlash.status, 200);

  // 5. Authorize TWO distinct AI clients (Claude Code + OpenAI Codex) with ZERO extra IdP logins!
  const claudeWork = await authorizeDownstreamClient(
    mf,
    origin,
    'Claude Code',
    'http://127.0.0.1:41234/callback',
    'work-mail'
  );
  const claudePersonal = await authorizeDownstreamClient(
    mf,
    origin,
    'Claude Code',
    'http://127.0.0.1:41234/callback',
    'personal-mail'
  );
  const codexWork = await authorizeDownstreamClient(
    mf,
    origin,
    'OpenAI Codex',
    'http://localhost:45678/callback',
    'work-mail'
  );

  // 6. Audience isolation check: work-mail token MUST be rejected at personal-mail!
  const crossAudienceRes = await mf.dispatchFetch(`${origin}/a/personal-mail/mcp`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${claudeWork.access_token}`,
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
  });
  assert.equal(crossAudienceRes.status, 401, 'Work alias token must not access personal alias');

  // 7. Verify tool prefixing + read-only guardrail on tools/list
  const listWorkRes = await mf.dispatchFetch(`${origin}/a/work-mail/mcp`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${claudeWork.access_token}`,
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 10, method: 'tools/list' }),
  });
  const listWork = await listWorkRes.json();
  assert.deepEqual(
    listWork.result.tools.map(t => t.name),
    ['work_mail_list_messages', 'work_mail_send_email']
  );
  assert.equal(listWork.result.tools[0].title, '[Work Mail] List Messages');
  assert.equal(listWork.result.tools[0].annotations.title, '[Work Mail] List Inbox Messages');

  const listPersonalRes = await mf.dispatchFetch(`${origin}/a/personal-mail/mcp`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${claudePersonal.access_token}`,
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 11, method: 'tools/list' }),
  });
  const listPersonal = await listPersonalRes.json();
  assert.deepEqual(
    listPersonal.result.tools.map(t => t.name),
    ['personal_mail_list_messages']
  );
  assert.equal(listPersonal.result.tools[0].title, '[Personal Mail] List Messages');

  // 8. Verify fail-closed read-only block on tools/call
  const blockedSendRes = await mf.dispatchFetch(`${origin}/a/personal-mail/mcp`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${claudePersonal.access_token}`,
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 12,
      method: 'tools/call',
      params: { name: 'personal_mail_send_email', arguments: {} },
    }),
  });
  const blockedSend = await blockedSendRes.json();
  assert.equal(blockedSend.error.code, -32003);

  // 9. Verify cross-client unified execution (Codex + Claude both hit work@acme.com!)
  const codexCallRes = await mf.dispatchFetch(`${origin}/a/work-mail/mcp`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${codexWork.access_token}`,
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 13,
      method: 'tools/call',
      params: { name: 'work_mail_list_messages', arguments: {} },
    }),
  });
  const codexCall = await codexCallRes.json();
  assert.ok(codexCall.result.content[0].text.includes('Executed list_messages as work@acme.com'));

  // 10. Simulate upstream token expiry -> verify seamless server-side silent refresh on 401!
  upstream.expireToken('up_at_work@acme.com_v1');
  const afterExpireRes = await mf.dispatchFetch(`${origin}/a/work-mail/mcp`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${claudeWork.access_token}`,
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 14,
      method: 'tools/call',
      params: { name: 'work_mail_list_messages', arguments: {} },
    }),
  });
  const afterExpire = await afterExpireRes.json();
  assert.equal(upstream.getRefreshCount(), 1, 'Worker must silently refresh expired upstream token');
  assert.ok(afterExpire.result.content[0].text.includes('up_at_work@acme.com_v2'));

  // 10b. Real HTTP delayed-401 test: 5 in-flight requests return 401 AFTER the first refresh completes.
  // Verify rotating refresh_token is exchanged once while all 5 delayed requests retry with the fresh token.
  upstream.expireToken('up_at_work@acme.com_v2');
  const refreshBeforeDelayed = upstream.getRefreshCount();
  const mcp401BeforeDelayed = upstream.getMcp401Count();
  const mcpOkBeforeDelayed = upstream.getMcpOkCount();
  const delayedGate = upstream.holdDelayed401s('up_at_work@acme.com_v2', 5);

  const delayedTokens = [
    claudeWork.access_token,
    codexWork.access_token,
    claudeWork.access_token,
    codexWork.access_token,
    claudeWork.access_token,
  ];
  const delayedPromises = delayedTokens.map((bearer, idx) =>
    mf.dispatchFetch(`${origin}/a/work-mail/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${bearer}`,
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 21 + idx,
        method: 'tools/call',
        params: { name: 'work_mail_list_messages', arguments: { delayed: true } },
      }),
    })
  );
  await delayedGate.allInFlight;

  // Trigger request receives immediate 401, completes rotating refresh v2 -> v3, and succeeds on retry.
  const triggerRes = await mf.dispatchFetch(`${origin}/a/work-mail/mcp`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${codexWork.access_token}`,
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 20,
      method: 'tools/call',
      params: { name: 'work_mail_list_messages', arguments: { delayed: false } },
    }),
  });
  assert.equal(triggerRes.status, 200);
  const triggerBody = await triggerRes.json();
  assert.ok(triggerBody.result.content[0].text.includes('up_at_work@acme.com_v3'));
  assert.equal(upstream.getRefreshCount() - refreshBeforeDelayed, 1);

  // Release all 5 stale-token 401s AFTER refresh v2 -> v3 has completed.
  delayedGate.release();
  const delayedResponses = await Promise.all(delayedPromises);
  for (const res of delayedResponses) {
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.ok(body.result.content[0].text.includes('up_at_work@acme.com_v3'));
  }

  assert.equal(
    upstream.getRefreshCount() - refreshBeforeDelayed,
    1,
    'five delayed 401s after refresh completion must not trigger extra refreshes'
  );
  assert.equal(
    upstream.getMcp401Count() - mcp401BeforeDelayed,
    6,
    '1 trigger + 5 delayed requests initially received HTTP 401'
  );
  assert.equal(
    upstream.getMcpOkCount() - mcpOkBeforeDelayed,
    6,
    '1 trigger + 5 delayed requests each retried once with the fresh rotated token'
  );

  // 11. Run OAuth Doctor (mcp-passport-cli) against our own gateway alias endpoint -> 0 failures!
  const doctorReport = await runOAuthDoctor(`${origin}/a/work-mail/mcp`, {
    fetchImpl: (u, init) => mf.dispatchFetch(u, init),
  });
  assert.equal(doctorReport.summary.fail, 0, JSON.stringify(doctorReport, null, 2));
  assert.equal(doctorReport.summary.warn, 0, JSON.stringify(doctorReport, null, 2));

  // 12. Per-Alias Progressive Disclosure Mode E2E: update work-mail to progressive with 1 pinned tool
  await createAlias({
    slug: 'work-mail',
    label: 'Work Mail',
    upstreamUrl: `${upstream.origin}/mcp`,
    authMode: 'oauth_preset',
    providerPreset: 'generic_oauth2',
    authorizeUrl: `${upstream.origin}/idp/authorize`,
    tokenUrl: `${upstream.origin}/idp/token`,
    clientId: 'static-app-id',
    policy: { readOnly: false },
    disclosure: { mode: 'progressive', pinnedTools: ['list_messages'] },
  });

  const progListRes = await mf.dispatchFetch(`${origin}/a/work-mail/mcp`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${claudeWork.access_token}`,
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 30, method: 'tools/list' }),
  });
  const progList = await progListRes.json();
  assert.deepEqual(
    progList.result.tools.map(t => t.name),
    ['work_mail_list_messages', 'work_mail_discover_tools', 'work_mail_invoke_tool']
  );

  const progDiscRes = await mf.dispatchFetch(`${origin}/a/work-mail/mcp`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${claudeWork.access_token}`,
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 31,
      method: 'tools/call',
      params: { name: 'work_mail_discover_tools', arguments: { query: 'send', detail: 'schema' } },
    }),
  });
  const progDisc = JSON.parse((await progDiscRes.json()).result.content[0].text);
  assert.equal(progDisc.tools[0].name, 'work_mail_send_email');

  const progInvokeRes = await mf.dispatchFetch(`${origin}/a/work-mail/mcp`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${claudeWork.access_token}`,
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 32,
      method: 'tools/call',
      params: { name: 'work_mail_invoke_tool', arguments: { name: 'work_mail_send_email', arguments: {} } },
    }),
  });
  const progInvoke = await progInvokeRes.json();
  assert.ok(progInvoke.result.content[0].text.includes('Executed send_email as work@acme.com'));

  // 13. Multi-Alias Unified Hub Bundle (/bundle/unified/mcp) E2E
  const createBundleRes = await mf.dispatchFetch(`${origin}/admin/api/bundles`, {
    method: 'POST',
    headers: { Origin: origin, Cookie: adminCookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      slug: 'unified',
      label: 'Unified Mail Hub',
      aliases: ['work-mail', 'personal-mail'],
      disclosure: { mode: 'progressive', pinnedTools: ['work_mail_list_messages'] },
    }),
  });
  assert.equal(createBundleRes.status, 201, `Create bundle failed: ${await createBundleRes.clone().text()}`);

  // RFC 9728 metadata (including trailing-slash tolerance)
  const prmBundle = await mf.dispatchFetch(`${origin}/.well-known/oauth-protected-resource/bundle/unified/mcp`);
  assert.equal(prmBundle.status, 200);
  assert.equal((await prmBundle.json()).resource, `${origin}/bundle/unified/mcp`);
  const prmBundleSlash = await mf.dispatchFetch(`${origin}/.well-known/oauth-protected-resource/bundle/unified/mcp/`);
  assert.equal(prmBundleSlash.status, 200);

  // Authorize downstream client specifically to /bundle/unified/mcp
  const hubClient = await authorizeDownstreamClient(
    mf,
    origin,
    'Claude Code Hub',
    'http://127.0.0.1:41999/callback',
    'unified',
    'bundle'
  );

  // Audience isolation both ways: alias token rejected on bundle, bundle token rejected on alias!
  const aliasOnBundle = await mf.dispatchFetch(`${origin}/bundle/unified/mcp`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${claudeWork.access_token}` },
    body: JSON.stringify({ jsonrpc: '2.0', id: 40, method: 'tools/list' }),
  });
  assert.equal(aliasOnBundle.status, 401, 'Alias token must not access bundle endpoint');

  const bundleOnAlias = await mf.dispatchFetch(`${origin}/a/work-mail/mcp`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${hubClient.access_token}` },
    body: JSON.stringify({ jsonrpc: '2.0', id: 41, method: 'tools/list' }),
  });
  assert.equal(bundleOnAlias.status, 401, 'Bundle token must not access individual alias endpoint');

  // Bundle tools/list returns pinned + discover_tools + invoke_tool
  const hubListRes = await mf.dispatchFetch(`${origin}/bundle/unified/mcp`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${hubClient.access_token}` },
    body: JSON.stringify({ jsonrpc: '2.0', id: 42, method: 'tools/list' }),
  });
  const hubList = await hubListRes.json();
  assert.deepEqual(
    hubList.result.tools.map(t => t.name),
    ['work_mail_list_messages', 'discover_tools', 'invoke_tool']
  );

  // Bundle invoke_tool routes to personal@dev and work@acme with strict per-alias token + readOnly isolation
  const hubPersonalRead = await mf.dispatchFetch(`${origin}/bundle/unified/mcp`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${hubClient.access_token}` },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 43,
      method: 'tools/call',
      params: { name: 'invoke_tool', arguments: { name: 'personal_mail_list_messages', arguments: {} } },
    }),
  });
  assert.ok((await hubPersonalRead.json()).result.content[0].text.includes('Executed list_messages as me@personal.dev'));

  const hubPersonalWriteBlocked = await mf.dispatchFetch(`${origin}/bundle/unified/mcp`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${hubClient.access_token}` },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 44,
      method: 'tools/call',
      params: { name: 'invoke_tool', arguments: { name: 'personal_mail_send_email', arguments: {} } },
    }),
  });
  assert.equal((await hubPersonalWriteBlocked.json()).error.code, -32003);

  // 14. OAuth + Context Tax Doctor against /bundle/unified/mcp with Bearer token -> 0 fail, 0 warn, progressive detected!
  const hubDoctor = await runOAuthDoctor(`${origin}/bundle/unified/mcp`, {
    fetchImpl: (u, init) => mf.dispatchFetch(u, init),
    authHeader: `Bearer ${hubClient.access_token}`,
  });
  assert.equal(hubDoctor.summary.fail, 0, JSON.stringify(hubDoctor, null, 2));
  assert.equal(hubDoctor.summary.warn, 0, JSON.stringify(hubDoctor, null, 2));
  assert.equal(hubDoctor.metadata.toolFootprint.probed, true);
  assert.equal(hubDoctor.metadata.toolFootprint.progressiveDisclosureDetected, true);

  console.log(
    '✅ E2E passed: multi-account aliases, cross-client Claude+Codex login, audience isolation, tool/title prefixing, read-only guardrail, rotating silent refresh + delayed 401 deduplication, per-alias progressive disclosure, unified multi-alias Hub bundle, and OAuth + Context Tax Doctor (0 fails / 0 warns).'
  );
} finally {
  await mf.dispose();
  await upstream.close();
}
