import test from 'node:test';
import assert from 'node:assert/strict';
import {
  evaluateToolPolicy,
  proxyMcpRequest,
  rewriteIncomingJsonRpc,
  rewriteOutgoingJsonRpc,
  rewriteSsePayload,
} from '../src/mcp-proxy.js';
import { saveAliasToken } from '../src/vault.js';

const KEY = 'k'.repeat(48);

function createMemoryKv() {
  const store = new Map();
  return {
    async get(k, type) {
      if (!store.has(k)) return null;
      const v = store.get(k);
      return type === 'json' ? JSON.parse(v) : v;
    },
    async put(k, v) {
      store.set(k, String(v));
    },
    async delete(k) {
      store.delete(k);
    },
  };
}

const sampleAlias = {
  slug: 'work-gmail',
  label: 'Work Gmail',
  upstreamUrl: 'https://mcp.example.com/mcp',
  authMode: 'oauth_preset',
  providerPreset: 'google',
  clientId: 'cid-1',
  toolPrefix: 'work_gmail_',
  descriptionPrefix: '[Work Gmail] ',
  enabled: true,
  policy: {
    readOnly: true,
    allowTools: [],
    denyTools: ['get_secret_*'],
  },
};

test('evaluateToolPolicy enforces readOnly, annotations, allowTools, and denyTools', () => {
  assert.equal(
    evaluateToolPolicy({ name: 'search_messages', annotations: { readOnlyHint: true } }, { readOnly: true }).allowed,
    true
  );
  assert.equal(
    evaluateToolPolicy({ name: 'send_email', annotations: { readOnlyHint: false } }, { readOnly: true }).allowed,
    false
  );
  assert.equal(evaluateToolPolicy('delete_thread', { readOnly: true }).allowed, false);
  assert.equal(evaluateToolPolicy('list_labels', { readOnly: true }).allowed, true);
  assert.equal(
    evaluateToolPolicy('get_secret_key', { readOnly: true, denyTools: ['get_secret_*'] }).allowed,
    false
  );
  assert.equal(
    evaluateToolPolicy('search_messages', { allowTools: ['list_*'] }).allowed,
    false
  );
});

test('rewriteIncomingJsonRpc & rewriteSsePayload prefix and filter tools', () => {
  const rpcResponse = {
    jsonrpc: '2.0',
    id: 1,
    result: {
      tools: [
        {
          name: 'list_messages',
          title: 'List Messages',
          description: 'List inbox messages',
          annotations: { title: 'List Inbox Messages', readOnlyHint: true },
        },
        { name: 'send_email', title: 'Send Email', description: 'Send an email' },
        { name: 'get_secret_config', description: 'Secret config' },
      ],
    },
  };
  const tracked = new Map([['1', 'tools/list']]);
  const rewritten = rewriteIncomingJsonRpc(rpcResponse, sampleAlias, tracked);
  assert.equal(rewritten.result.tools.length, 1);
  assert.equal(rewritten.result.tools[0].name, 'work_gmail_list_messages');
  assert.equal(rewritten.result.tools[0].title, '[Work Gmail] List Messages');
  assert.equal(rewritten.result.tools[0].annotations.title, '[Work Gmail] List Inbox Messages');
  assert.equal(rewritten.result.tools[0].annotations.readOnlyHint, true);
  assert.equal(rewritten.result.tools[0].description, '[Work Gmail] List inbox messages');

  // Re-applying prefixing is idempotent and trims clean spacing when descriptionPrefix has no trailing space
  const rewrittenAgain = rewriteIncomingJsonRpc(rewritten, { ...sampleAlias, descriptionPrefix: '[Work Gmail]' }, tracked);
  assert.equal(rewrittenAgain.result.tools[0].name, 'work_gmail_list_messages');
  assert.equal(rewrittenAgain.result.tools[0].title, '[Work Gmail] List Messages');
  assert.equal(rewrittenAgain.result.tools[0].annotations.title, '[Work Gmail] List Inbox Messages');
  assert.equal(rewrittenAgain.result.tools[0].description, '[Work Gmail] List inbox messages');

  // Prompts also carry alias prefix in name, title, and description
  const promptResponse = {
    jsonrpc: '2.0',
    id: 2,
    result: {
      prompts: [{ name: 'draft_reply', title: 'Draft Reply', description: 'Draft an email reply' }],
    },
  };
  const rewrittenPrompts = rewriteIncomingJsonRpc(promptResponse, sampleAlias, new Map([['2', 'prompts/list']]));
  assert.equal(rewrittenPrompts.result.prompts[0].name, 'work_gmail_draft_reply');
  assert.equal(rewrittenPrompts.result.prompts[0].title, '[Work Gmail] Draft Reply');
  assert.equal(rewrittenPrompts.result.prompts[0].description, '[Work Gmail] Draft an email reply');

  const sse = `event: message\ndata: ${JSON.stringify(rpcResponse)}\n\n`;
  const rewrittenSse = rewriteSsePayload(sse, sampleAlias, tracked);
  assert.ok(rewrittenSse.includes('"work_gmail_list_messages"'));
  assert.ok(rewrittenSse.includes('"[Work Gmail] List Messages"'));
  assert.ok(!rewrittenSse.includes('send_email'));
});

test('rewriteOutgoingJsonRpc strips prefix and fail-closes blocked tools/call', async () => {
  const okCall = rewriteOutgoingJsonRpc(
    { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'work_gmail_list_messages', arguments: {} } },
    sampleAlias
  );
  assert.equal(okCall.blockedResponse, undefined);
  assert.equal(okCall.body.params.name, 'list_messages');

  const blockedMutating = rewriteOutgoingJsonRpc(
    { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'work_gmail_send_email', arguments: {} } },
    sampleAlias
  );
  assert.ok(blockedMutating.blockedResponse);
  const errJson = await blockedMutating.blockedResponse.json();
  assert.equal(errJson.error.code, -32003);

  const wrongPrefix = rewriteOutgoingJsonRpc(
    { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'personal_gmail_list_messages', arguments: {} } },
    sampleAlias
  );
  assert.ok(wrongPrefix.blockedResponse);
  const wrongJson = await wrongPrefix.blockedResponse.json();
  assert.equal(wrongJson.error.code, -32602);
});

test('concurrent calls with expiring upstream token single-flight refresh only once', async () => {
  const kv = createMemoryKv();
  const env = { VAULT_KV: kv, VAULT_ENCRYPTION_KEY: KEY };
  const alias = {
    ...sampleAlias,
    slug: 'work-concurrent',
    toolPrefix: 'work_c_',
    policy: { readOnly: false, allowTools: [], denyTools: [] },
  };

  await saveAliasToken(
    kv,
    alias.slug,
    {
      accessToken: 'expired-access-1',
      refreshToken: 'rotating-rt-1',
      tokenType: 'Bearer',
      expiresAt: Math.floor(Date.now() / 1000) - 30,
      tokenUrl: 'https://idp.example.com/token',
      clientId: 'cid-1',
    },
    KEY
  );

  let refreshCalls = 0;
  let mcpCalls = 0;
  const mockFetch = async (url, init) => {
    if (String(url) === 'https://idp.example.com/token') {
      refreshCalls++;
      await new Promise(r => setTimeout(r, 40));
      return Response.json({
        access_token: `fresh-access-${refreshCalls}`,
        refresh_token: `rotating-rt-${refreshCalls + 1}`,
        expires_in: 3600,
      });
    }
    mcpCalls++;
    assert.equal(init.headers.get('Authorization'), 'Bearer fresh-access-1');
    return Response.json({ jsonrpc: '2.0', id: 1, result: { ok: true } });
  };

  const makeReq = () =>
    new Request('https://hub.example.com/a/work-concurrent/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer downstream-gateway-token' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
    });

  const responses = await Promise.all(
    Array.from({ length: 5 }, () => proxyMcpRequest(makeReq(), alias, env, { fetchImpl: mockFetch }))
  );

  assert.equal(refreshCalls, 1, 'rotating refresh_token must be exchanged exactly once across concurrent clients');
  assert.equal(mcpCalls, 5);
  for (const res of responses) {
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.result.ok, true);
  }
});

test('five delayed 401s after first refresh completes retry with new token without extra refreshes', async () => {
  const kv = createMemoryKv();
  const env = { VAULT_KV: kv, VAULT_ENCRYPTION_KEY: KEY };
  const alias = {
    ...sampleAlias,
    slug: 'work-delayed-401',
    toolPrefix: 'work_d_',
    policy: { readOnly: false, allowTools: [], denyTools: [] },
  };

  // Token appears valid by local clock, but upstream rejects stale-access-1 with 401.
  await saveAliasToken(
    kv,
    alias.slug,
    {
      accessToken: 'stale-access-1',
      refreshToken: 'rotating-rt-1',
      tokenType: 'Bearer',
      expiresAt: Math.floor(Date.now() / 1000) + 3600,
      tokenUrl: 'https://idp.example.com/token',
      clientId: 'cid-1',
    },
    KEY
  );

  let activeAccessToken = 'fresh-access-1';
  let expectedRefreshToken = 'rotating-rt-1';
  let refreshCalls = 0;
  let initial401Calls = 0;
  let retryCalls = 0;
  let delayedRetryCalls = 0;

  let releaseDelayed401s;
  const delayed401Gate = new Promise(resolve => {
    releaseDelayed401s = resolve;
  });
  let delayedArrived = 0;
  let allDelayedInFlight;
  const delayedArrivedGate = new Promise(resolve => {
    allDelayedInFlight = resolve;
  });
  let triggerRetryDone;
  const triggerCompletedGate = new Promise(resolve => {
    triggerRetryDone = resolve;
  });

  const mockFetch = async (url, init) => {
    if (String(url) === 'https://idp.example.com/token') {
      const form = new URLSearchParams(String(init.body || ''));
      assert.equal(form.get('refresh_token'), expectedRefreshToken, 'must use current rotating refresh_token');
      refreshCalls++;
      const nextAccess = `fresh-access-${refreshCalls}`;
      const nextRefresh = `rotating-rt-${refreshCalls + 1}`;
      activeAccessToken = nextAccess;
      expectedRefreshToken = nextRefresh;
      return Response.json({
        access_token: nextAccess,
        refresh_token: nextRefresh,
        expires_in: 3600,
      });
    }

    const rpc = JSON.parse(String(init.body || '{}'));
    const auth = init.headers.get('Authorization');

    if (auth !== `Bearer ${activeAccessToken}`) {
      initial401Calls++;
      if (rpc.id >= 1 && rpc.id <= 5) {
        delayedArrived++;
        if (delayedArrived === 5) allDelayedInFlight();
        // Hold these 5 stale-token 401s until AFTER the first refresh has completely finished.
        await delayed401Gate;
      }
      return Response.json({ error: 'invalid_token' }, { status: 401 });
    }

    retryCalls++;
    if (rpc.id === 0) {
      triggerRetryDone();
    } else if (rpc.id >= 1 && rpc.id <= 5) {
      delayedRetryCalls++;
    }
    return Response.json({ jsonrpc: '2.0', id: rpc.id, result: { ok: true, id: rpc.id } });
  };

  const makeReq = id =>
    new Request('https://hub.example.com/a/work-delayed-401/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer downstream-gateway-token' },
      body: JSON.stringify({ jsonrpc: '2.0', id, method: 'ping' }),
    });

  // 1. Start the 5 delayed requests first so all 5 capture stale-access-1 and wait in flight at upstream.
  const delayedPromises = Array.from({ length: 5 }, (_, idx) =>
    proxyMcpRequest(makeReq(idx + 1), alias, env, { fetchImpl: mockFetch })
  );
  await delayedArrivedGate;

  // 2. Start the trigger request (id=0): it gets 401, completes the single refresh, and succeeds on retry.
  const triggerRes = await proxyMcpRequest(makeReq(0), alias, env, { fetchImpl: mockFetch });
  await triggerCompletedGate;
  assert.equal(triggerRes.status, 200);
  assert.equal(refreshCalls, 1);

  // 3. Release the 5 delayed 401s AFTER the first refresh has completed and in-flight lock is cleared.
  releaseDelayed401s();
  const delayedResponses = await Promise.all(delayedPromises);

  assert.equal(refreshCalls, 1, 'delayed 401s for an already-rotated token must not trigger additional refreshes');
  assert.equal(initial401Calls, 6, '1 trigger + 5 delayed requests initially received 401');
  assert.equal(retryCalls, 6, '1 trigger + 5 delayed requests each retried once with the fresh token');
  assert.equal(delayedRetryCalls, 5, 'all 5 delayed 401s retried once after the first refresh completed');

  for (const res of delayedResponses) {
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.result.ok, true);
  }

  // 4. Verify a genuine 401 on the NEW token still triggers a real refresh.
  activeAccessToken = 'fresh-access-2';
  const laterRes = await proxyMcpRequest(makeReq(99), alias, env, { fetchImpl: mockFetch });
  assert.equal(laterRes.status, 200);
  assert.equal(refreshCalls, 2, 'a 401 against the newly rotated token must still trigger a fresh refresh');
  assert.equal(retryCalls, 7);
});
