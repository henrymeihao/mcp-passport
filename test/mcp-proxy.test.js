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
        { name: 'list_messages', description: 'List inbox messages' },
        { name: 'send_email', description: 'Send an email' },
        { name: 'get_secret_config', description: 'Secret config' },
      ],
    },
  };
  const tracked = new Map([['1', 'tools/list']]);
  const rewritten = rewriteIncomingJsonRpc(rpcResponse, sampleAlias, tracked);
  assert.equal(rewritten.result.tools.length, 1);
  assert.equal(rewritten.result.tools[0].name, 'work_gmail_list_messages');
  assert.equal(rewritten.result.tools[0].description, '[Work Gmail] List inbox messages');

  const sse = `event: message\ndata: ${JSON.stringify(rpcResponse)}\n\n`;
  const rewrittenSse = rewriteSsePayload(sse, sampleAlias, tracked);
  assert.ok(rewrittenSse.includes('"work_gmail_list_messages"'));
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
