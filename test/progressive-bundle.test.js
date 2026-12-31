import test from 'node:test';
import assert from 'node:assert/strict';
import {
  clearToolCatalogCache,
  proxyBundleMcpRequest,
  proxyMcpRequest,
} from '../src/mcp-proxy.js';
import {
  analyzeToolFootprint,
  buildAliasCatalogEntries,
  compareDisclosureFootprint,
} from '../src/progressive.js';
import {
  VaultError,
  deleteBundle,
  listBundles,
  saveAliasToken,
  upsertAlias,
  upsertBundle,
} from '../src/vault.js';

const KEY = 'p'.repeat(48);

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
    async list({ prefix = '' } = {}) {
      const keys = [...store.keys()]
        .filter(k => k.startsWith(prefix))
        .map(name => ({ name }));
      return { keys, list_complete: true };
    },
  };
}

function makeLargeToolCatalog(count = 20) {
  const tools = [];
  for (let i = 0; i < count; i++) {
    tools.push({
      name: i % 2 === 0 ? `search_item_${i}` : `update_item_${i}`,
      title: `Tool ${i}`,
      description: `Detailed operational manual and schema guidance for tool #${i}. `.repeat(10),
      inputSchema: {
        type: 'object',
        properties: {
          query: { type: 'string', description: 'Primary query string '.repeat(6) },
          limit: { type: 'integer', description: 'Maximum records to return '.repeat(5) },
          filters: { type: 'object', description: 'Optional structured filter criteria '.repeat(6) },
        },
        required: ['query'],
      },
      annotations: { readOnlyHint: i % 2 === 0, destructiveHint: false },
    });
  }
  return tools;
}

test('analyzeToolFootprint and compareDisclosureFootprint calculate token savings accurately', () => {
  const rawTools = makeLargeToolCatalog(24);
  const fp = analyzeToolFootprint(rawTools, { instructions: 'A'.repeat(2000) });
  assert.equal(fp.toolCount, 24);
  assert.equal(fp.readOnlyHintCount, 24);
  assert.equal(fp.annotationsCoverage, 1);
  assert.equal(fp.heaviestTools.length, 5);
  assert.ok(fp.estimatedTokens > 4000);

  const alias = {
    slug: 'big-ocb',
    label: 'Big OCB',
    toolPrefix: 'ocb_',
    descriptionPrefix: '[OCB] ',
    policy: { readOnly: false, allowTools: [], denyTools: [] },
  };
  const entries = buildAliasCatalogEntries(rawTools, alias);
  const cmp = compareDisclosureFootprint(entries, {
    prefix: alias.toolPrefix,
    descriptionPrefix: alias.descriptionPrefix,
    scopeLabel: alias.label,
    pinnedTools: ['search_item_0'],
  });
  assert.equal(cmp.full.toolCount, 24);
  assert.equal(cmp.progressive.toolCount, 3); // 1 pinned + discover_tools + invoke_tool
  assert.ok(cmp.reductionPct >= 75, `expected >=75% token reduction, got ${cmp.reductionPct}%`);
  assert.equal(cmp.progressive.progressiveDisclosureDetected, true);
});

test('per-alias progressive disclosure collapses tools/list, supports discover_tools & invoke_tool, and stays fail-closed', async () => {
  clearToolCatalogCache();
  const kv = createMemoryKv();
  const env = { VAULT_KV: kv, VAULT_ENCRYPTION_KEY: KEY };

  const alias = {
    slug: 'ocb-prog',
    label: 'OCB',
    upstreamUrl: 'https://ocb.example.com/mcp',
    authMode: 'none',
    toolPrefix: 'ocb_',
    descriptionPrefix: '[OCB] ',
    enabled: true,
    policy: { readOnly: true, allowTools: [], denyTools: ['get_secret_*'] },
    disclosure: { mode: 'progressive', pinnedTools: ['recall_memory'] },
    updatedAt: '2026-12-31T00:00:00.000Z',
  };

  const upstreamTools = [
    {
      name: 'recall_memory',
      title: 'Recall Memory',
      description: 'Recall personal memories and notes',
      inputSchema: { type: 'object', properties: { query: { type: 'string' } }, required: ['query'] },
      annotations: { readOnlyHint: true },
    },
    {
      name: 'search_notes',
      title: 'Search Notes',
      description: 'Full-text search across vault notes',
      inputSchema: { type: 'object', properties: { q: { type: 'string' } }, required: ['q'] },
      annotations: { readOnlyHint: true },
    },
    {
      name: 'get_secret_vault',
      description: 'Denied by denyTools glob',
      annotations: { readOnlyHint: true },
    },
    {
      name: 'delete_note',
      description: 'Mutating tool blocked by readOnly',
      annotations: { readOnlyHint: false, destructiveHint: true },
    },
  ];

  const calledUpstream = [];
  const mockFetch = async (_url, init) => {
    const rpc = JSON.parse(String(init.body || '{}'));
    calledUpstream.push(rpc);
    if (rpc.method === 'initialize') {
      return Response.json({
        jsonrpc: '2.0',
        id: rpc.id,
        result: { protocolVersion: '2025-11-25', serverInfo: { name: 'mock-ocb', version: '1.0' } },
      });
    }
    if (rpc.method === 'tools/list') {
      return Response.json({ jsonrpc: '2.0', id: rpc.id, result: { tools: upstreamTools } });
    }
    if (rpc.method === 'tools/call') {
      return Response.json({
        jsonrpc: '2.0',
        id: rpc.id,
        result: { content: [{ type: 'text', text: `ran:${rpc.params.name}:${JSON.stringify(rpc.params.arguments)}` }] },
      });
    }
    return Response.json({ jsonrpc: '2.0', id: rpc.id, error: { code: -32601, message: 'not found' } });
  };

  // 1. tools/list returns only pinned + meta tools
  const listRes = await proxyMcpRequest(
    new Request('https://hub.example.com/a/ocb-prog/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    }),
    alias,
    env,
    { fetchImpl: mockFetch }
  );
  const listJson = await listRes.json();
  assert.deepEqual(
    listJson.result.tools.map(t => t.name),
    ['ocb_recall_memory', 'ocb_discover_tools', 'ocb_invoke_tool']
  );

  // 2. discover_tools returns allowed tools only (never delete_note or get_secret_vault)
  const discoverRes = await proxyMcpRequest(
    new Request('https://hub.example.com/a/ocb-prog/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: { name: 'ocb_discover_tools', arguments: { query: 'notes', detail: 'schema' } },
      }),
    }),
    alias,
    env,
    { fetchImpl: mockFetch }
  );
  const discoverJson = await discoverRes.json();
  const payload = JSON.parse(discoverJson.result.content[0].text);
  assert.equal(payload.totalAvailable, 2);
  assert.equal(payload.tools[0].name, 'ocb_search_notes');
  assert.deepEqual(payload.tools[0].inputSchema.required, ['q']);

  // 3. invoke_tool executes deferred allowed tool on upstream
  const invokeRes = await proxyMcpRequest(
    new Request('https://hub.example.com/a/ocb-prog/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'ocb_invoke_tool', arguments: { name: 'ocb_search_notes', arguments: { q: 'hello' } } },
      }),
    }),
    alias,
    env,
    { fetchImpl: mockFetch }
  );
  const invokeJson = await invokeRes.json();
  assert.equal(invokeJson.result.content[0].text, 'ran:search_notes:{"q":"hello"}');

  // 4. invoke_tool fail-closes blocked mutating tool and denyTools tool
  const blockedDeleteRes = await proxyMcpRequest(
    new Request('https://hub.example.com/a/ocb-prog/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: { name: 'ocb_invoke_tool', arguments: { name: 'ocb_delete_note', arguments: {} } },
      }),
    }),
    alias,
    env,
    { fetchImpl: mockFetch }
  );
  const blockedDelete = await blockedDeleteRes.json();
  assert.equal(blockedDelete.error.code, -32003);

  const blockedSecretRes = await proxyMcpRequest(
    new Request('https://hub.example.com/a/ocb-prog/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 5,
        method: 'tools/call',
        params: { name: 'ocb_invoke_tool', arguments: { name: 'ocb_get_secret_vault', arguments: {} } },
      }),
    }),
    alias,
    env,
    { fetchImpl: mockFetch }
  );
  const blockedSecret = await blockedSecretRes.json();
  assert.equal(blockedSecret.error.code, -32003);

  // 5. Recursive meta-tool invocation is rejected
  const recursiveRes = await proxyMcpRequest(
    new Request('https://hub.example.com/a/ocb-prog/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 6,
        method: 'tools/call',
        params: { name: 'ocb_invoke_tool', arguments: { name: 'ocb_invoke_tool', arguments: {} } },
      }),
    }),
    alias,
    env,
    { fetchImpl: mockFetch }
  );
  const recursiveJson = await recursiveRes.json();
  assert.equal(recursiveJson.error.code, -32602);
});

test('multi-alias Bundle Hub isolates per-alias tokens & policies and supports progressive discovery', async () => {
  clearToolCatalogCache();
  const kv = createMemoryKv();
  const env = { VAULT_KV: kv, VAULT_ENCRYPTION_KEY: KEY };

  await upsertAlias(
    kv,
    {
      slug: 'mail-work',
      label: 'Work Mail',
      upstreamUrl: 'https://mail.example.com/mcp',
      authMode: 'static_bearer',
      staticToken: 'tok-work-secret',
      policy: { readOnly: false },
    },
    KEY
  );
  await upsertAlias(
    kv,
    {
      slug: 'mail-personal',
      label: 'Personal Mail',
      upstreamUrl: 'https://mail.example.com/mcp',
      authMode: 'static_bearer',
      staticToken: 'tok-personal-secret',
      policy: { readOnly: true },
    },
    KEY
  );
  const { bundle } = await upsertBundle(kv, {
    slug: 'personal-hub',
    label: 'Personal Hub',
    aliases: ['mail-work', 'mail-personal'],
    disclosure: { mode: 'progressive', pinnedTools: ['mail_work_list_emails'] },
  });

  // Verify bundle CRUD & stale index recovery
  await kv.put('passport:bundles:index', JSON.stringify([]));
  const recoveredBundles = await listBundles(kv);
  assert.deepEqual(
    recoveredBundles.map(b => b.slug),
    ['personal-hub']
  );
  await assert.rejects(() => upsertBundle(kv, { slug: 'empty-hub', aliases: [] }), VaultError);

  const mockFetch = async (_url, init) => {
    const auth = init.headers.Authorization || init.headers.authorization || '';
    const rpc = JSON.parse(String(init.body || '{}'));
    if (rpc.method === 'initialize') {
      return Response.json({ jsonrpc: '2.0', id: rpc.id, result: { protocolVersion: '2025-11-25' } });
    }
    if (rpc.method === 'tools/list') {
      return Response.json({
        jsonrpc: '2.0',
        id: rpc.id,
        result: {
          tools: [
            { name: 'list_emails', description: 'List inbox emails', annotations: { readOnlyHint: true } },
            { name: 'send_email', description: 'Send an email', annotations: { readOnlyHint: false } },
          ],
        },
      });
    }
    if (rpc.method === 'tools/call') {
      return Response.json({
        jsonrpc: '2.0',
        id: rpc.id,
        result: { content: [{ type: 'text', text: `${rpc.params.name}|${auth}` }] },
      });
    }
    return new Response('not found', { status: 404 });
  };

  // GET returns 405 with RFC 9110 Allow header
  const getRes = await proxyBundleMcpRequest(
    new Request('https://hub.example.com/bundle/personal-hub/mcp', { method: 'GET' }),
    bundle,
    env,
    { fetchImpl: mockFetch }
  );
  assert.equal(getRes.status, 405);
  assert.match(getRes.headers.get('Allow') || '', /POST/);

  // tools/list exposes pinned + discover_tools + invoke_tool
  const listRes = await proxyBundleMcpRequest(
    new Request('https://hub.example.com/bundle/personal-hub/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    }),
    bundle,
    env,
    { fetchImpl: mockFetch }
  );
  const listJson = await listRes.json();
  assert.deepEqual(
    listJson.result.tools.map(t => t.name),
    ['mail_work_list_emails', 'discover_tools', 'invoke_tool']
  );

  // discover_tools lists 3 allowed tools across both aliases (mail_personal_send_email hidden!)
  const discRes = await proxyBundleMcpRequest(
    new Request('https://hub.example.com/bundle/personal-hub/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: { name: 'discover_tools', arguments: {} },
      }),
    }),
    bundle,
    env,
    { fetchImpl: mockFetch }
  );
  const discData = JSON.parse((await discRes.json()).result.content[0].text);
  assert.deepEqual(
    discData.tools.map(t => t.name).sort(),
    ['mail_personal_list_emails', 'mail_work_list_emails', 'mail_work_send_email']
  );

  // invoke_tool routes personal read with personal token, work write with work token
  const callPersonalRes = await proxyBundleMcpRequest(
    new Request('https://hub.example.com/bundle/personal-hub/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'invoke_tool', arguments: { name: 'mail_personal_list_emails', arguments: {} } },
      }),
    }),
    bundle,
    env,
    { fetchImpl: mockFetch }
  );
  assert.equal((await callPersonalRes.json()).result.content[0].text, 'list_emails|Bearer tok-personal-secret');

  const callWorkWriteRes = await proxyBundleMcpRequest(
    new Request('https://hub.example.com/bundle/personal-hub/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: { name: 'invoke_tool', arguments: { name: 'mail_work_send_email', arguments: {} } },
      }),
    }),
    bundle,
    env,
    { fetchImpl: mockFetch }
  );
  assert.equal((await callWorkWriteRes.json()).result.content[0].text, 'send_email|Bearer tok-work-secret');

  // invoke_tool fail-closes personal write (readOnly: true)
  const blockedPersonalWrite = await proxyBundleMcpRequest(
    new Request('https://hub.example.com/bundle/personal-hub/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 5,
        method: 'tools/call',
        params: { name: 'invoke_tool', arguments: { name: 'mail_personal_send_email', arguments: {} } },
      }),
    }),
    bundle,
    env,
    { fetchImpl: mockFetch }
  );
  assert.equal((await blockedPersonalWrite.json()).error.code, -32003);

  await deleteBundle(kv, 'personal-hub');
  assert.deepEqual(await listBundles(kv), []);
});
