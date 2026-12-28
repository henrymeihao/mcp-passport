import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createPkcePair,
  decryptJson,
  encryptJson,
  secretMatches,
  signToken,
  verifyToken,
} from '../src/crypto.js';
import {
  VaultError,
  defaultToolPrefix,
  listAliases,
  normalizeSlug,
  upsertAlias,
  validateUpstreamUrl,
} from '../src/vault.js';

const KEY = 'a'.repeat(48);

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

test('AES-256-GCM encryptJson / decryptJson enforces AAD binding', async () => {
  const payload = { accessToken: 'secret-token-123', refreshToken: 'rt-456' };
  const envelope = await encryptJson(payload, KEY, 'token:work-notion');
  assert.ok(envelope.startsWith('v1.'));
  assert.ok(!envelope.includes('secret-token-123'));

  const decrypted = await decryptJson(envelope, KEY, 'token:work-notion');
  assert.deepEqual(decrypted, payload);

  await assert.rejects(
    () => decryptJson(envelope, KEY, 'token:personal-notion'),
    'must reject ciphertext swapped to a different alias AAD'
  );
});

test('signToken / verifyToken rejects tampered and expired tokens', async () => {
  const now = Math.floor(Date.now() / 1000);
  const valid = await signToken({ sub: 'owner', exp: now + 300 }, KEY);
  const decoded = await verifyToken(valid, KEY);
  assert.equal(decoded.sub, 'owner');

  const tampered = valid.slice(0, -2) + 'xx';
  assert.equal(await verifyToken(tampered, KEY), null);

  const expired = await signToken({ sub: 'owner', exp: now - 10 }, KEY);
  assert.equal(await verifyToken(expired, KEY), null);
});

test('secretMatches and PKCE S256 generation work correctly', async () => {
  assert.equal(await secretMatches(KEY, KEY), true);
  assert.equal(await secretMatches('b'.repeat(48), KEY), false);
  const pkce = await createPkcePair();
  assert.equal(pkce.method, 'S256');
  assert.ok(pkce.verifier.length >= 43);
  assert.ok(pkce.challenge.length >= 43);
});

test('vault validates slugs, SSRF private hosts, and encrypts secrets', async () => {
  assert.equal(normalizeSlug('Work-Notion'), 'work-notion');
  assert.equal(defaultToolPrefix('work-notion'), 'work_notion_');
  assert.throws(() => normalizeSlug('admin'), VaultError);
  assert.throws(() => normalizeSlug('-bad-'), VaultError);

  assert.throws(() => validateUpstreamUrl('http://127.0.0.1:9000/mcp'), VaultError);
  assert.throws(() => validateUpstreamUrl('https://169.254.169.254/latest/meta-data'), VaultError);
  assert.equal(
    validateUpstreamUrl('https://mcp.notion.com/mcp'),
    'https://mcp.notion.com/mcp'
  );

  const kv = createMemoryKv();
  const { alias, secretMeta } = await upsertAlias(
    kv,
    {
      slug: 'work-notion',
      label: 'Work Notion',
      upstreamUrl: 'https://mcp.notion.com/mcp',
      authMode: 'oauth_preset',
      providerPreset: 'entra',
      clientId: 'cid-123',
      clientSecret: 'super-secret-xyz',
      policy: { readOnly: true, denyTools: 'delete_*, archive_*' },
    },
    KEY
  );
  assert.equal(alias.toolPrefix, 'work_notion_');
  assert.equal(alias.policy.readOnly, true);
  assert.deepEqual(alias.policy.denyTools, ['delete_*', 'archive_*']);
  assert.equal(secretMeta.hasClientSecret, true);

  // Regression: even if KV index key is stale after concurrent writes, kv.list recovers all aliases
  await upsertAlias(
    kv,
    { slug: 'personal-notion', label: 'Personal Notion', upstreamUrl: 'https://mcp.notion.com/mcp', authMode: 'none' },
    KEY
  );
  await kv.put('passport:aliases:index', JSON.stringify(['work-notion']));
  const recovered = await listAliases(kv);
  assert.deepEqual(
    recovered.map(a => a.slug),
    ['personal-notion', 'work-notion']
  );
});
