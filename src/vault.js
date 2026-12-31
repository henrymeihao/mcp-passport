import { encryptJson, decryptJson } from './crypto.js';

const INDEX_KEY = 'passport:aliases:index';
const ALIAS_PREFIX = 'passport:alias:';
const SECRET_PREFIX = 'passport:secret:';
const TOKEN_PREFIX = 'passport:token:';
const LOCK_PREFIX = 'passport:refresh_lock:';
const BUNDLE_INDEX_KEY = 'passport:bundles:index';
const BUNDLE_PREFIX = 'passport:bundle:';

export const VALID_AUTH_MODES = new Set([
  'oauth_preset',
  'upstream_mcp_oauth',
  'static_bearer',
  'custom_header',
  'none',
]);

export const VALID_PRESETS = new Set(['entra', 'slack', 'google', 'github', 'generic_oauth2']);
export const VALID_DISCLOSURE_MODES = new Set(['passthrough', 'progressive']);

export class VaultError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.name = 'VaultError';
    this.status = status;
  }
}

export function normalizeSlug(raw) {
  const slug = String(raw ?? '')
    .trim()
    .toLowerCase();
  if (!/^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$/.test(slug)) {
    throw new VaultError(
      'Alias slug must be 1-40 lowercase letters, digits, or hyphens (cannot start or end with a hyphen).'
    );
  }
  if (['admin', 'oauth', 'health', 'callback', 'well-known'].includes(slug)) {
    throw new VaultError(`Alias slug "${slug}" is reserved.`);
  }
  return slug;
}

export function defaultToolPrefix(slug) {
  return `${slug.replace(/-/g, '_')}_`;
}

export function normalizeToolPrefix(raw, slug) {
  if (raw === undefined || raw === null || String(raw).trim() === '') {
    return defaultToolPrefix(slug);
  }
  const value = String(raw).trim();
  if (value === 'NONE') return '';
  if (!/^[a-zA-Z0-9_-]{1,32}$/.test(value)) {
    throw new VaultError('Tool prefix must be 1-32 alphanumeric, underscore, or hyphen characters (or NONE).');
  }
  return value.endsWith('_') || value.endsWith('-') ? value : `${value}_`;
}

function isPrivateOrLoopbackHost(hostname) {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal')) return true;
  if (h === '::1' || h.startsWith('fc') || h.startsWith('fd') || h.startsWith('fe80:')) return true;
  const ipv4 = h.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (!ipv4) return false;
  const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

export function validateUpstreamUrl(raw, { allowPrivate = false } = {}) {
  let url;
  try {
    url = new URL(String(raw ?? '').trim());
  } catch {
    throw new VaultError('Upstream URL must be a valid URL.');
  }
  if (url.username || url.password || url.hash) {
    throw new VaultError('Upstream URL must not contain credentials or fragments.');
  }
  if (url.protocol !== 'https:' && !(allowPrivate && url.protocol === 'http:')) {
    throw new VaultError('Upstream URL must use HTTPS.');
  }
  if (!allowPrivate && isPrivateOrLoopbackHost(url.hostname)) {
    throw new VaultError('Upstream URL cannot target private or loopback addresses.');
  }
  return url.toString();
}

export function normalizeStringList(raw) {
  if (!raw) return [];
  const arr = Array.isArray(raw) ? raw : String(raw).split(/[\n,]+/);
  return [...new Set(arr.map(x => String(x).trim()).filter(Boolean))].slice(0, 200);
}

export function normalizeDisclosure(rawInput, existing = null, defaultMode = 'passthrough') {
  const modeRaw =
    rawInput?.mode !== undefined
      ? rawInput.mode
      : rawInput?.disclosureMode !== undefined
        ? rawInput.disclosureMode
        : existing?.mode ?? defaultMode;
  const mode = String(modeRaw || defaultMode).trim().toLowerCase();
  if (!VALID_DISCLOSURE_MODES.has(mode)) {
    throw new VaultError(`Invalid disclosure mode "${mode}". Expected "passthrough" or "progressive".`);
  }
  const pinnedRaw =
    rawInput?.pinnedTools !== undefined
      ? rawInput.pinnedTools
      : existing?.pinnedTools ?? [];
  return {
    mode,
    pinnedTools: normalizeStringList(pinnedRaw),
  };
}

export function sanitizeAliasForDisplay(alias, secretMeta = null, tokenMeta = null) {
  return {
    slug: alias.slug,
    label: alias.label,
    upstreamUrl: alias.upstreamUrl,
    authMode: alias.authMode,
    providerPreset: alias.providerPreset || null,
    tenantId: alias.tenantId || '',
    authorizeUrl: alias.authorizeUrl || '',
    tokenUrl: alias.tokenUrl || '',
    scopes: alias.scopes || '',
    clientId: alias.clientId || '',
    customHeaderName: alias.customHeaderName || 'Authorization',
    stripTrailingSlashResource: alias.stripTrailingSlashResource !== false,
    toolPrefix: alias.toolPrefix,
    descriptionPrefix: alias.descriptionPrefix,
    enabled: alias.enabled !== false,
    policy: {
      readOnly: Boolean(alias.policy?.readOnly),
      allowTools: alias.policy?.allowTools || [],
      denyTools: alias.policy?.denyTools || [],
    },
    disclosure: {
      mode: alias.disclosure?.mode === 'progressive' ? 'progressive' : 'passthrough',
      pinnedTools: Array.isArray(alias.disclosure?.pinnedTools) ? alias.disclosure.pinnedTools : [],
    },
    createdAt: alias.createdAt,
    updatedAt: alias.updatedAt,
    hasClientSecret: Boolean(secretMeta?.hasClientSecret),
    hasStaticToken: Boolean(secretMeta?.hasStaticToken),
    connection: tokenMeta || { status: alias.authMode === 'none' ? 'ready' : 'disconnected' },
  };
}

export function sanitizeBundleForDisplay(bundle) {
  return {
    slug: bundle.slug,
    label: bundle.label,
    aliases: Array.isArray(bundle.aliases) ? bundle.aliases : [],
    enabled: bundle.enabled !== false,
    disclosure: {
      mode: bundle.disclosure?.mode === 'passthrough' ? 'passthrough' : 'progressive',
      pinnedTools: Array.isArray(bundle.disclosure?.pinnedTools) ? bundle.disclosure.pinnedTools : [],
    },
    createdAt: bundle.createdAt,
    updatedAt: bundle.updatedAt,
  };
}

async function listAliasSlugsFromPrefix(kv) {
  if (typeof kv?.list !== 'function') return [];
  const slugs = [];
  let cursor;
  for (let page = 0; page < 20; page++) {
    const res = await kv.list({ prefix: ALIAS_PREFIX, ...(cursor ? { cursor } : {}) });
    for (const key of res?.keys || []) {
      const name = String(key?.name || '');
      if (name.startsWith(ALIAS_PREFIX)) {
        const slug = name.slice(ALIAS_PREFIX.length);
        if (slug) slugs.push(slug);
      }
    }
    if (!res || res.list_complete || !res.cursor) break;
    cursor = res.cursor;
  }
  return slugs;
}

export async function listAliasSlugs(kv) {
  const [fromIndex, fromPrefix] = await Promise.all([
    kv.get(INDEX_KEY, 'json').catch(() => null),
    listAliasSlugsFromPrefix(kv).catch(() => []),
  ]);
  const indexSlugs = Array.isArray(fromIndex) ? fromIndex : [];
  return [...new Set([...indexSlugs, ...fromPrefix])].sort();
}

async function saveAliasSlugs(kv, slugs) {
  const unique = [...new Set(slugs)].sort();
  await kv.put(INDEX_KEY, JSON.stringify(unique));
  return unique;
}

export async function getAlias(kv, slug) {
  if (!slug) return null;
  return await kv.get(ALIAS_PREFIX + slug, 'json');
}

export async function listAliases(kv) {
  const slugs = await listAliasSlugs(kv);
  const items = await Promise.all(slugs.map(slug => getAlias(kv, slug)));
  return items.filter(Boolean);
}

export async function getAliasSecrets(kv, slug, encryptionKey) {
  const envelope = await kv.get(SECRET_PREFIX + slug);
  if (!envelope) return {};
  return await decryptJson(envelope, encryptionKey, `secret:${slug}`);
}

export async function saveAliasSecrets(kv, slug, secrets, encryptionKey) {
  const envelope = await encryptJson(secrets, encryptionKey, `secret:${slug}`);
  await kv.put(SECRET_PREFIX + slug, envelope);
}

export async function getAliasToken(kv, slug, encryptionKey) {
  const envelope = await kv.get(TOKEN_PREFIX + slug);
  if (!envelope) return null;
  return await decryptJson(envelope, encryptionKey, `token:${slug}`);
}

export async function saveAliasToken(kv, slug, tokenRecord, encryptionKey) {
  const envelope = await encryptJson(tokenRecord, encryptionKey, `token:${slug}`);
  await kv.put(TOKEN_PREFIX + slug, envelope);
}

export async function deleteAliasToken(kv, slug) {
  await kv.delete(TOKEN_PREFIX + slug);
}

export async function getAliasTokenSummary(kv, slug, encryptionKey, alias) {
  if (alias.authMode === 'none') {
    return { status: 'ready', hasAccessToken: false, hasRefreshToken: false };
  }
  if (alias.authMode === 'static_bearer' || alias.authMode === 'custom_header') {
    const secrets = await getAliasSecrets(kv, slug, encryptionKey).catch(() => ({}));
    return {
      status: secrets.staticToken ? 'connected' : 'disconnected',
      hasAccessToken: Boolean(secrets.staticToken),
      hasRefreshToken: false,
    };
  }
  const token = await getAliasToken(kv, slug, encryptionKey).catch(() => null);
  if (!token) {
    return { status: 'disconnected', hasAccessToken: false, hasRefreshToken: false };
  }
  const now = Math.floor(Date.now() / 1000);
  const expired = typeof token.expiresAt === 'number' && token.expiresAt <= now;
  return {
    status: token.lastError ? 'refresh_failed' : expired && !token.refreshToken ? 'expired' : 'connected',
    hasAccessToken: Boolean(token.accessToken),
    hasRefreshToken: Boolean(token.refreshToken),
    expiresAt: token.expiresAt || null,
    scope: token.scope || '',
    accountHint: token.accountHint || '',
    lastRefreshedAt: token.lastRefreshedAt || null,
    lastError: token.lastError || null,
  };
}

export async function upsertAlias(kv, input, encryptionKey, { allowPrivate = false } = {}) {
  const slug = normalizeSlug(input.slug);
  const existing = await getAlias(kv, slug);
  const authMode = String(input.authMode || existing?.authMode || 'oauth_preset').trim();
  if (!VALID_AUTH_MODES.has(authMode)) {
    throw new VaultError(`Invalid authMode "${authMode}".`);
  }

  let providerPreset = input.providerPreset ?? existing?.providerPreset ?? null;
  if (authMode === 'oauth_preset') {
    providerPreset = String(providerPreset || 'generic_oauth2').trim();
    if (!VALID_PRESETS.has(providerPreset)) {
      throw new VaultError(`Unsupported provider preset "${providerPreset}".`);
    }
  } else {
    providerPreset = null;
  }

  const label = String(input.label ?? existing?.label ?? slug).trim().slice(0, 80) || slug;
  const upstreamUrl = validateUpstreamUrl(input.upstreamUrl ?? existing?.upstreamUrl, { allowPrivate });
  const toolPrefix = normalizeToolPrefix(
    input.toolPrefix !== undefined ? input.toolPrefix : existing?.toolPrefix,
    slug
  );
  const descriptionPrefix =
    input.descriptionPrefix !== undefined
      ? String(input.descriptionPrefix).trim().slice(0, 60)
      : existing?.descriptionPrefix ?? `[${label}] `;

  let customHeaderName = String(input.customHeaderName ?? existing?.customHeaderName ?? 'Authorization').trim();
  if (!/^[A-Za-z0-9-]{1,64}$/.test(customHeaderName)) {
    throw new VaultError('Custom header name must contain only letters, digits, and hyphens.');
  }

  const authorizeUrl = input.authorizeUrl
    ? validateUpstreamUrl(input.authorizeUrl, { allowPrivate })
    : existing?.authorizeUrl || '';
  const tokenUrl = input.tokenUrl
    ? validateUpstreamUrl(input.tokenUrl, { allowPrivate })
    : existing?.tokenUrl || '';

  const now = new Date().toISOString();
  const disclosureInput =
    input.disclosure !== undefined
      ? input.disclosure
      : input.disclosureMode !== undefined || input.pinnedTools !== undefined
        ? { mode: input.disclosureMode, pinnedTools: input.pinnedTools }
        : undefined;
  const disclosure = normalizeDisclosure(disclosureInput, existing?.disclosure, 'passthrough');

  const record = {
    slug,
    label,
    upstreamUrl,
    authMode,
    providerPreset,
    tenantId: String(input.tenantId ?? existing?.tenantId ?? 'common').trim().slice(0, 120),
    authorizeUrl,
    tokenUrl,
    scopes: String(input.scopes ?? existing?.scopes ?? '').trim().slice(0, 500),
    clientId: String(input.clientId ?? existing?.clientId ?? '').trim().slice(0, 256),
    customHeaderName,
    stripTrailingSlashResource:
      input.stripTrailingSlashResource !== undefined
        ? Boolean(input.stripTrailingSlashResource)
        : existing?.stripTrailingSlashResource !== false,
    toolPrefix,
    descriptionPrefix,
    enabled: input.enabled !== undefined ? Boolean(input.enabled) : existing?.enabled !== false,
    policy: {
      readOnly:
        input.policy?.readOnly !== undefined
          ? Boolean(input.policy.readOnly)
          : Boolean(existing?.policy?.readOnly),
      allowTools:
        input.policy?.allowTools !== undefined
          ? normalizeStringList(input.policy.allowTools)
          : existing?.policy?.allowTools || [],
      denyTools:
        input.policy?.denyTools !== undefined
          ? normalizeStringList(input.policy.denyTools)
          : existing?.policy?.denyTools || [],
    },
    disclosure,
    createdAt: existing?.createdAt || now,
    updatedAt: now,
  };

  const prevSecrets = existing ? await getAliasSecrets(kv, slug, encryptionKey).catch(() => ({})) : {};
  const nextSecrets = { ...prevSecrets };
  let secretsChanged = false;
  if (typeof input.clientSecret === 'string' && input.clientSecret.trim() !== '') {
    nextSecrets.clientSecret = input.clientSecret.trim();
    secretsChanged = true;
  }
  if (typeof input.staticToken === 'string' && input.staticToken.trim() !== '') {
    nextSecrets.staticToken = input.staticToken.trim();
    secretsChanged = true;
  }

  await kv.put(ALIAS_PREFIX + slug, JSON.stringify(record));
  if (secretsChanged || !existing) {
    await saveAliasSecrets(kv, slug, nextSecrets, encryptionKey);
  }
  const slugs = await listAliasSlugs(kv);
  if (!slugs.includes(slug)) {
    await saveAliasSlugs(kv, [...slugs, slug]);
  }
  return {
    alias: record,
    secretMeta: {
      hasClientSecret: Boolean(nextSecrets.clientSecret),
      hasStaticToken: Boolean(nextSecrets.staticToken),
    },
  };
}

export async function deleteAlias(kv, slug) {
  const normalized = normalizeSlug(slug);
  const slugs = await listAliasSlugs(kv);
  await Promise.all([
    kv.delete(ALIAS_PREFIX + normalized),
    kv.delete(SECRET_PREFIX + normalized),
    kv.delete(TOKEN_PREFIX + normalized),
    kv.delete(LOCK_PREFIX + normalized),
    saveAliasSlugs(
      kv,
      slugs.filter(s => s !== normalized)
    ),
  ]);
}

export async function acquireRefreshLease(kv, slug, ownerId, ttlSeconds = 60) {
  const key = LOCK_PREFIX + slug;
  const existing = await kv.get(key, 'json');
  const now = Date.now();
  if (existing && existing.ownerId !== ownerId && existing.expiresAtMs > now) {
    return false;
  }
  await kv.put(
    key,
    JSON.stringify({ ownerId, expiresAtMs: now + 15000 }),
    { expirationTtl: Math.max(60, ttlSeconds) }
  );
  return true;
}

export async function releaseRefreshLease(kv, slug, ownerId) {
  const key = LOCK_PREFIX + slug;
  const existing = await kv.get(key, 'json');
  if (existing?.ownerId === ownerId) {
    await kv.delete(key);
  }
}

async function listBundleSlugsFromPrefix(kv) {
  if (typeof kv?.list !== 'function') return [];
  const slugs = [];
  let cursor;
  for (let page = 0; page < 20; page++) {
    const res = await kv.list({ prefix: BUNDLE_PREFIX, ...(cursor ? { cursor } : {}) });
    for (const key of res?.keys || []) {
      const name = String(key?.name || '');
      if (name.startsWith(BUNDLE_PREFIX)) {
        const slug = name.slice(BUNDLE_PREFIX.length);
        if (slug) slugs.push(slug);
      }
    }
    if (!res || res.list_complete || !res.cursor) break;
    cursor = res.cursor;
  }
  return slugs;
}

export async function listBundleSlugs(kv) {
  const [fromIndex, fromPrefix] = await Promise.all([
    kv.get(BUNDLE_INDEX_KEY, 'json').catch(() => null),
    listBundleSlugsFromPrefix(kv).catch(() => []),
  ]);
  const indexSlugs = Array.isArray(fromIndex) ? fromIndex : [];
  return [...new Set([...indexSlugs, ...fromPrefix])].sort();
}

async function saveBundleSlugs(kv, slugs) {
  const unique = [...new Set(slugs)].sort();
  await kv.put(BUNDLE_INDEX_KEY, JSON.stringify(unique));
  return unique;
}

export async function getBundle(kv, slug) {
  if (!slug) return null;
  return await kv.get(BUNDLE_PREFIX + slug, 'json');
}

export async function listBundles(kv) {
  const slugs = await listBundleSlugs(kv);
  const items = await Promise.all(slugs.map(slug => getBundle(kv, slug)));
  return items.filter(Boolean);
}

export async function upsertBundle(kv, input) {
  const slug = normalizeSlug(input.slug);
  const existing = await getBundle(kv, slug);
  const label = String(input.label ?? existing?.label ?? slug).trim().slice(0, 80) || slug;

  const rawAliases = input.aliases !== undefined ? normalizeStringList(input.aliases) : existing?.aliases || [];
  const aliases = rawAliases.map(a => normalizeSlug(a));
  if (aliases.length === 0) {
    throw new VaultError('Bundle must include at least one alias slug.');
  }
  if (aliases.length > 30) {
    throw new VaultError('Bundle cannot include more than 30 aliases.');
  }

  const disclosureInput =
    input.disclosure !== undefined
      ? input.disclosure
      : input.disclosureMode !== undefined || input.pinnedTools !== undefined
        ? { mode: input.disclosureMode, pinnedTools: input.pinnedTools }
        : undefined;
  const disclosure = normalizeDisclosure(disclosureInput, existing?.disclosure, 'progressive');

  const now = new Date().toISOString();
  const record = {
    slug,
    label,
    aliases,
    enabled: input.enabled !== undefined ? Boolean(input.enabled) : existing?.enabled !== false,
    disclosure,
    createdAt: existing?.createdAt || now,
    updatedAt: now,
  };

  await kv.put(BUNDLE_PREFIX + slug, JSON.stringify(record));
  const slugs = await listBundleSlugs(kv);
  if (!slugs.includes(slug)) {
    await saveBundleSlugs(kv, [...slugs, slug]);
  }
  return { bundle: record };
}

export async function deleteBundle(kv, slug) {
  const normalized = normalizeSlug(slug);
  const slugs = await listBundleSlugs(kv);
  await Promise.all([
    kv.delete(BUNDLE_PREFIX + normalized),
    saveBundleSlugs(
      kv,
      slugs.filter(s => s !== normalized)
    ),
  ]);
}
