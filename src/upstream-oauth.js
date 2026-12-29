import { createPkcePair, randomToken } from './crypto.js';
import {
  PROVIDER_PRESETS,
  discoverUpstreamOAuth,
  normalizeResourceIndicator,
} from './providers.js';
import {
  acquireRefreshLease,
  getAlias,
  getAliasSecrets,
  getAliasToken,
  listAliases,
  releaseRefreshLease,
  saveAliasSecrets,
  saveAliasToken,
} from './vault.js';

const PENDING_UPSTREAM_PREFIX = 'passport:pending_upstream:';
const inFlightRefreshes = new Map();

export class UpstreamAuthError extends Error {
  constructor(message, code = 'upstream_auth_error', status = 502) {
    super(message);
    this.name = 'UpstreamAuthError';
    this.code = code;
    this.status = status;
  }
}

async function resolveUpstreamOAuthConfig(alias, secrets, origin, env, fetchImpl = fetch) {
  if (alias.authMode === 'oauth_preset') {
    const preset = PROVIDER_PRESETS[alias.providerPreset || 'generic_oauth2'];
    if (!preset) throw new UpstreamAuthError(`Unknown provider preset: ${alias.providerPreset}`, 'invalid_config', 400);
    const { authorizeUrl, tokenUrl } = preset.endpoints(alias);
    if (!authorizeUrl || !tokenUrl) {
      throw new UpstreamAuthError('Authorize URL and Token URL are required for this alias.', 'invalid_config', 400);
    }
    if (!alias.clientId) {
      throw new UpstreamAuthError('Client ID is required before connecting this alias.', 'invalid_config', 400);
    }
    return {
      preset,
      authorizeUrl,
      tokenUrl,
      clientId: alias.clientId,
      clientSecret: secrets.clientSecret || '',
      scopes: preset.normalizeScopes(alias.scopes || preset.defaultScopes),
      extraAuthParams: preset.extraAuthParams(alias),
      supportsPkce: preset.supportsPkce,
      resource:
        alias.providerPreset === 'entra' || alias.providerPreset === 'generic_oauth2'
          ? normalizeResourceIndicator(alias.upstreamUrl, alias.stripTrailingSlashResource !== false)
          : null,
    };
  }

  if (alias.authMode === 'upstream_mcp_oauth') {
    const discovery = await discoverUpstreamOAuth(alias.upstreamUrl, fetchImpl);
    const asMeta = discovery.authServerMetadata;
    if (!asMeta?.authorization_endpoint || !asMeta?.token_endpoint) {
      throw new UpstreamAuthError(
        'Could not discover upstream OAuth 2.1 metadata (RFC 9728 / RFC 8414). Switch to an OAuth Preset if this upstream requires static client credentials.',
        'discovery_failed',
        502
      );
    }

    let clientId = alias.clientId || secrets.dcrClientId || '';
    let clientSecret = secrets.clientSecret || secrets.dcrClientSecret || '';
    const callbackUrl = `${origin}/admin/upstream/callback`;

    if (!clientId && asMeta.registration_endpoint) {
      const regRes = await fetchImpl(asMeta.registration_endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({
          client_name: `mcp-passport (${alias.slug})`,
          redirect_uris: [callbackUrl],
          grant_types: ['authorization_code', 'refresh_token'],
          response_types: ['code'],
          token_endpoint_auth_method: 'none',
        }),
      });
      if (!regRes.ok) {
        throw new UpstreamAuthError(
          `Upstream Dynamic Client Registration failed (HTTP ${regRes.status}). Configure a static Client ID or OAuth Preset instead.`,
          'dcr_failed',
          502
        );
      }
      const regJson = await regRes.json();
      clientId = regJson.client_id;
      clientSecret = regJson.client_secret || '';
      if (!clientId) {
        throw new UpstreamAuthError('Upstream DCR response did not include client_id.', 'dcr_failed', 502);
      }
      await saveAliasSecrets(
        env.VAULT_KV,
        alias.slug,
        {
          ...secrets,
          dcrClientId: clientId,
          ...(clientSecret ? { dcrClientSecret: clientSecret } : {}),
          discoveredTokenUrl: asMeta.token_endpoint,
          discoveredAuthorizeUrl: asMeta.authorization_endpoint,
          discoveredResource: discovery.resource,
        },
        env.VAULT_ENCRYPTION_KEY
      );
    }

    if (!clientId) {
      throw new UpstreamAuthError(
        'Upstream MCP does not advertise Dynamic Client Registration (registration_endpoint). Provide a static Client ID or use an IdP preset.',
        'dcr_unsupported',
        400
      );
    }

    const advertisedScopes =
      alias.scopes ||
      (Array.isArray(discovery.protectedResourceMetadata?.scopes_supported)
        ? discovery.protectedResourceMetadata.scopes_supported.join(' ')
        : '');

    return {
      preset: PROVIDER_PRESETS.generic_oauth2,
      authorizeUrl: asMeta.authorization_endpoint,
      tokenUrl: asMeta.token_endpoint,
      clientId,
      clientSecret,
      scopes: advertisedScopes,
      extraAuthParams: {},
      supportsPkce: true,
      resource: normalizeResourceIndicator(
        discovery.resource || alias.upstreamUrl,
        alias.stripTrailingSlashResource !== false
      ),
    };
  }

  throw new UpstreamAuthError(
    `Alias "${alias.slug}" uses authMode "${alias.authMode}" and does not require an upstream OAuth redirect.`,
    'not_oauth',
    400
  );
}

/**
 * Initiates an upstream OAuth 2.1 + PKCE authorization flow for a specific alias.
 * Stores one-time state + PKCE verifier in VAULT_KV (10 minute TTL).
 */
export async function beginUpstreamLink(alias, origin, env, fetchImpl = fetch) {
  const secrets = await getAliasSecrets(env.VAULT_KV, alias.slug, env.VAULT_ENCRYPTION_KEY);
  const cfg = await resolveUpstreamOAuthConfig(alias, secrets, origin, env, fetchImpl);
  const state = randomToken(32);
  const pkce = cfg.supportsPkce ? await createPkcePair() : null;
  const redirectUri = `${origin}/admin/upstream/callback`;

  const authUrl = new URL(cfg.authorizeUrl);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('client_id', cfg.clientId);
  authUrl.searchParams.set('redirect_uri', redirectUri);
  authUrl.searchParams.set('state', state);
  if (cfg.scopes) authUrl.searchParams.set('scope', cfg.scopes);
  if (pkce) {
    authUrl.searchParams.set('code_challenge', pkce.challenge);
    authUrl.searchParams.set('code_challenge_method', 'S256');
  }
  if (cfg.resource && alias.authMode === 'upstream_mcp_oauth') {
    authUrl.searchParams.set('resource', cfg.resource);
  }
  for (const [k, v] of Object.entries(cfg.extraAuthParams || {})) {
    if (v !== undefined && v !== null && v !== '') {
      authUrl.searchParams.set(k, String(v));
    }
  }

  await env.VAULT_KV.put(
    PENDING_UPSTREAM_PREFIX + state,
    JSON.stringify({
      slug: alias.slug,
      redirectUri,
      tokenUrl: cfg.tokenUrl,
      clientId: cfg.clientId,
      codeVerifier: pkce?.verifier || null,
      resource: cfg.resource || null,
      createdAt: Date.now(),
    }),
    { expirationTtl: 600 }
  );

  return { authorizationUrl: authUrl.toString(), state };
}

/**
 * Exchanges the upstream authorization code for tokens and persists them encrypted in VAULT_KV.
 */
export async function finishUpstreamLink(requestUrl, env, fetchImpl = fetch) {
  const url = new URL(requestUrl);
  const error = url.searchParams.get('error');
  if (error) {
    const desc = url.searchParams.get('error_description') || error;
    throw new UpstreamAuthError(`Upstream provider rejected authorization: ${desc}`, 'upstream_denied', 400);
  }
  const code = url.searchParams.get('code');
  const state = url.searchParams.get('state');
  if (!code || !state) {
    throw new UpstreamAuthError('Missing code or state in upstream OAuth callback.', 'invalid_callback', 400);
  }

  const pendingKey = PENDING_UPSTREAM_PREFIX + state;
  const pending = await env.VAULT_KV.get(pendingKey, 'json');
  await env.VAULT_KV.delete(pendingKey); // Single-use state!
  if (!pending?.slug) {
    throw new UpstreamAuthError('Upstream OAuth state is missing, expired, or already used.', 'invalid_state', 400);
  }

  const alias = await getAlias(env.VAULT_KV, pending.slug);
  if (!alias) {
    throw new UpstreamAuthError(`Alias "${pending.slug}" no longer exists.`, 'not_found', 404);
  }
  const secrets = await getAliasSecrets(env.VAULT_KV, alias.slug, env.VAULT_ENCRYPTION_KEY);
  const preset =
    alias.authMode === 'oauth_preset'
      ? PROVIDER_PRESETS[alias.providerPreset || 'generic_oauth2']
      : PROVIDER_PRESETS.generic_oauth2;

  const form = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: pending.redirectUri,
    client_id: pending.clientId,
  });
  const clientSecret = secrets.clientSecret || secrets.dcrClientSecret || '';
  if (clientSecret) form.set('client_secret', clientSecret);
  if (pending.codeVerifier) form.set('code_verifier', pending.codeVerifier);
  if (pending.resource && alias.authMode === 'upstream_mcp_oauth') {
    form.set('resource', pending.resource);
  }

  const tokenRes = await fetchImpl(pending.tokenUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    },
    body: form.toString(),
  });
  const text = await tokenRes.text();
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    throw new UpstreamAuthError(`Upstream token endpoint returned non-JSON (HTTP ${tokenRes.status}).`, 'bad_token_response', 502);
  }
  if (!tokenRes.ok && !json.error) {
    throw new UpstreamAuthError(`Upstream token exchange failed (HTTP ${tokenRes.status}).`, 'token_exchange_failed', 502);
  }

  const parsed = preset.parseTokenResponse(json);
  const nowSec = Math.floor(Date.now() / 1000);
  const existingToken = await getAliasToken(env.VAULT_KV, alias.slug, env.VAULT_ENCRYPTION_KEY).catch(() => null);
  const record = {
    accessToken: parsed.accessToken,
    refreshToken: parsed.refreshToken || existingToken?.refreshToken || null,
    tokenType: parsed.tokenType || 'Bearer',
    scope: parsed.scope || alias.scopes || '',
    accountHint: parsed.accountHint || existingToken?.accountHint || '',
    expiresAt: nowSec + Math.max(60, Number(parsed.expiresIn) || 3600),
    tokenUrl: pending.tokenUrl,
    clientId: pending.clientId,
    resource: pending.resource || null,
    lastRefreshedAt: new Date().toISOString(),
    lastError: null,
  };

  await saveAliasToken(env.VAULT_KV, alias.slug, record, env.VAULT_ENCRYPTION_KEY);
  return { slug: alias.slug, record };
}

async function performUpstreamRefresh(alias, tokenRecord, env, fetchImpl = fetch) {
  if (!tokenRecord?.refreshToken) {
    throw new UpstreamAuthError(
      `Upstream token for "${alias.slug}" expired and has no refresh_token. Reconnect this alias in /admin.`,
      'no_refresh_token',
      401
    );
  }

  const secrets = await getAliasSecrets(env.VAULT_KV, alias.slug, env.VAULT_ENCRYPTION_KEY);
  const preset =
    alias.authMode === 'oauth_preset'
      ? PROVIDER_PRESETS[alias.providerPreset || 'generic_oauth2']
      : PROVIDER_PRESETS.generic_oauth2;
  const tokenUrl =
    tokenRecord.tokenUrl ||
    secrets.discoveredTokenUrl ||
    (alias.authMode === 'oauth_preset' ? preset.endpoints(alias).tokenUrl : '');

  if (!tokenUrl) {
    throw new UpstreamAuthError(`Missing token endpoint for alias "${alias.slug}".`, 'missing_token_url', 500);
  }

  const clientId = tokenRecord.clientId || alias.clientId || secrets.dcrClientId || '';
  const clientSecret = secrets.clientSecret || secrets.dcrClientSecret || '';

  const form = new URLSearchParams({
    grant_type: 'refresh_token',
    refresh_token: tokenRecord.refreshToken,
    client_id: clientId,
  });
  if (clientSecret) form.set('client_secret', clientSecret);
  if (tokenRecord.resource && alias.authMode === 'upstream_mcp_oauth') {
    form.set('resource', tokenRecord.resource);
  }

  const res = await fetchImpl(tokenUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    },
    body: form.toString(),
  });
  const text = await res.text();
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    throw new UpstreamAuthError(`Upstream refresh returned non-JSON (HTTP ${res.status}).`, 'refresh_failed', 502);
  }

  if (!res.ok || json.error || json.ok === false) {
    const errMsg = `${json.error || `HTTP ${res.status}`} ${json.error_description || ''}`.trim();
    const updated = {
      ...tokenRecord,
      lastError: `Refresh failed at ${new Date().toISOString()}: ${errMsg}`,
    };
    await saveAliasToken(env.VAULT_KV, alias.slug, updated, env.VAULT_ENCRYPTION_KEY);
    throw new UpstreamAuthError(
      `Upstream refresh failed for "${alias.slug}": ${errMsg}. Reconnect this alias in /admin.`,
      'refresh_failed',
      401
    );
  }

  const parsed = preset.parseTokenResponse(json);
  const nowSec = Math.floor(Date.now() / 1000);
  const nextRecord = {
    ...tokenRecord,
    accessToken: parsed.accessToken,
    // Preserve prior refresh_token if IdP did not rotate it
    refreshToken: parsed.refreshToken || tokenRecord.refreshToken,
    tokenType: parsed.tokenType || tokenRecord.tokenType || 'Bearer',
    scope: parsed.scope || tokenRecord.scope || '',
    expiresAt: nowSec + Math.max(60, Number(parsed.expiresIn) || 3600),
    lastRefreshedAt: new Date().toISOString(),
    lastError: null,
  };
  await saveAliasToken(env.VAULT_KV, alias.slug, nextRecord, env.VAULT_ENCRYPTION_KEY);
  return nextRecord;
}

function formatAuthHeaderValue(tokenRecord) {
  return `${tokenRecord.tokenType || 'Bearer'} ${tokenRecord.accessToken}`;
}

/**
 * Returns a fresh upstream credential header for an alias.
 * Uses isolate single-flight deduplication + KV lease to prevent rotating refresh-token races
 * when Claude, Codex, and Cursor call the same alias concurrently, and skips redundant refreshes
 * when a delayed 401 reports an older access token that has already been rotated.
 */
export async function resolveUpstreamAuthHeader(
  alias,
  env,
  { forceRefresh = false, failedAuthValue = null, fetchImpl = fetch } = {}
) {
  if (alias.authMode === 'none') {
    return null;
  }

  if (alias.authMode === 'static_bearer' || alias.authMode === 'custom_header') {
    const secrets = await getAliasSecrets(env.VAULT_KV, alias.slug, env.VAULT_ENCRYPTION_KEY);
    if (!secrets.staticToken) {
      throw new UpstreamAuthError(
        `Alias "${alias.slug}" has no static token configured. Update it in /admin.`,
        'missing_static_token',
        401
      );
    }
    if (alias.authMode === 'static_bearer') {
      return { name: 'Authorization', value: `Bearer ${secrets.staticToken}` };
    }
    return { name: alias.customHeaderName || 'Authorization', value: secrets.staticToken };
  }

  let tokenRecord = await getAliasToken(env.VAULT_KV, alias.slug, env.VAULT_ENCRYPTION_KEY);
  if (!tokenRecord?.accessToken) {
    throw new UpstreamAuthError(
      `Alias "${alias.slug}" is not connected to an upstream account yet. Visit /admin to link it once.`,
      'upstream_disconnected',
      401
    );
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const currentAuthValue = formatAuthHeaderValue(tokenRecord);
  const isExpiringSoon =
    typeof tokenRecord.expiresAt === 'number' && tokenRecord.expiresAt - nowSec < 120;
  const supersededFailedToken =
    Boolean(failedAuthValue) && currentAuthValue !== failedAuthValue;
  const shouldForceRefresh = forceRefresh && !supersededFailedToken;
  const needsRefresh = shouldForceRefresh || isExpiringSoon;

  if (needsRefresh && tokenRecord.refreshToken) {
    const key = alias.slug;
    if (!inFlightRefreshes.has(key)) {
      const promise = (async () => {
        const ownerId = randomToken(12);
        const leased = await acquireRefreshLease(env.VAULT_KV, alias.slug, ownerId);
        if (!leased) {
          // Another isolate is refreshing right now; wait briefly and re-read fresh token from KV.
          await new Promise(r => setTimeout(r, 350));
          const refreshed = await getAliasToken(env.VAULT_KV, alias.slug, env.VAULT_ENCRYPTION_KEY);
          if (
            refreshed &&
            (!failedAuthValue || formatAuthHeaderValue(refreshed) !== failedAuthValue) &&
            (typeof refreshed.expiresAt !== 'number' || refreshed.expiresAt > nowSec + 60)
          ) {
            return refreshed;
          }
        }
        try {
          const latest = (await getAliasToken(env.VAULT_KV, alias.slug, env.VAULT_ENCRYPTION_KEY)) || tokenRecord;
          const latestNotExpiring =
            typeof latest.expiresAt !== 'number' || latest.expiresAt - nowSec >= 120;
          const latestSupersededFailed =
            Boolean(failedAuthValue) && formatAuthHeaderValue(latest) !== failedAuthValue;
          if ((!forceRefresh || latestSupersededFailed) && latestNotExpiring) {
            return latest;
          }
          return await performUpstreamRefresh(alias, latest, env, fetchImpl);
        } finally {
          if (leased) await releaseRefreshLease(env.VAULT_KV, alias.slug, ownerId);
        }
      })().finally(() => {
        inFlightRefreshes.delete(key);
      });
      inFlightRefreshes.set(key, promise);
    }
    tokenRecord = await inFlightRefreshes.get(key);
  } else if (needsRefresh && !tokenRecord.refreshToken) {
    throw new UpstreamAuthError(
      `Upstream token for "${alias.slug}" has expired and no refresh_token was issued. Reconnect in /admin.`,
      'upstream_expired',
      401
    );
  }

  return {
    name: 'Authorization',
    value: formatAuthHeaderValue(tokenRecord),
  };
}

/**
 * Scheduled cron helper: proactively refreshes any enabled OAuth aliases expiring within 15 minutes
 * so downstream clients wake up to warm, valid upstream sessions.
 */
export async function refreshExpiringAliases(env, fetchImpl = fetch) {
  if (!env.VAULT_KV || !env.VAULT_ENCRYPTION_KEY) return { checked: 0, refreshed: 0, failed: 0 };
  const aliases = await listAliases(env.VAULT_KV);
  const nowSec = Math.floor(Date.now() / 1000);
  let checked = 0;
  let refreshed = 0;
  let failed = 0;

  for (const alias of aliases) {
    if (alias.enabled === false) continue;
    if (alias.authMode !== 'oauth_preset' && alias.authMode !== 'upstream_mcp_oauth') continue;
    checked++;
    try {
      const token = await getAliasToken(env.VAULT_KV, alias.slug, env.VAULT_ENCRYPTION_KEY);
      if (!token?.refreshToken) continue;
      if (typeof token.expiresAt === 'number' && token.expiresAt - nowSec < 900) {
        await resolveUpstreamAuthHeader(alias, env, { forceRefresh: true, fetchImpl });
        refreshed++;
      }
    } catch {
      failed++;
    }
  }
  return { checked, refreshed, failed };
}
