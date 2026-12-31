import {
  OAuthAuthorizationServer,
  OAuthError,
  OAuthResourceServer,
} from '@cloudflare/workers-oauth-provider';

export const PASSPORT_SCOPE = 'mcp:alias';
export const PASSPORT_OWNER = 'passport-owner';
const DEFAULT_ALLOWED_ORIGINS =
  'https://claude.ai,https://claude.com,https://chatgpt.com,https://chat.openai.com,https://cursor.sh';

export function configuredOrigin(env) {
  try {
    const u = new URL(env.PUBLIC_ORIGIN);
    const allowInsecureLocal =
      env.ALLOW_INSECURE_LOCAL_ORIGIN === 'true' &&
      u.protocol === 'http:' &&
      ['localhost', '127.0.0.1'].includes(u.hostname);
    if ((u.protocol !== 'https:' && !allowInsecureLocal) || u.origin !== env.PUBLIC_ORIGIN || u.username || u.password) {
      return null;
    }
    return u.origin;
  } catch {
    return null;
  }
}

export function parseOriginList(raw, fallback = DEFAULT_ALLOWED_ORIGINS) {
  const value = raw ?? fallback;
  return String(value)
    .split(',')
    .map(s => s.trim())
    .filter(Boolean);
}

export function redirectAllowed(uri, env) {
  try {
    const url = new URL(uri);
    const allowed = parseOriginList(env.ALLOWED_REDIRECT_ORIGINS, DEFAULT_ALLOWED_ORIGINS);
    if (url.username || url.password || url.hash) return false;
    if (url.protocol === 'https:' && allowed.includes(url.origin)) return true;
    if (
      env.ALLOW_LOOPBACK_REDIRECTS === 'true' &&
      url.protocol === 'http:' &&
      ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname) &&
      Boolean(url.port)
    ) {
      return true;
    }
    if (
      env.ALLOW_PRIVATE_USE_REDIRECTS === 'true' &&
      /^[a-z][a-z0-9+.-]*:$/.test(url.protocol) &&
      !['http:', 'https:', 'javascript:', 'data:', 'file:', 'blob:'].includes(url.protocol)
    ) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

export function apiOriginAllowed(request, env) {
  const origin = request.headers.get('Origin');
  if (!origin) return true;
  const allowed = parseOriginList(env.ALLOWED_MCP_ORIGINS, DEFAULT_ALLOWED_ORIGINS);
  return origin === configuredOrigin(env) || allowed.includes(origin);
}

export function aliasResourceUrl(origin, slug) {
  return `${origin}/a/${slug}/mcp`;
}

export function bundleResourceUrl(origin, slug) {
  return `${origin}/bundle/${slug}/mcp`;
}

export function parseAliasFromPathname(pathname) {
  const match = pathname.match(/^\/a\/([a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?)\/mcp\/?$/);
  return match ? match[1] : null;
}

export function parseBundleFromPathname(pathname) {
  const match = pathname.match(/^\/bundle\/([a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?)\/mcp\/?$/);
  return match ? match[1] : null;
}

export function parseTargetFromPathname(pathname) {
  const alias = parseAliasFromPathname(pathname);
  if (alias) return { kind: 'alias', slug: alias };
  const bundle = parseBundleFromPathname(pathname);
  if (bundle) return { kind: 'bundle', slug: bundle };
  return null;
}

export function parseAliasFromWellKnownPathname(pathname) {
  const match = pathname.match(
    /^\/\.well-known\/oauth-protected-resource\/a\/([a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?)\/mcp\/?$/
  );
  return match ? match[1] : null;
}

export function parseBundleFromWellKnownPathname(pathname) {
  const match = pathname.match(
    /^\/\.well-known\/oauth-protected-resource\/bundle\/([a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?)\/mcp\/?$/
  );
  return match ? match[1] : null;
}

export function parseTargetFromWellKnownPathname(pathname) {
  const alias = parseAliasFromWellKnownPathname(pathname);
  if (alias) return { kind: 'alias', slug: alias };
  const bundle = parseBundleFromWellKnownPathname(pathname);
  if (bundle) return { kind: 'bundle', slug: bundle };
  return null;
}

export function parseAliasFromResourceUrl(resourceUrl, origin) {
  if (!resourceUrl || !origin) return null;
  try {
    const u = new URL(resourceUrl);
    if (u.origin !== origin) return null;
    return parseAliasFromPathname(u.pathname);
  } catch {
    return null;
  }
}

export function parseTargetFromResourceUrl(resourceUrl, origin) {
  if (!resourceUrl || !origin) return null;
  try {
    const u = new URL(resourceUrl);
    if (u.origin !== origin) return null;
    return parseTargetFromPathname(u.pathname);
  } catch {
    return null;
  }
}

function parseIntEnv(raw, fallback, min = 60) {
  const n = Number.parseInt(String(raw ?? ''), 10);
  return Number.isFinite(n) && n >= min ? n : fallback;
}

/**
 * Builds an OAuthAuthorizationServer whose resource registry includes every configured alias
 * (`/a/<slug>/mcp`) and bundle (`/bundle/<slug>/mcp`) as independent RFC 8707 audiences & RFC 9728 resources.
 */
export function createAuthorizationServer(origin, aliasSlugs, env, bundleSlugs = []) {
  const aliasResources = (aliasSlugs || []).map(slug => aliasResourceUrl(origin, slug));
  const bundleResources = (bundleSlugs || []).map(slug => bundleResourceUrl(origin, slug));
  const combined = [...aliasResources, ...bundleResources];
  const resources = combined.length > 0 ? combined : [`${origin}/mcp`];

  const accessTokenTTL = parseIntEnv(env.ACCESS_TOKEN_TTL_SECONDS, 86400, 60);
  const refreshTokenTTL = parseIntEnv(env.REFRESH_TOKEN_TTL_SECONDS, 7776000, 60);
  const refreshTokenIdleTTL = parseIntEnv(env.REFRESH_TOKEN_IDLE_TTL_SECONDS, 2592000, 60);

  return new OAuthAuthorizationServer({
    issuer: origin,
    authorizeEndpoint: '/authorize',
    tokenEndpoint: '/oauth/token',
    clientRegistrationEndpoint: '/oauth/register',
    resources,
    defaultResource: resources[0],
    scopesSupported: [PASSPORT_SCOPE],
    accessTokenTTL,
    refreshTokenTTL,
    refreshTokenIdleTTL,
    clientRegistrationTTL: 7776000,
    allowPrivateUseRedirectUris: env.ALLOW_PRIVATE_USE_REDIRECTS === 'true',
    clientIdMetadataDocumentEnabled: false,
    onError: () => {},
    clientRegistrationCallback: async ({ clientMetadata, request: regRequest }) => {
      let rawText;
      try {
        rawText = await regRequest.text();
      } catch {
        return { code: 'invalid_client_metadata', status: 400, description: 'Invalid client metadata' };
      }
      if (new TextEncoder().encode(rawText).byteLength > 8192) {
        return { code: 'invalid_client_metadata', status: 400, description: 'Client metadata too large' };
      }
      const redirectUris = clientMetadata?.redirect_uris;
      if (!Array.isArray(redirectUris) || redirectUris.length < 1 || redirectUris.length > 10) {
        return { code: 'invalid_client_metadata', status: 400, description: 'Redirect URI list invalid' };
      }
      for (const uri of redirectUris) {
        if (typeof uri !== 'string' || !redirectAllowed(uri, env)) {
          return {
            code: 'invalid_client_metadata',
            status: 400,
            description: `Redirect URI not allowed by ALLOWED_REDIRECT_ORIGINS: ${uri}`,
          };
        }
      }
      if (clientMetadata?.client_name !== undefined) {
        if (typeof clientMetadata.client_name !== 'string' || clientMetadata.client_name.length > 120) {
          return { code: 'invalid_client_metadata', status: 400, description: 'Invalid client_name' };
        }
      }
    },
    tokenExchangeCallback: async options => {
      const expectedEpoch = options.env?.AUTH_EPOCH || '1';
      if (options.props?.owner !== PASSPORT_OWNER || options.props?.epoch !== expectedEpoch) {
        throw new OAuthError('invalid_grant', { description: 'Authorization epoch revoked' });
      }
    },
  });
}

/**
 * Builds an OAuthResourceServer bound strictly to a single alias `/a/<slug>/mcp`.
 */
export function createAliasResourceServer(origin, alias, authServer, apiHandler) {
  const resource = aliasResourceUrl(origin, alias.slug);
  return new OAuthResourceServer({
    handler: apiHandler,
    requiredScopes: [PASSPORT_SCOPE],
    resourceMetadata: {
      resource,
      authorization_servers: [origin],
      resource_name: alias.label || alias.slug,
      bearer_methods_supported: ['header'],
    },
    validateToken: env => (res, token) => authServer.validateToken(res, token, env),
  });
}

/**
 * Builds an OAuthResourceServer bound strictly to a single multi-alias bundle `/bundle/<slug>/mcp`.
 */
export function createBundleResourceServer(origin, bundle, authServer, apiHandler) {
  const resource = bundleResourceUrl(origin, bundle.slug);
  return new OAuthResourceServer({
    handler: apiHandler,
    requiredScopes: [PASSPORT_SCOPE],
    resourceMetadata: {
      resource,
      authorization_servers: [origin],
      resource_name: bundle.label || bundle.slug,
      bearer_methods_supported: ['header'],
    },
    validateToken: env => (res, token) => authServer.validateToken(res, token, env),
  });
}
