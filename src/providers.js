/**
 * Built-in upstream IdP & MCP OAuth adapters.
 * Solves enterprise DCR gaps (Microsoft Entra ID, Slack, Google, GitHub)
 * and RFC 8707 trailing-slash mismatches (e.g. AADSTS9010010).
 */

export const PROVIDER_PRESETS = {
  entra: {
    id: 'entra',
    name: 'Microsoft Entra ID (Azure AD)',
    dcrSupported: false,
    supportsPkce: true,
    note: 'Bridges Entra static app registrations to standard MCP DCR/PKCE and strips trailing-slash resource mismatches (AADSTS9010010).',
    defaultScopes: 'openid profile email offline_access User.Read',
    endpoints(alias) {
      const tenant = encodeURIComponent(alias.tenantId || 'common');
      return {
        authorizeUrl: `https://login.microsoftonline.com/${tenant}/oauth2/v2.0/authorize`,
        tokenUrl: `https://login.microsoftonline.com/${tenant}/oauth2/v2.0/token`,
      };
    },
    extraAuthParams(alias) {
      return {
        response_mode: 'query',
        ...(alias.scopes?.includes('offline_access') ? {} : {}),
      };
    },
    normalizeScopes(scopes) {
      const list = new Set(String(scopes || 'openid profile email User.Read').split(/\s+/).filter(Boolean));
      list.add('offline_access');
      return [...list].join(' ');
    },
    parseTokenResponse(json) {
      if (json.error) {
        throw new Error(`Entra token error: ${json.error} ${json.error_description || ''}`.trim());
      }
      return {
        accessToken: json.access_token,
        refreshToken: json.refresh_token || null,
        expiresIn: Number(json.expires_in) || 3600,
        tokenType: json.token_type || 'Bearer',
        scope: json.scope || '',
      };
    },
  },

  slack: {
    id: 'slack',
    name: 'Slack OAuth v2',
    dcrSupported: false,
    supportsPkce: false,
    note: 'Bridges Slack apps (which reject DCR) to MCP clients and handles Slack authed_user + token rotation responses.',
    defaultScopes: 'channels:read,chat:write,search:read',
    endpoints() {
      return {
        authorizeUrl: 'https://slack.com/oauth/v2/authorize',
        tokenUrl: 'https://slack.com/api/oauth.v2.access',
      };
    },
    extraAuthParams(alias) {
      // Slack accepts user_scope for user tokens; we pass scope as user_scope if prefixed with "user:" or standard scope
      const raw = String(alias.scopes || '').trim();
      if (raw.startsWith('user:')) {
        return { user_scope: raw.slice(5).trim(), scope: '' };
      }
      return {};
    },
    normalizeScopes(scopes) {
      const raw = String(scopes || 'channels:read,search:read').trim();
      return raw.startsWith('user:') ? '' : raw;
    },
    parseTokenResponse(json) {
      if (json.ok === false || json.error) {
        throw new Error(`Slack OAuth error: ${json.error || 'unknown_error'}`);
      }
      const userTok = json.authed_user?.access_token;
      const accessToken = userTok || json.access_token;
      if (!accessToken) {
        throw new Error('Slack OAuth response did not include an access_token');
      }
      const refreshToken = json.authed_user?.refresh_token || json.refresh_token || null;
      const expiresIn = Number(json.authed_user?.expires_in || json.expires_in || 43200);
      return {
        accessToken,
        refreshToken,
        expiresIn,
        tokenType: 'Bearer',
        scope: json.authed_user?.scope || json.scope || '',
        accountHint: json.team?.name ? `${json.team.name}` : '',
      };
    },
  },

  google: {
    id: 'google',
    name: 'Google OAuth 2.0',
    dcrSupported: false,
    supportsPkce: true,
    note: 'Forces access_type=offline&prompt=consent so Google reliably issues a refresh token for server-side renewal.',
    defaultScopes: 'openid email profile',
    endpoints() {
      return {
        authorizeUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
        tokenUrl: 'https://oauth2.googleapis.com/token',
      };
    },
    extraAuthParams() {
      return {
        access_type: 'offline',
        prompt: 'consent',
        include_granted_scopes: 'true',
      };
    },
    normalizeScopes(scopes) {
      return String(scopes || 'openid email profile').trim();
    },
    parseTokenResponse(json) {
      if (json.error) {
        throw new Error(`Google token error: ${json.error} ${json.error_description || ''}`.trim());
      }
      return {
        accessToken: json.access_token,
        refreshToken: json.refresh_token || null,
        expiresIn: Number(json.expires_in) || 3600,
        tokenType: json.token_type || 'Bearer',
        scope: json.scope || '',
      };
    },
  },

  github: {
    id: 'github',
    name: 'GitHub OAuth / GitHub App',
    dcrSupported: false,
    supportsPkce: true,
    note: 'Handles GitHub JSON token exchange and optional GitHub App rotating refresh tokens.',
    defaultScopes: 'read:user repo',
    endpoints() {
      return {
        authorizeUrl: 'https://github.com/login/oauth/authorize',
        tokenUrl: 'https://github.com/login/oauth/access_token',
      };
    },
    extraAuthParams() {
      return {};
    },
    normalizeScopes(scopes) {
      return String(scopes || 'read:user').trim();
    },
    parseTokenResponse(json) {
      if (json.error) {
        throw new Error(`GitHub token error: ${json.error} ${json.error_description || ''}`.trim());
      }
      return {
        accessToken: json.access_token,
        refreshToken: json.refresh_token || null,
        expiresIn: json.expires_in ? Number(json.expires_in) : 28800,
        tokenType: json.token_type || 'Bearer',
        scope: json.scope || '',
      };
    },
  },

  generic_oauth2: {
    id: 'generic_oauth2',
    name: 'Generic Static OAuth 2.0 / 2.1',
    dcrSupported: false,
    supportsPkce: true,
    note: 'Connect any OAuth 2.0/2.1 provider using your custom authorize/token URLs and static client credentials.',
    defaultScopes: '',
    endpoints(alias) {
      return {
        authorizeUrl: alias.authorizeUrl,
        tokenUrl: alias.tokenUrl,
      };
    },
    extraAuthParams() {
      return {};
    },
    normalizeScopes(scopes) {
      return String(scopes || '').trim();
    },
    parseTokenResponse(json) {
      if (json.error) {
        throw new Error(`OAuth token error: ${json.error} ${json.error_description || ''}`.trim());
      }
      return {
        accessToken: json.access_token,
        refreshToken: json.refresh_token || null,
        expiresIn: Number(json.expires_in) || 3600,
        tokenType: json.token_type || 'Bearer',
        scope: json.scope || '',
      };
    },
  },
};

/**
 * Normalizes an RFC 8707 `resource` URI to prevent trailing-slash rejections
 * (such as Entra ID AADSTS9010010 when Claude Code appends a trailing slash).
 */
export function normalizeResourceIndicator(rawUrl, stripTrailingSlash = true) {
  try {
    const u = new URL(rawUrl);
    u.hash = '';
    if (stripTrailingSlash && u.pathname.length > 1 && u.pathname.endsWith('/')) {
      u.pathname = u.pathname.replace(/\/+$/, '');
    }
    return u.toString();
  } catch {
    return rawUrl;
  }
}

export function extractResourceMetadataFromWwwAuth(headerValue) {
  if (!headerValue) return null;
  const match = headerValue.match(/resource_metadata="([^"]+)"/i);
  return match ? match[1] : null;
}

/**
 * Discovers upstream MCP OAuth 2.1 metadata (RFC 9728 -> RFC 8414 / OIDC).
 */
export async function discoverUpstreamOAuth(upstreamUrl, fetchImpl = fetch) {
  const target = new URL(upstreamUrl);
  const pathSuffix = target.pathname === '/' ? '' : target.pathname.replace(/\/+$/, '');

  // Step 1: Probe protected resource metadata (RFC 9728)
  const prmCandidates = [];
  try {
    const probe = await fetchImpl(upstreamUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-11-25',
          capabilities: {},
          clientInfo: { name: 'mcp-passport', version: '0.1.0' },
        },
      }),
    });
    const wwwAuth = probe.headers.get('www-authenticate');
    const hinted = extractResourceMetadataFromWwwAuth(wwwAuth);
    if (hinted) prmCandidates.push(hinted);
  } catch {
    // Continue to well-known probes
  }

  prmCandidates.push(`${target.origin}/.well-known/oauth-protected-resource${pathSuffix}`);
  if (pathSuffix) {
    prmCandidates.push(`${target.origin}/.well-known/oauth-protected-resource`);
  }

  let protectedResourceMetadata = null;
  for (const url of [...new Set(prmCandidates)]) {
    try {
      const res = await fetchImpl(url, { headers: { Accept: 'application/json' } });
      if (res.ok) {
        const json = await res.json();
        if (json && typeof json === 'object') {
          protectedResourceMetadata = { url, ...json };
          break;
        }
      }
    } catch {
      // try next candidate
    }
  }

  // Step 2: Resolve authorization server metadata (RFC 8414 + OIDC fallback)
  const asOrigins = [];
  if (Array.isArray(protectedResourceMetadata?.authorization_servers)) {
    asOrigins.push(...protectedResourceMetadata.authorization_servers);
  }
  asOrigins.push(target.origin);

  let authServerMetadata = null;
  for (const rawIssuer of [...new Set(asOrigins)]) {
    let issuer;
    try {
      issuer = new URL(rawIssuer);
    } catch {
      continue;
    }
    const issuerPath = issuer.pathname === '/' ? '' : issuer.pathname.replace(/\/+$/, '');
    const asCandidates = [
      `${issuer.origin}/.well-known/oauth-authorization-server${issuerPath}`,
      `${issuer.origin}/.well-known/openid-configuration${issuerPath}`,
      ...(issuerPath ? [`${issuer.origin}${issuerPath}/.well-known/openid-configuration`] : []),
    ];
    for (const url of [...new Set(asCandidates)]) {
      try {
        const res = await fetchImpl(url, { headers: { Accept: 'application/json' } });
        if (res.ok) {
          const json = await res.json();
          if (json?.authorization_endpoint && json?.token_endpoint) {
            authServerMetadata = { url, ...json };
            break;
          }
        }
      } catch {
        // try next
      }
    }
    if (authServerMetadata) break;
  }

  return {
    protectedResourceMetadata,
    authServerMetadata,
    resource: protectedResourceMetadata?.resource || normalizeResourceIndicator(upstreamUrl, true),
  };
}
