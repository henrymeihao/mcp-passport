export function extractResourceMetadataFromWwwAuth(headerValue) {
  if (!headerValue) return null;
  const match = headerValue.match(/resource_metadata="([^"]+)"/i);
  return match ? match[1] : null;
}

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

/**
 * Runs a full MCP OAuth 2.1 / RFC 9728 / RFC 8414 / DCR / CIMD / CORS diagnostic suite
 * against any remote MCP URL. Shared between `npx mcp-auth-doctor` CLI and the mcp-passport /admin UI.
 */
export async function runOAuthDoctor(rawUrl, { fetchImpl = fetch, timeoutMs = 8000 } = {}) {
  const checks = [];
  const fixes = [];

  let target;
  try {
    target = new URL(String(rawUrl).trim());
  } catch {
    return {
      target: String(rawUrl),
      summary: { pass: 0, warn: 0, fail: 1 },
      checks: [{ id: 'url', status: 'fail', title: 'Valid HTTPS URL', detail: 'Input is not a valid URL.' }],
      fixes: ['Provide a full remote MCP endpoint URL, e.g. https://mcp.example.com/mcp'],
    };
  }

  const timedFetch = async (url, init = {}) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      return await fetchImpl(url, { ...init, signal: controller.signal });
    } finally {
      clearTimeout(timer);
    }
  };

  // 1. HTTPS check
  const isLocal = ['localhost', '127.0.0.1'].includes(target.hostname);
  if (target.protocol === 'https:') {
    checks.push({ id: 'https', status: 'pass', title: 'HTTPS Transport', detail: `Using HTTPS (${target.origin}).` });
  } else if (isLocal) {
    checks.push({
      id: 'https',
      status: 'warn',
      title: 'HTTPS Transport',
      detail: 'HTTP loopback detected (OK for local dev, HTTPS required for remote MCP clients).',
    });
  } else {
    checks.push({ id: 'https', status: 'fail', title: 'HTTPS Transport', detail: 'Remote MCP servers must use HTTPS.' });
    fixes.push('Serve the MCP endpoint over HTTPS (e.g. Cloudflare Workers or TLS reverse proxy).');
  }

  // 2. Unauthenticated MCP Streamable-HTTP probe (401 + WWW-Authenticate)
  let wwwAuthHeader = null;
  let prmUrlHint = null;
  let mcpStatus = null;
  try {
    const probe = await timedFetch(target.toString(), {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-11-25',
          capabilities: {},
          clientInfo: { name: 'mcp-auth-doctor', version: '0.1.0' },
        },
      }),
    });
    mcpStatus = probe.status;
    wwwAuthHeader = probe.headers.get('www-authenticate');
    prmUrlHint = extractResourceMetadataFromWwwAuth(wwwAuthHeader);

    if (probe.status === 401) {
      if (prmUrlHint) {
        checks.push({
          id: 'www_authenticate',
          status: 'pass',
          title: '401 WWW-Authenticate Challenge (RFC 9728 §5.1)',
          detail: `Returned 401 with resource_metadata="${prmUrlHint}".`,
        });
      } else {
        checks.push({
          id: 'www_authenticate',
          status: 'warn',
          title: '401 WWW-Authenticate Challenge (RFC 9728 §5.1)',
          detail: wwwAuthHeader
            ? `Returned 401 (${wwwAuthHeader}), but missing resource_metadata="..." parameter.`
            : 'Returned 401 with no WWW-Authenticate header.',
        });
        fixes.push(
          `Return \`WWW-Authenticate: Bearer realm="OAuth", resource_metadata="${target.origin}/.well-known/oauth-protected-resource${target.pathname === '/' ? '' : target.pathname}"\` on 401 responses.`
        );
      }
    } else if (probe.ok) {
      checks.push({
        id: 'www_authenticate',
        status: 'warn',
        title: 'Unauthenticated Probe',
        detail: `Endpoint responded HTTP ${probe.status} without authentication (may be public or header-key based).`,
      });
    } else {
      checks.push({
        id: 'www_authenticate',
        status: 'warn',
        title: 'Unauthenticated Probe',
        detail: `Endpoint responded HTTP ${probe.status}.`,
      });
    }
  } catch (err) {
    checks.push({
      id: 'www_authenticate',
      status: 'fail',
      title: 'Endpoint Reachability',
      detail: `Request failed: ${err.message}`,
    });
    fixes.push('Verify the URL is reachable and accepts POST JSON-RPC Streamable-HTTP requests.');
  }

  // 3. RFC 9728 Protected Resource Metadata
  const pathSuffix = target.pathname === '/' ? '' : target.pathname.replace(/\/+$/, '');
  const prmCandidates = [
    ...(prmUrlHint ? [prmUrlHint] : []),
    `${target.origin}/.well-known/oauth-protected-resource${pathSuffix}`,
    ...(pathSuffix ? [`${target.origin}/.well-known/oauth-protected-resource`] : []),
  ];

  let prm = null;
  let prmUrl = null;
  for (const candidate of [...new Set(prmCandidates)]) {
    try {
      const res = await timedFetch(candidate, { headers: { Accept: 'application/json' } });
      if (res.ok) {
        const json = await res.json();
        if (json && typeof json === 'object') {
          prm = json;
          prmUrl = candidate;
          break;
        }
      }
    } catch {
      // try next
    }
  }

  if (prm) {
    const resourceMatches =
      prm.resource &&
      normalizeResourceIndicator(prm.resource, true) === normalizeResourceIndicator(target.toString(), true);
    checks.push({
      id: 'rfc9728',
      status: resourceMatches ? 'pass' : 'warn',
      title: 'Protected Resource Metadata (RFC 9728)',
      detail: `Found at ${prmUrl} (resource="${prm.resource || 'missing'}", auth_servers=${JSON.stringify(prm.authorization_servers || [])}).`,
    });
    if (!resourceMatches) {
      fixes.push(
        `Ensure RFC 9728 "resource" matches your exact MCP URL ("${normalizeResourceIndicator(target.toString(), true)}") without trailing-slash drift.`
      );
    }
  } else {
    checks.push({
      id: 'rfc9728',
      status: 'fail',
      title: 'Protected Resource Metadata (RFC 9728)',
      detail: `No valid metadata found at ${prmCandidates.join(' or ')}.`,
    });
    fixes.push(
      'Serve /.well-known/oauth-protected-resource<path> returning { "resource", "authorization_servers", "bearer_methods_supported": ["header"] }, or front this server with mcp-passport (https://github.com/henrymeihao/mcp-passport).'
    );
  }

  // 4. Trailing-slash sensitivity check (AADSTS9010010 / Claude Code trap)
  if (pathSuffix && prmUrl) {
    const slashedPrmUrl = `${target.origin}/.well-known/oauth-protected-resource${pathSuffix}/`;
    if (slashedPrmUrl !== prmUrl) {
      try {
        const slashRes = await timedFetch(slashedPrmUrl, { headers: { Accept: 'application/json' } });
        if (slashRes.ok) {
          checks.push({
            id: 'trailing_slash',
            status: 'pass',
            title: 'Trailing-Slash Tolerance',
            detail: 'Both canonical and trailing-slash protected-resource URLs resolve cleanly.',
          });
        } else {
          checks.push({
            id: 'trailing_slash',
            status: 'warn',
            title: 'Trailing-Slash Sensitivity (Claude Code / Entra Trap)',
            detail: `${slashedPrmUrl} returned HTTP ${slashRes.status}. Clients that append "/" to resource URLs may fail auth.`,
          });
          fixes.push(
            'Strip/normalize trailing slashes on RFC 8707 resource indicators (mcp-passport handles this automatically).'
          );
        }
      } catch {
        // ignore network hiccup
      }
    }
  }

  // 5. RFC 8414 Authorization Server Metadata
  const authServers =
    Array.isArray(prm?.authorization_servers) && prm.authorization_servers.length > 0
      ? prm.authorization_servers
      : [target.origin];

  let asMeta = null;
  let asMetaUrl = null;
  for (const rawIssuer of authServers) {
    let issuer;
    try {
      issuer = new URL(rawIssuer);
    } catch {
      continue;
    }
    const ip = issuer.pathname === '/' ? '' : issuer.pathname.replace(/\/+$/, '');
    const candidates = [
      `${issuer.origin}/.well-known/oauth-authorization-server${ip}`,
      `${issuer.origin}/.well-known/openid-configuration${ip}`,
      ...(ip ? [`${issuer.origin}${ip}/.well-known/openid-configuration`] : []),
    ];
    for (const c of [...new Set(candidates)]) {
      try {
        const res = await timedFetch(c, { headers: { Accept: 'application/json' } });
        if (res.ok) {
          const json = await res.json();
          if (json?.authorization_endpoint && json?.token_endpoint) {
            asMeta = json;
            asMetaUrl = c;
            break;
          }
        }
      } catch {
        // next
      }
    }
    if (asMeta) break;
  }

  if (asMeta) {
    checks.push({
      id: 'rfc8414',
      status: 'pass',
      title: 'Authorization Server Metadata (RFC 8414 / OIDC)',
      detail: `Found at ${asMetaUrl} (issuer="${asMeta.issuer || 'n/a'}").`,
    });
  } else {
    checks.push({
      id: 'rfc8414',
      status: 'fail',
      title: 'Authorization Server Metadata (RFC 8414 / OIDC)',
      detail: `Could not discover authorization_endpoint / token_endpoint from ${authServers.join(', ')}.`,
    });
    fixes.push(
      'Publish /.well-known/oauth-authorization-server or wrap this server behind mcp-passport (https://github.com/henrymeihao/mcp-passport).'
    );
  }

  // 6. PKCE S256 support
  if (asMeta) {
    const methods = asMeta.code_challenge_methods_supported || [];
    if (Array.isArray(methods) && methods.includes('S256')) {
      checks.push({
        id: 'pkce',
        status: 'pass',
        title: 'PKCE S256 Support (OAuth 2.1 Required)',
        detail: `code_challenge_methods_supported = ${JSON.stringify(methods)}.`,
      });
    } else {
      checks.push({
        id: 'pkce',
        status: 'fail',
        title: 'PKCE S256 Support (OAuth 2.1 Required)',
        detail: `S256 not advertised (${JSON.stringify(methods)}). MCP clients require PKCE S256.`,
      });
      fixes.push('Enable PKCE S256 on your authorization server or bridge via mcp-passport.');
    }

    // 7. DCR (RFC 7591) & CIMD support
    const hasDcr = Boolean(asMeta.registration_endpoint);
    const hasCimd = Boolean(asMeta.client_id_metadata_document_supported);
    if (hasDcr || hasCimd) {
      checks.push({
        id: 'dcr_cimd',
        status: 'pass',
        title: 'Client Registration (DCR / CIMD)',
        detail: [
          hasDcr ? `DCR: ${asMeta.registration_endpoint}` : null,
          hasCimd ? 'CIMD: supported' : null,
        ]
          .filter(Boolean)
          .join(' · '),
      });
    } else {
      checks.push({
        id: 'dcr_cimd',
        status: 'fail',
        title: 'Client Registration (DCR / CIMD)',
        detail:
          'Neither registration_endpoint (RFC 7591 DCR) nor CIMD is advertised. Claude Code, Codex CLI, and Cursor will fail automatic onboarding (common with Microsoft Entra ID & Slack).',
      });
      fixes.push(
        'Wrap this upstream behind an mcp-passport alias (https://github.com/henrymeihao/mcp-passport) with a static IdP preset (Entra ID / Slack / Generic OAuth2) to expose standards-compliant DCR to all MCP clients.'
      );
    }

    // 8. Refresh token support
    const grants = asMeta.grant_types_supported || [];
    if (!Array.isArray(grants) || grants.length === 0 || grants.includes('refresh_token')) {
      checks.push({
        id: 'refresh_token',
        status: 'pass',
        title: 'Refresh Token Grant Support',
        detail: grants.length
          ? 'grant_types_supported includes refresh_token.'
          : 'grant_types_supported omitted (default allows authorization_code + refresh_token).',
      });
    } else {
      checks.push({
        id: 'refresh_token',
        status: 'warn',
        title: 'Refresh Token Grant Support',
        detail: `refresh_token missing from grant_types_supported (${JSON.stringify(grants)}). Sessions may expire daily.`,
      });
      fixes.push('Enable refresh_token / offline_access, or use mcp-passport server-side token renewal.');
    }
  }

  // 9. CORS preflight check (required for web MCP clients like claude.ai / ChatGPT)
  try {
    const corsRes = await timedFetch(target.toString(), {
      method: 'OPTIONS',
      headers: {
        Origin: 'https://claude.ai',
        'Access-Control-Request-Method': 'POST',
        'Access-Control-Request-Headers': 'authorization, content-type, mcp-session-id',
      },
    });
    const acao = corsRes.headers.get('access-control-allow-origin');
    const acah = corsRes.headers.get('access-control-allow-headers') || '';
    if (acao) {
      checks.push({
        id: 'cors',
        status: 'pass',
        title: 'CORS Preflight (Web MCP Clients)',
        detail: `OPTIONS HTTP ${corsRes.status}, Access-Control-Allow-Origin: ${acao}${acah ? `, Allow-Headers: ${acah}` : ''}.`,
      });
    } else {
      checks.push({
        id: 'cors',
        status: 'warn',
        title: 'CORS Preflight (Web MCP Clients)',
        detail: `OPTIONS HTTP ${corsRes.status} without Access-Control-Allow-Origin for https://claude.ai (browser-based MCP clients may be blocked).`,
      });
      fixes.push('Allow Origin headers for https://claude.ai and expose Mcp-Session-Id via Access-Control-Expose-Headers.');
    }
  } catch (err) {
    checks.push({
      id: 'cors',
      status: 'warn',
      title: 'CORS Preflight (Web MCP Clients)',
      detail: `OPTIONS request failed: ${err.message}`,
    });
  }

  const summary = {
    pass: checks.filter(c => c.status === 'pass').length,
    warn: checks.filter(c => c.status === 'warn').length,
    fail: checks.filter(c => c.status === 'fail').length,
  };

  return {
    target: target.toString(),
    mcpStatus,
    summary,
    checks,
    fixes,
    metadata: {
      protectedResource: prm,
      authorizationServer: asMeta,
    },
  };
}
