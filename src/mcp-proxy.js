import { resolveUpstreamAuthHeader, UpstreamAuthError } from './upstream-oauth.js';

const MUTATING_VERB_RE =
  /(?:^|[_\-./:])(create|add|insert|new|write|set|put|post|patch|update|edit|modify|change|rename|move|copy|send|reply|forward|publish|post|share|invite|assign|delete|remove|rm|drop|destroy|purge|clear|archive|trash|revoke|cancel|close|merge|approve|reject|trigger|run|exec|execute|deploy|pay|charge|refund|transfer)(?:$|[_\-./:])/i;

const READ_VERB_RE =
  /(?:^|[_\-./:])(get|list|read|search|scan|recall|find|query|fetch|show|describe|inspect|count|check|status|ping|health|whoami|me|info|preview|lookup|view)(?:$|[_\-./:])/i;

function globToRegex(pattern) {
  const escaped = String(pattern)
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*')
    .replace(/\?/g, '.');
  return new RegExp(`^${escaped}$`, 'i');
}

export function matchesPatternList(name, patterns) {
  if (!Array.isArray(patterns) || patterns.length === 0) return false;
  return patterns.some(p => globToRegex(p).test(name));
}

export function isToolReadOnly(toolOrName) {
  if (typeof toolOrName === 'object' && toolOrName !== null) {
    const ann = toolOrName.annotations;
    if (ann && typeof ann === 'object') {
      if (ann.destructiveHint === true) return false;
      if (ann.readOnlyHint === true) return true;
      if (ann.readOnlyHint === false) return false;
    }
    return isToolReadOnly(toolOrName.name || '');
  }
  const name = String(toolOrName || '');
  if (MUTATING_VERB_RE.test(name)) return false;
  if (READ_VERB_RE.test(name)) return true;
  // Fail-closed for ambiguous tool names in strict read-only mode
  return false;
}

export function evaluateToolPolicy(toolOrName, policy = {}) {
  const rawName = typeof toolOrName === 'string' ? toolOrName : String(toolOrName?.name || '');
  if (!rawName) return { allowed: false, reason: 'Missing tool name' };

  if (matchesPatternList(rawName, policy.denyTools)) {
    return { allowed: false, reason: `Tool "${rawName}" is blocked by alias denyTools policy.` };
  }
  if (Array.isArray(policy.allowTools) && policy.allowTools.length > 0) {
    if (!matchesPatternList(rawName, policy.allowTools)) {
      return { allowed: false, reason: `Tool "${rawName}" is not in alias allowTools policy.` };
    }
  }
  if (policy.readOnly && !isToolReadOnly(toolOrName)) {
    return {
      allowed: false,
      reason: `Tool "${rawName}" is blocked because this alias is in read-only mode.`,
    };
  }
  return { allowed: true };
}

function applyDisplayPrefix(text, descPrefix) {
  if (!descPrefix) return text;
  const trimmedPrefix = descPrefix.trim();
  if (!trimmedPrefix) return text;
  if (!text) return trimmedPrefix;
  if (text.startsWith(trimmedPrefix)) return text;
  const sep = /\s$/.test(descPrefix) ? '' : ' ';
  return `${descPrefix}${sep}${text}`.trim();
}

export function prefixTool(tool, alias) {
  const prefix = alias.toolPrefix || '';
  const descPrefix = alias.descriptionPrefix || '';
  const nextName = prefix && !tool.name.startsWith(prefix) ? `${prefix}${tool.name}` : tool.name;
  const baseDesc = typeof tool.description === 'string' ? tool.description : '';
  const nextDesc = applyDisplayPrefix(baseDesc, descPrefix);
  const hasTitle = typeof tool.title === 'string' && tool.title.trim() !== '';
  const nextTitle = hasTitle ? applyDisplayPrefix(tool.title.trim(), descPrefix) : null;
  const hasAnnTitle =
    tool.annotations &&
    typeof tool.annotations === 'object' &&
    typeof tool.annotations.title === 'string' &&
    tool.annotations.title.trim() !== '';
  const nextAnnotations = hasAnnTitle
    ? {
        ...tool.annotations,
        title: applyDisplayPrefix(tool.annotations.title.trim(), descPrefix),
      }
    : tool.annotations;

  return {
    ...tool,
    name: nextName,
    ...(nextTitle ? { title: nextTitle } : {}),
    ...(baseDesc || descPrefix ? { description: nextDesc } : {}),
    ...(nextAnnotations !== undefined ? { annotations: nextAnnotations } : {}),
  };
}

export function stripToolPrefix(requestedName, alias) {
  const prefix = alias.toolPrefix || '';
  if (!prefix) return { ok: true, rawName: requestedName };
  if (!requestedName.startsWith(prefix)) {
    return {
      ok: false,
      reason: `Tool "${requestedName}" does not match alias prefix "${prefix}".`,
    };
  }
  const rawName = requestedName.slice(prefix.length);
  if (!rawName) {
    return { ok: false, reason: `Tool name after prefix "${prefix}" is empty.` };
  }
  return { ok: true, rawName };
}

export function prefixPrompt(prompt, alias) {
  const prefix = alias.toolPrefix || '';
  const descPrefix = alias.descriptionPrefix || '';
  const nextName = prefix && !prompt.name.startsWith(prefix) ? `${prefix}${prompt.name}` : prompt.name;
  const baseDesc = typeof prompt.description === 'string' ? prompt.description : '';
  const nextDesc = applyDisplayPrefix(baseDesc, descPrefix);
  const hasTitle = typeof prompt.title === 'string' && prompt.title.trim() !== '';
  const nextTitle = hasTitle ? applyDisplayPrefix(prompt.title.trim(), descPrefix) : null;
  return {
    ...prompt,
    name: nextName,
    ...(nextTitle ? { title: nextTitle } : {}),
    ...(baseDesc || descPrefix ? { description: nextDesc } : {}),
  };
}

/**
 * Rewrites an incoming JSON-RPC request (single object or batch) before forwarding upstream.
 * Returns either `{ blockedResponse }` (policy denial) or `{ body, trackedMethods }`.
 */
export function rewriteOutgoingJsonRpc(payload, alias) {
  const isBatch = Array.isArray(payload);
  const messages = isBatch ? payload : [payload];
  const trackedMethods = new Map();
  const rewritten = [];

  for (const msg of messages) {
    if (!msg || typeof msg !== 'object') {
      rewritten.push(msg);
      continue;
    }
    if (msg.id !== undefined && typeof msg.method === 'string') {
      trackedMethods.set(String(msg.id), msg.method);
    }

    if (msg.method === 'tools/call' && msg.params && typeof msg.params.name === 'string') {
      const stripped = stripToolPrefix(msg.params.name, alias);
      if (!stripped.ok) {
        return {
          blockedResponse: jsonRpcError(msg.id ?? null, -32602, stripped.reason),
        };
      }
      const decision = evaluateToolPolicy(stripped.rawName, alias.policy);
      if (!decision.allowed) {
        return {
          blockedResponse: jsonRpcError(msg.id ?? null, -32003, decision.reason),
        };
      }
      rewritten.push({
        ...msg,
        params: {
          ...msg.params,
          name: stripped.rawName,
        },
      });
      continue;
    }

    if (msg.method === 'prompts/get' && msg.params && typeof msg.params.name === 'string') {
      const stripped = stripToolPrefix(msg.params.name, alias);
      if (!stripped.ok) {
        return {
          blockedResponse: jsonRpcError(msg.id ?? null, -32602, stripped.reason),
        };
      }
      rewritten.push({
        ...msg,
        params: {
          ...msg.params,
          name: stripped.rawName,
        },
      });
      continue;
    }

    rewritten.push(msg);
  }

  return {
    body: isBatch ? rewritten : rewritten[0],
    trackedMethods,
  };
}

/**
 * Rewrites an upstream JSON-RPC response object (or batch), prefixing tools & prompts
 * and applying read-only / allow / deny filtering on `tools/list`.
 */
export function rewriteIncomingJsonRpc(payload, alias, trackedMethods = new Map()) {
  const transformOne = msg => {
    if (!msg || typeof msg !== 'object' || !msg.result || typeof msg.result !== 'object') {
      return msg;
    }
    const reqMethod = msg.id !== undefined ? trackedMethods.get(String(msg.id)) : null;

    if (Array.isArray(msg.result.tools) && (!reqMethod || reqMethod === 'tools/list')) {
      const filteredTools = msg.result.tools
        .filter(tool => evaluateToolPolicy(tool, alias.policy).allowed)
        .map(tool => prefixTool(tool, alias));
      return {
        ...msg,
        result: {
          ...msg.result,
          tools: filteredTools,
        },
      };
    }

    if (Array.isArray(msg.result.prompts) && (!reqMethod || reqMethod === 'prompts/list')) {
      return {
        ...msg,
        result: {
          ...msg.result,
          prompts: msg.result.prompts.map(prompt => prefixPrompt(prompt, alias)),
        },
      };
    }

    return msg;
  };

  if (Array.isArray(payload)) {
    return payload.map(transformOne);
  }
  return transformOne(payload);
}

/**
 * Rewrites JSON-RPC payloads embedded inside a `text/event-stream` SSE body.
 */
export function rewriteSsePayload(sseText, alias, trackedMethods = new Map()) {
  const lines = sseText.split(/\r?\n/);
  const out = [];
  for (const line of lines) {
    if (line.startsWith('data:')) {
      const rawData = line.slice(5).trim();
      if (rawData.startsWith('{') || rawData.startsWith('[')) {
        try {
          const parsed = JSON.parse(rawData);
          const transformed = rewriteIncomingJsonRpc(parsed, alias, trackedMethods);
          out.push(`data: ${JSON.stringify(transformed)}`);
          continue;
        } catch {
          // Leave non-JSON data frames untouched
        }
      }
    }
    out.push(line);
  }
  return out.join('\n');
}

export function jsonRpcError(id, code, message) {
  return Response.json(
    {
      jsonrpc: '2.0',
      id,
      error: { code, message },
    },
    {
      status: 200,
      headers: {
        'Content-Type': 'application/json',
        'Cache-Control': 'no-store',
      },
    }
  );
}

function buildUpstreamHeaders(request, authHeader) {
  const headers = new Headers();
  const forwardable = [
    'accept',
    'content-type',
    'mcp-session-id',
    'mcp-protocol-version',
    'last-event-id',
    'x-request-id',
  ];
  for (const name of forwardable) {
    const val = request.headers.get(name);
    if (val) headers.set(name, val);
  }
  if (!headers.has('accept')) {
    headers.set('accept', 'application/json, text/event-stream');
  }
  headers.set('user-agent', 'mcp-passport/0.1.0');
  if (authHeader) {
    headers.set(authHeader.name, authHeader.value);
  }
  return headers;
}

function buildDownstreamHeaders(upstreamResponse, aliasSlug) {
  const headers = new Headers();
  const copyable = [
    'content-type',
    'mcp-session-id',
    'mcp-protocol-version',
    'retry-after',
  ];
  for (const name of copyable) {
    const val = upstreamResponse.headers.get(name);
    if (val) headers.set(name, val);
  }
  headers.set('Cache-Control', 'no-store');
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('X-MCP-Passport-Alias', aliasSlug);
  return headers;
}

/**
 * Proxies an authenticated downstream MCP Streamable-HTTP request to the alias's upstream MCP server.
 */
export async function proxyMcpRequest(request, alias, env, { fetchImpl = fetch } = {}) {
  if (alias.enabled === false) {
    return jsonRpcError(null, -32001, `Alias "${alias.slug}" is currently disabled in mcp-passport.`);
  }

  let outgoingBody = null;
  let trackedMethods = new Map();
  let primaryRpcId = null;

  if (request.method === 'POST') {
    const rawText = await request.text();
    if (rawText.trim()) {
      let parsed;
      try {
        parsed = JSON.parse(rawText);
      } catch {
        return jsonRpcError(null, -32700, 'Parse error: invalid JSON-RPC payload.');
      }
      primaryRpcId = Array.isArray(parsed) ? parsed[0]?.id ?? null : parsed?.id ?? null;
      const result = rewriteOutgoingJsonRpc(parsed, alias);
      if (result.blockedResponse) return result.blockedResponse;
      trackedMethods = result.trackedMethods;
      outgoingBody = JSON.stringify(result.body);
    }
  }

  let authHeader;
  try {
    authHeader = await resolveUpstreamAuthHeader(alias, env, { fetchImpl });
  } catch (err) {
    if (err instanceof UpstreamAuthError) {
      return jsonRpcError(primaryRpcId, -32002, err.message);
    }
    return jsonRpcError(primaryRpcId, -32603, 'Failed to resolve upstream credentials.');
  }

  const sendUpstream = async currentAuthHeader => {
    const headers = buildUpstreamHeaders(request, currentAuthHeader);
    return await fetchImpl(alias.upstreamUrl, {
      method: request.method,
      headers,
      body: request.method === 'POST' ? outgoingBody : undefined,
    });
  };

  let upstreamRes;
  try {
    upstreamRes = await sendUpstream(authHeader);
  } catch (err) {
    return jsonRpcError(
      primaryRpcId,
      -32004,
      `Failed to reach upstream MCP server (${alias.upstreamUrl}): ${err.message}`
    );
  }

  // Reactive silent refresh: if upstream rejects with 401 and this alias uses OAuth, refresh once and retry!
  if (
    upstreamRes.status === 401 &&
    (alias.authMode === 'oauth_preset' || alias.authMode === 'upstream_mcp_oauth')
  ) {
    try {
      await upstreamRes.body?.cancel?.();
    } catch {
      // Ignore body cancellation errors before retry
    }
    try {
      const refreshedHeader = await resolveUpstreamAuthHeader(alias, env, {
        forceRefresh: true,
        failedAuthValue: authHeader?.value || null,
        fetchImpl,
      });
      upstreamRes = await sendUpstream(refreshedHeader);
    } catch (err) {
      const message =
        err instanceof UpstreamAuthError
          ? err.message
          : `Upstream returned 401 and silent refresh failed for "${alias.slug}". Reconnect in /admin.`;
      return jsonRpcError(primaryRpcId, -32002, message);
    }
  }

  if (upstreamRes.status === 401) {
    return jsonRpcError(
      primaryRpcId,
      -32002,
      `Upstream MCP server rejected credentials for alias "${alias.slug}" (HTTP 401). Reconnect this alias in /admin.`
    );
  }

  const responseHeaders = buildDownstreamHeaders(upstreamRes, alias.slug);
  const contentType = (upstreamRes.headers.get('content-type') || '').toLowerCase();

  // For GET SSE streams without a body transform, stream straight through
  if (request.method === 'GET' && contentType.includes('text/event-stream')) {
    return new Response(upstreamRes.body, {
      status: upstreamRes.status,
      headers: responseHeaders,
    });
  }

  if (contentType.includes('application/json')) {
    const text = await upstreamRes.text();
    if (!text.trim()) {
      return new Response('', { status: upstreamRes.status, headers: responseHeaders });
    }
    try {
      const parsed = JSON.parse(text);
      const rewritten = rewriteIncomingJsonRpc(parsed, alias, trackedMethods);
      return new Response(JSON.stringify(rewritten), {
        status: upstreamRes.status,
        headers: responseHeaders,
      });
    } catch {
      return new Response(text, { status: upstreamRes.status, headers: responseHeaders });
    }
  }

  if (contentType.includes('text/event-stream')) {
    const sseText = await upstreamRes.text();
    const rewrittenSse = rewriteSsePayload(sseText, alias, trackedMethods);
    return new Response(rewrittenSse, {
      status: upstreamRes.status,
      headers: responseHeaders,
    });
  }

  return new Response(upstreamRes.body, {
    status: upstreamRes.status,
    headers: responseHeaders,
  });
}

/**
 * Live tool preview helper for the /admin dashboard.
 * Calls upstream `initialize` + `tools/list` and returns both raw and prefixed/filtered tools.
 */
export async function previewAliasTools(alias, env, { fetchImpl = fetch } = {}) {
  const authHeader = await resolveUpstreamAuthHeader(alias, env, { fetchImpl });
  const baseHeaders = {
    'Content-Type': 'application/json',
    Accept: 'application/json, text/event-stream',
    'User-Agent': 'mcp-passport/0.1.0',
    ...(authHeader ? { [authHeader.name]: authHeader.value } : {}),
  };

  let sessionId = null;
  try {
    const initRes = await fetchImpl(alias.upstreamUrl, {
      method: 'POST',
      headers: baseHeaders,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-11-25',
          capabilities: {},
          clientInfo: { name: 'mcp-passport-preview', version: '0.1.0' },
        },
      }),
    });
    sessionId = initRes.headers.get('mcp-session-id');
  } catch {
    // Some stateless MCP servers accept tools/list directly
  }

  const listRes = await fetchImpl(alias.upstreamUrl, {
    method: 'POST',
    headers: {
      ...baseHeaders,
      ...(sessionId ? { 'Mcp-Session-Id': sessionId } : {}),
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/list',
      params: {},
    }),
  });

  if (!listRes.ok) {
    throw new Error(`Upstream tools/list returned HTTP ${listRes.status}`);
  }

  const ct = (listRes.headers.get('content-type') || '').toLowerCase();
  const bodyText = await listRes.text();
  let json;
  if (ct.includes('text/event-stream')) {
    const dataLine = bodyText
      .split(/\r?\n/)
      .map(l => l.trim())
      .find(l => l.startsWith('data:') && l.includes('"tools"'));
    if (!dataLine) throw new Error('Upstream SSE response did not contain a tools list.');
    json = JSON.parse(dataLine.slice(5).trim());
  } else {
    json = JSON.parse(bodyText);
  }

  const rawTools = Array.isArray(json?.result?.tools) ? json.result.tools : [];
  return rawTools.map(tool => {
    const decision = evaluateToolPolicy(tool, alias.policy);
    const prefixed = prefixTool(tool, alias);
    return {
      rawName: tool.name,
      prefixedName: prefixed.name,
      ...(prefixed.title ? { title: prefixed.title } : {}),
      description: prefixed.description || '',
      allowed: decision.allowed,
      reason: decision.reason || null,
      readOnly: isToolReadOnly(tool),
    };
  });
}
