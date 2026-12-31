import {
  evaluateToolPolicy,
  isToolReadOnly,
  matchesPatternList,
  prefixPrompt,
  prefixTool,
  stripToolPrefix,
} from './policy.js';
import {
  analyzeToolFootprint,
  buildAliasCatalogEntries,
  buildProgressiveToolList,
  compareDisclosureFootprint,
  disambiguateBundleEntries,
  getMetaToolNames,
  isProgressiveAlias,
  resolveCatalogEntry,
  searchCatalogEntries,
} from './progressive.js';
import { resolveUpstreamAuthHeader, UpstreamAuthError } from './upstream-oauth.js';
import { getAlias } from './vault.js';

export {
  evaluateToolPolicy,
  isToolReadOnly,
  matchesPatternList,
  prefixPrompt,
  prefixTool,
  stripToolPrefix,
};

const TOOL_CATALOG_CACHE = new Map(); // key -> { rawTools, expiresAt }
const TOOL_CATALOG_TTL_MS = 30000;

export function clearToolCatalogCache() {
  TOOL_CATALOG_CACHE.clear();
}

function catalogCacheKey(alias) {
  return `${alias.slug}:${alias.updatedAt || ''}:${alias.upstreamUrl || ''}`;
}

function getCachedRawTools(alias) {
  const entry = TOOL_CATALOG_CACHE.get(catalogCacheKey(alias));
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) {
    TOOL_CATALOG_CACHE.delete(catalogCacheKey(alias));
    return null;
  }
  return entry.rawTools;
}

function setCachedRawTools(alias, rawTools) {
  if (!alias?.slug || !Array.isArray(rawTools)) return;
  if (TOOL_CATALOG_CACHE.size > 100) {
    const oldestKey = TOOL_CATALOG_CACHE.keys().next().value;
    if (oldestKey) TOOL_CATALOG_CACHE.delete(oldestKey);
  }
  TOOL_CATALOG_CACHE.set(catalogCacheKey(alias), {
    rawTools,
    expiresAt: Date.now() + TOOL_CATALOG_TTL_MS,
  });
}

function parseJsonOrSseRpc(bodyText, contentType, rpcId = null) {
  const ct = String(contentType || '').toLowerCase();
  if (ct.includes('text/event-stream')) {
    const messages = [];
    for (const rawLine of bodyText.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line.startsWith('data:')) continue;
      const data = line.slice(5).trim();
      if (!data.startsWith('{') && !data.startsWith('[')) continue;
      try {
        const parsed = JSON.parse(data);
        if (Array.isArray(parsed)) messages.push(...parsed);
        else messages.push(parsed);
      } catch {
        // skip non-JSON SSE frames
      }
    }
    if (rpcId !== null && rpcId !== undefined) {
      const exact = messages.find(m => m && m.id === rpcId);
      if (exact) return exact;
    }
    return messages.find(m => m && (m.result !== undefined || m.error !== undefined)) || null;
  }
  if (!bodyText.trim()) return null;
  const parsed = JSON.parse(bodyText);
  if (Array.isArray(parsed)) {
    if (rpcId !== null && rpcId !== undefined) {
      return parsed.find(m => m && m.id === rpcId) || parsed[0] || null;
    }
    return parsed[0] || null;
  }
  return parsed;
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
 * Rewrites an upstream JSON-RPC response object (or batch), prefixing tools & prompts,
 * applying read-only / allow / deny filtering on `tools/list`, and optionally collapsing
 * `tools/list` into progressive disclosure mode (pinned tools + discover_tools + invoke_tool).
 */
export function rewriteIncomingJsonRpc(payload, alias, trackedMethods = new Map()) {
  const transformOne = msg => {
    if (!msg || typeof msg !== 'object' || !msg.result || typeof msg.result !== 'object') {
      return msg;
    }
    const reqMethod = msg.id !== undefined ? trackedMethods.get(String(msg.id)) : null;

    if (Array.isArray(msg.result.tools) && (!reqMethod || reqMethod === 'tools/list')) {
      const rawTools = msg.result.tools;
      if (isProgressiveAlias(alias)) {
        setCachedRawTools(alias, rawTools);
        const entries = buildAliasCatalogEntries(rawTools, alias);
        const progressiveTools = buildProgressiveToolList(entries, {
          prefix: alias.toolPrefix || '',
          descriptionPrefix: alias.descriptionPrefix || '',
          scopeLabel: alias.label || alias.slug,
          pinnedTools: alias.disclosure?.pinnedTools || [],
          allReadOnly: Boolean(alias.policy?.readOnly),
        });
        const nextResult = { ...msg.result, tools: progressiveTools };
        // Progressive discovery handles full catalog pagination via discover_tools
        delete nextResult.nextCursor;
        return { ...msg, result: nextResult };
      }

      const filteredTools = rawTools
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

export function jsonRpcError(id, code, message, extraHeaders = {}) {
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
        'X-Content-Type-Options': 'nosniff',
        ...extraHeaders,
      },
    }
  );
}

export function jsonRpcResult(id, result, extraHeaders = {}) {
  return Response.json(
    {
      jsonrpc: '2.0',
      id,
      result,
    },
    {
      status: 200,
      headers: {
        'Content-Type': 'application/json',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        ...extraHeaders,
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
  headers.set('user-agent', 'mcp-passport/0.2.0');
  if (authHeader) {
    headers.set(authHeader.name, authHeader.value);
  }
  return headers;
}

function buildDownstreamHeaders(upstreamResponse, aliasSlug, headerName = 'X-MCP-Passport-Alias') {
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
  headers.set(headerName, aliasSlug);
  return headers;
}

/**
 * Executes a single upstream POST request with reactive single-flight silent 401 refresh.
 */
async function fetchUpstreamWithRefresh(alias, env, buildInit, { fetchImpl = fetch } = {}) {
  const authHeader = await resolveUpstreamAuthHeader(alias, env, { fetchImpl });
  let res = await fetchImpl(alias.upstreamUrl, buildInit(authHeader));

  if (
    res.status === 401 &&
    (alias.authMode === 'oauth_preset' || alias.authMode === 'upstream_mcp_oauth')
  ) {
    try {
      await res.body?.cancel?.();
    } catch {
      // ignore
    }
    const refreshedHeader = await resolveUpstreamAuthHeader(alias, env, {
      forceRefresh: true,
      failedAuthValue: authHeader?.value || null,
      fetchImpl,
    });
    res = await fetchImpl(alias.upstreamUrl, buildInit(refreshedHeader));
  }
  return res;
}

/**
 * Opens an upstream MCP session if needed and fetches all raw tools (supporting pagination & SSE).
 */
export async function fetchUpstreamTools(
  alias,
  env,
  { fetchImpl = fetch, mcpSessionId = null, useCache = true } = {}
) {
  if (useCache) {
    const cached = getCachedRawTools(alias);
    if (cached) return { rawTools: cached, instructions: '' };
  }

  let sessionId = mcpSessionId || null;
  let instructions = '';

  if (!sessionId) {
    try {
      const initRes = await fetchUpstreamWithRefresh(
        alias,
        env,
        authHeader => ({
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json, text/event-stream',
            'User-Agent': 'mcp-passport/0.2.0',
            ...(authHeader ? { [authHeader.name]: authHeader.value } : {}),
          },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: 'pp-init',
            method: 'initialize',
            params: {
              protocolVersion: '2025-11-25',
              capabilities: {},
              clientInfo: { name: 'mcp-passport', version: '0.2.0' },
            },
          }),
        }),
        { fetchImpl }
      );
      sessionId = initRes.headers.get('mcp-session-id') || null;
      const initText = await initRes.text().catch(() => '');
      const initRpc = initRes.ok
        ? parseJsonOrSseRpc(initText, initRes.headers.get('content-type'), 'pp-init')
        : null;
      if (typeof initRpc?.result?.instructions === 'string') {
        instructions = initRpc.result.instructions;
      }
    } catch {
      // Some stateless MCP servers accept tools/list directly
    }
  }

  const allTools = [];
  let cursor = undefined;
  for (let page = 0; page < 10; page++) {
    const rpcId = `pp-list-${page}`;
    const listRes = await fetchUpstreamWithRefresh(
      alias,
      env,
      authHeader => ({
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          'User-Agent': 'mcp-passport/0.2.0',
          ...(sessionId ? { 'Mcp-Session-Id': sessionId } : {}),
          ...(authHeader ? { [authHeader.name]: authHeader.value } : {}),
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: rpcId,
          method: 'tools/list',
          params: cursor ? { cursor } : {},
        }),
      }),
      { fetchImpl }
    );

    if (listRes.status === 401) {
      throw new UpstreamAuthError(
        `Upstream MCP server rejected credentials for alias "${alias.slug}" (HTTP 401). Reconnect this alias in /admin.`,
        401
      );
    }
    if (!listRes.ok) {
      throw new Error(`Upstream tools/list returned HTTP ${listRes.status} for alias "${alias.slug}".`);
    }

    const bodyText = await listRes.text();
    const rpc = parseJsonOrSseRpc(bodyText, listRes.headers.get('content-type'), rpcId);
    if (rpc?.error) {
      throw new Error(rpc.error.message || `Upstream tools/list failed for alias "${alias.slug}".`);
    }
    const pageTools = Array.isArray(rpc?.result?.tools) ? rpc.result.tools : [];
    allTools.push(...pageTools);
    const nextCursor = rpc?.result?.nextCursor;
    if (!nextCursor || typeof nextCursor !== 'string') break;
    cursor = nextCursor;
  }

  setCachedRawTools(alias, allTools);
  return { rawTools: allTools, instructions };
}

/**
 * Calls a specific raw tool on a single upstream alias (used by bundle hub & meta invoke_tool).
 */
async function callUpstreamToolDirect(alias, rawToolName, args, env, { fetchImpl = fetch, rpcId = 1 } = {}) {
  let sessionId = null;
  try {
    const initRes = await fetchUpstreamWithRefresh(
      alias,
      env,
      authHeader => ({
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          'User-Agent': 'mcp-passport/0.2.0',
          ...(authHeader ? { [authHeader.name]: authHeader.value } : {}),
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 'pp-call-init',
          method: 'initialize',
          params: {
            protocolVersion: '2025-11-25',
            capabilities: {},
            clientInfo: { name: 'mcp-passport', version: '0.2.0' },
          },
        }),
      }),
      { fetchImpl }
    );
    sessionId = initRes.headers.get('mcp-session-id') || null;
    await initRes.body?.cancel?.().catch?.(() => {});
  } catch {
    // Proceed for stateless upstreams
  }

  const callRes = await fetchUpstreamWithRefresh(
    alias,
    env,
    authHeader => ({
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        'User-Agent': 'mcp-passport/0.2.0',
        ...(sessionId ? { 'Mcp-Session-Id': sessionId } : {}),
        ...(authHeader ? { [authHeader.name]: authHeader.value } : {}),
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: rpcId,
        method: 'tools/call',
        params: {
          name: rawToolName,
          arguments: args && typeof args === 'object' && !Array.isArray(args) ? args : {},
        },
      }),
    }),
    { fetchImpl }
  );

  if (callRes.status === 401) {
    return {
      error: {
        code: -32002,
        message: `Upstream MCP server rejected credentials for alias "${alias.slug}" (HTTP 401). Reconnect this alias in /admin.`,
      },
    };
  }
  if (!callRes.ok) {
    return {
      error: {
        code: -32004,
        message: `Upstream MCP server returned HTTP ${callRes.status} for alias "${alias.slug}".`,
      },
    };
  }

  const bodyText = await callRes.text();
  const parsed = parseJsonOrSseRpc(bodyText, callRes.headers.get('content-type'), rpcId);
  if (!parsed) {
    return {
      error: {
        code: -32004,
        message: `Upstream MCP server returned an empty or unreadable JSON-RPC response for alias "${alias.slug}".`,
      },
    };
  }
  return parsed;
}

/**
 * Handles progressive meta-tool calls (`discover_tools` / `invoke_tool`) for a single alias.
 * Returns null if the message is not a progressive meta-tool call.
 */
async function maybeHandleAliasProgressiveCall(parsed, request, alias, env, { fetchImpl = fetch } = {}) {
  if (!isProgressiveAlias(alias) || !parsed || Array.isArray(parsed)) return null;
  if (parsed.method !== 'tools/call' || !parsed.params || typeof parsed.params.name !== 'string') {
    return null;
  }

  const metaNames = getMetaToolNames(alias.toolPrefix || '');
  const calledName = parsed.params.name;
  const rpcId = parsed.id ?? null;
  const aliasHeaders = { 'X-MCP-Passport-Alias': alias.slug };

  if (calledName === metaNames.discover) {
    let rawTools;
    try {
      const fetched = await fetchUpstreamTools(alias, env, {
        fetchImpl,
        mcpSessionId: request.headers.get('mcp-session-id'),
        useCache: true,
      });
      rawTools = fetched.rawTools;
    } catch (err) {
      const code = err instanceof UpstreamAuthError ? -32002 : -32004;
      return { response: jsonRpcError(rpcId, code, err.message, aliasHeaders) };
    }

    const entries = buildAliasCatalogEntries(rawTools, alias);
    const args = parsed.params.arguments && typeof parsed.params.arguments === 'object'
      ? parsed.params.arguments
      : {};
    const searchResult = searchCatalogEntries(entries, {
      query: args.query,
      toolNames: args.tool_names,
      detail: args.detail,
      limit: args.limit,
    });

    return {
      response: jsonRpcResult(
        rpcId,
        {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  alias: alias.slug,
                  invokeTool: metaNames.invoke,
                  ...searchResult,
                },
                null,
                2
              ),
            },
          ],
        },
        aliasHeaders
      ),
    };
  }

  if (calledName === metaNames.invoke) {
    const args = parsed.params.arguments && typeof parsed.params.arguments === 'object'
      ? parsed.params.arguments
      : {};
    const targetName = typeof args.name === 'string' ? args.name.trim() : '';
    const targetArgs = args.arguments && typeof args.arguments === 'object' && !Array.isArray(args.arguments)
      ? args.arguments
      : {};

    if (!targetName) {
      return {
        response: jsonRpcError(rpcId, -32602, 'Parameter "name" is required for invoke_tool.', aliasHeaders),
      };
    }
    if (targetName === metaNames.discover || targetName === metaNames.invoke) {
      return {
        response: jsonRpcError(rpcId, -32602, 'Recursive invocation of progressive meta-tools is not allowed.', aliasHeaders),
      };
    }

    // Fail-closed: verify target tool against live/cached upstream catalog + full policy (including annotations)
    let rawTools;
    try {
      const fetched = await fetchUpstreamTools(alias, env, {
        fetchImpl,
        mcpSessionId: request.headers.get('mcp-session-id'),
        useCache: true,
      });
      rawTools = fetched.rawTools;
    } catch (err) {
      const code = err instanceof UpstreamAuthError ? -32002 : -32004;
      return { response: jsonRpcError(rpcId, code, err.message, aliasHeaders) };
    }

    const entries = buildAliasCatalogEntries(rawTools, alias);
    const resolved = resolveCatalogEntry(entries, targetName);
    if (!resolved.ok) {
      // Distinguish explicit policy denial vs unknown tool for clarity (both remain fail-closed)
      const stripped = stripToolPrefix(targetName, alias);
      const rawCandidateName = stripped.ok ? stripped.rawName : targetName;
      const rawCandidate = rawTools.find(t => t?.name === rawCandidateName);
      if (rawCandidate) {
        const policyCheck = evaluateToolPolicy(rawCandidate, alias.policy);
        if (!policyCheck.allowed) {
          return { response: jsonRpcError(rpcId, -32003, policyCheck.reason, aliasHeaders) };
        }
      }
      return { response: jsonRpcError(rpcId, -32003, resolved.reason, aliasHeaders) };
    }

    // Double-check policy directly on the resolved rawTool before forwarding
    const finalDecision = evaluateToolPolicy(resolved.entry.rawTool, alias.policy);
    if (!finalDecision.allowed) {
      return { response: jsonRpcError(rpcId, -32003, finalDecision.reason, aliasHeaders) };
    }

    return {
      rewrittenRpc: {
        jsonrpc: '2.0',
        id: rpcId,
        method: 'tools/call',
        params: {
          name: resolved.entry.rawName,
          arguments: targetArgs,
        },
      },
    };
  }

  return null;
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

      // Progressive disclosure meta-tool interception (discover_tools / invoke_tool)
      const progressiveOutcome = await maybeHandleAliasProgressiveCall(parsed, request, alias, env, { fetchImpl });
      if (progressiveOutcome?.response) {
        return progressiveOutcome.response;
      }
      if (progressiveOutcome?.rewrittenRpc) {
        if (primaryRpcId !== null) trackedMethods.set(String(primaryRpcId), 'tools/call');
        outgoingBody = JSON.stringify(progressiveOutcome.rewrittenRpc);
      } else {
        const result = rewriteOutgoingJsonRpc(parsed, alias);
        if (result.blockedResponse) return result.blockedResponse;
        trackedMethods = result.trackedMethods;
        outgoingBody = JSON.stringify(result.body);
      }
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
 * Loads and aggregates policy-filtered tool catalogs across all enabled member aliases of a bundle.
 * Each member alias is queried using ONLY its own isolated upstream token and policy.
 */
export async function loadBundleCatalog(bundle, env, { fetchImpl = fetch, useCache = true } = {}) {
  const memberSlugs = Array.isArray(bundle.aliases) ? bundle.aliases : [];
  const resolvedAliases = await Promise.all(memberSlugs.map(slug => getAlias(env.VAULT_KV, slug)));

  const activeAliases = [];
  const warnings = [];
  const rawToolsByAlias = new Map();

  for (let i = 0; i < memberSlugs.length; i++) {
    const slug = memberSlugs[i];
    const alias = resolvedAliases[i];
    if (!alias) {
      warnings.push({ alias: slug, reason: `Member alias "${slug}" no longer exists.` });
      continue;
    }
    if (alias.enabled === false) {
      warnings.push({ alias: slug, reason: `Member alias "${slug}" is disabled.` });
      continue;
    }
    activeAliases.push(alias);
  }

  const fetchedResults = await Promise.all(
    activeAliases.map(async alias => {
      try {
        const { rawTools } = await fetchUpstreamTools(alias, env, { fetchImpl, useCache });
        rawToolsByAlias.set(alias.slug, rawTools);
        return {
          alias,
          entries: buildAliasCatalogEntries(rawTools, alias, { forceAliasPrefix: true }),
          error: null,
        };
      } catch (err) {
        return { alias, entries: [], error: err?.message || 'Failed to load upstream tools.' };
      }
    })
  );

  const combinedEntries = [];
  const aliasMap = new Map();
  const connectedSlugs = [];

  for (const item of fetchedResults) {
    aliasMap.set(item.alias.slug, item.alias);
    if (item.error) {
      warnings.push({ alias: item.alias.slug, reason: item.error });
    } else {
      connectedSlugs.push(item.alias.slug);
      combinedEntries.push(...item.entries);
    }
  }

  const entries = disambiguateBundleEntries(combinedEntries);
  const allReadOnly = activeAliases.length > 0 && activeAliases.every(a => Boolean(a.policy?.readOnly));

  return {
    entries,
    aliasMap,
    rawToolsByAlias,
    activeAliases,
    connectedSlugs,
    warnings,
    allReadOnly,
  };
}

/**
 * Handles an authenticated MCP Streamable-HTTP request targeting a multi-alias Bundle Hub (`/bundle/:slug/mcp`).
 */
export async function proxyBundleMcpRequest(request, bundle, env, { fetchImpl = fetch } = {}) {
  const bundleHeaders = { 'X-MCP-Passport-Bundle': bundle.slug };

  if (bundle.enabled === false) {
    return jsonRpcError(null, -32001, `Bundle "${bundle.slug}" is currently disabled in mcp-passport.`, bundleHeaders);
  }

  if (request.method === 'GET') {
    return new Response('Method Not Allowed', {
      status: 405,
      headers: {
        Allow: 'POST, OPTIONS',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        ...bundleHeaders,
      },
    });
  }

  if (request.method === 'DELETE') {
    return new Response(null, { status: 204, headers: { 'Cache-Control': 'no-store', ...bundleHeaders } });
  }

  if (request.method !== 'POST') {
    return new Response('Method Not Allowed', {
      status: 405,
      headers: { Allow: 'POST, OPTIONS', 'Cache-Control': 'no-store', ...bundleHeaders },
    });
  }

  const rawText = await request.text();
  if (!rawText.trim()) {
    return jsonRpcError(null, -32700, 'Empty JSON-RPC request body.', bundleHeaders);
  }

  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return jsonRpcError(null, -32700, 'Parse error: invalid JSON-RPC payload.', bundleHeaders);
  }

  const handleSingleMessage = async msg => {
    if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0') {
      return {
        jsonrpc: '2.0',
        id: msg?.id ?? null,
        error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request.' },
      };
    }

    // Notifications (no id) require no response payload
    if (msg.id === undefined) {
      return null;
    }

    const { id, method, params = {} } = msg;

    if (method === 'initialize') {
      const protocolVersion =
        typeof params?.protocolVersion === 'string' && params.protocolVersion
          ? params.protocolVersion
          : '2025-11-25';
      const aliasListText = (bundle.aliases || []).join(', ');
      const mode = bundle.disclosure?.mode === 'passthrough' ? 'passthrough' : 'progressive';
      const instructions =
        mode === 'progressive'
          ? `MCP Passport Unified Hub "${bundle.label}" aggregating aliases: [${aliasListText}]. ` +
            'Call discover_tools (with query or alias filter, then detail="schema" or tool_names) to load tool schemas on demand, and invoke_tool to execute them. Per-alias OAuth tokens and read-only/allow/deny guardrails are enforced fail-closed.'
          : `MCP Passport Unified Hub "${bundle.label}" aggregating aliases: [${aliasListText}]. Per-alias OAuth tokens and read-only/allow/deny guardrails are enforced fail-closed.`;

      return {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion,
          capabilities: {
            tools: { listChanged: false },
          },
          serverInfo: {
            name: `mcp-passport-bundle-${bundle.slug}`,
            version: '0.2.0',
          },
          instructions,
        },
      };
    }

    if (method === 'ping') {
      return { jsonrpc: '2.0', id, result: {} };
    }

    if (method === 'resources/list') {
      return { jsonrpc: '2.0', id, result: { resources: [] } };
    }

    if (method === 'prompts/list') {
      return { jsonrpc: '2.0', id, result: { prompts: [] } };
    }

    if (method === 'tools/list') {
      const catalog = await loadBundleCatalog(bundle, env, { fetchImpl, useCache: true });
      const mode = bundle.disclosure?.mode === 'passthrough' ? 'passthrough' : 'progressive';
      const tools =
        mode === 'progressive'
          ? buildProgressiveToolList(catalog.entries, {
              prefix: '',
              scopeLabel: `bundle "${bundle.label || bundle.slug}"`,
              pinnedTools: bundle.disclosure?.pinnedTools || [],
              includeAliasFilter: true,
              availableAliases: catalog.connectedSlugs,
              allReadOnly: catalog.allReadOnly,
            })
          : catalog.entries.map(e => e.exposedTool);

      return { jsonrpc: '2.0', id, result: { tools } };
    }

    if (method === 'tools/call') {
      const calledName = typeof params?.name === 'string' ? params.name.trim() : '';
      const callArgs = params?.arguments && typeof params.arguments === 'object' ? params.arguments : {};
      const metaNames = getMetaToolNames('');

      if (!calledName) {
        return { jsonrpc: '2.0', id, error: { code: -32602, message: 'Missing required parameter: name.' } };
      }

      const catalog = await loadBundleCatalog(bundle, env, { fetchImpl, useCache: true });

      if (calledName === metaNames.discover) {
        const searchResult = searchCatalogEntries(catalog.entries, {
          query: callArgs.query,
          alias: callArgs.alias,
          toolNames: callArgs.tool_names,
          detail: callArgs.detail,
          limit: callArgs.limit,
        });
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [
              {
                type: 'text',
                text: JSON.stringify(
                  {
                    bundle: bundle.slug,
                    aliases: catalog.connectedSlugs,
                    invokeTool: metaNames.invoke,
                    ...(catalog.warnings.length > 0 ? { warnings: catalog.warnings } : {}),
                    ...searchResult,
                  },
                  null,
                  2
                ),
              },
            ],
          },
        };
      }

      // Either `invoke_tool` or direct call to a pinned / passthrough tool
      let targetName = calledName;
      let targetArgs = callArgs;
      let aliasHint = '';

      if (calledName === metaNames.invoke) {
        targetName = typeof callArgs.name === 'string' ? callArgs.name.trim() : '';
        aliasHint = typeof callArgs.alias === 'string' ? callArgs.alias.trim() : '';
        targetArgs =
          callArgs.arguments && typeof callArgs.arguments === 'object' && !Array.isArray(callArgs.arguments)
            ? callArgs.arguments
            : {};
        if (!targetName) {
          return {
            jsonrpc: '2.0',
            id,
            error: { code: -32602, message: 'Parameter "name" is required for invoke_tool.' },
          };
        }
        if (targetName === metaNames.discover || targetName === metaNames.invoke) {
          return {
            jsonrpc: '2.0',
            id,
            error: { code: -32602, message: 'Recursive invocation of progressive meta-tools is not allowed.' },
          };
        }
      }

      const resolved = resolveCatalogEntry(catalog.entries, targetName, aliasHint);
      if (!resolved.ok) {
        // Check if target exists in any member's raw tools but was blocked by alias policy
        for (const [slug, rawTools] of catalog.rawToolsByAlias.entries()) {
          if (aliasHint && slug !== aliasHint) continue;
          const memberAlias = catalog.aliasMap.get(slug);
          const stripped = stripToolPrefix(targetName, memberAlias);
          const candidateName = stripped.ok ? stripped.rawName : targetName;
          const rawMatch = rawTools.find(t => t?.name === candidateName);
          if (rawMatch) {
            const policyCheck = evaluateToolPolicy(rawMatch, memberAlias.policy);
            if (!policyCheck.allowed) {
              return { jsonrpc: '2.0', id, error: { code: -32003, message: policyCheck.reason } };
            }
          }
        }
        return { jsonrpc: '2.0', id, error: { code: -32003, message: resolved.reason } };
      }

      const targetAlias = catalog.aliasMap.get(resolved.entry.aliasSlug);
      if (!targetAlias || targetAlias.enabled === false) {
        return {
          jsonrpc: '2.0',
          id,
          error: { code: -32001, message: `Member alias "${resolved.entry.aliasSlug}" is unavailable.` },
        };
      }

      // Final fail-closed policy verification directly on the member alias
      const finalCheck = evaluateToolPolicy(resolved.entry.rawTool, targetAlias.policy);
      if (!finalCheck.allowed) {
        return { jsonrpc: '2.0', id, error: { code: -32003, message: finalCheck.reason } };
      }

      const upstreamRpc = await callUpstreamToolDirect(
        targetAlias,
        resolved.entry.rawName,
        targetArgs,
        env,
        { fetchImpl, rpcId: id }
      );
      if (upstreamRpc.error) {
        return { jsonrpc: '2.0', id, error: upstreamRpc.error };
      }
      return { jsonrpc: '2.0', id, result: upstreamRpc.result };
    }

    return {
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    };
  };

  if (Array.isArray(parsed)) {
    const out = [];
    for (const msg of parsed) {
      const res = await handleSingleMessage(msg);
      if (res !== null) out.push(res);
    }
    if (out.length === 0) {
      return new Response(null, { status: 202, headers: { 'Cache-Control': 'no-store', ...bundleHeaders } });
    }
    return Response.json(out, {
      status: 200,
      headers: { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', ...bundleHeaders },
    });
  }

  const singleRes = await handleSingleMessage(parsed);
  if (singleRes === null) {
    return new Response(null, { status: 202, headers: { 'Cache-Control': 'no-store', ...bundleHeaders } });
  }
  return Response.json(singleRes, {
    status: 200,
    headers: { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', ...bundleHeaders },
  });
}

/**
 * Live tool preview helper for the /admin dashboard.
 * Calls upstream `initialize` + `tools/list` and returns both raw and prefixed/filtered tools.
 */
export async function previewAliasTools(alias, env, { fetchImpl = fetch } = {}) {
  const { rawTools } = await fetchUpstreamTools(alias, env, { fetchImpl, useCache: false });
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

/**
 * Extended preview returning tools + Context Tax footprint & progressive disclosure savings estimate.
 */
export async function previewAliasToolsWithFootprint(alias, env, { fetchImpl = fetch } = {}) {
  const { rawTools, instructions } = await fetchUpstreamTools(alias, env, { fetchImpl, useCache: false });
  const tools = rawTools.map(tool => {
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
  const allowedEntries = buildAliasCatalogEntries(rawTools, alias);
  const disclosureComparison = compareDisclosureFootprint(allowedEntries, {
    prefix: alias.toolPrefix || '',
    descriptionPrefix: alias.descriptionPrefix || '',
    scopeLabel: alias.label || alias.slug,
    pinnedTools: alias.disclosure?.pinnedTools || [],
    allReadOnly: Boolean(alias.policy?.readOnly),
  });
  const upstreamFootprint = analyzeToolFootprint(rawTools, { instructions });
  return {
    tools,
    disclosureMode: alias.disclosure?.mode === 'progressive' ? 'progressive' : 'passthrough',
    upstreamFootprint,
    disclosureComparison,
  };
}

/**
 * Live tool preview helper for a Bundle Hub in /admin.
 */
export async function previewBundleTools(bundle, env, { fetchImpl = fetch } = {}) {
  const catalog = await loadBundleCatalog(bundle, env, { fetchImpl, useCache: false });
  const disclosureComparison = compareDisclosureFootprint(catalog.entries, {
    prefix: '',
    scopeLabel: `bundle "${bundle.label || bundle.slug}"`,
    pinnedTools: bundle.disclosure?.pinnedTools || [],
    includeAliasFilter: true,
    availableAliases: catalog.connectedSlugs,
    allReadOnly: catalog.allReadOnly,
  });
  return {
    bundle: bundle.slug,
    disclosureMode: bundle.disclosure?.mode === 'passthrough' ? 'passthrough' : 'progressive',
    connectedAliases: catalog.connectedSlugs,
    warnings: catalog.warnings,
    tools: catalog.entries.map(e => ({
      alias: e.aliasSlug,
      rawName: e.rawName,
      exposedName: e.exposedName,
      title: e.title,
      description: e.description,
      readOnly: e.readOnly,
    })),
    disclosureComparison,
  };
}
