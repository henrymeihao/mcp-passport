import readline from 'node:readline';
import { isIP } from 'node:net';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { analyzeToolFootprint, runOAuthDoctor } from './doctor.js';
import { PROVIDER_PRESETS } from './providers.js';
import { evaluateToolPolicy, prefixTool } from './mcp-proxy.js';
import { buildAliasCatalogEntries, compareDisclosureFootprint } from './progressive.js';

const SERVER_INFO = {
  name: 'mcp-passport',
  version: '0.2.0',
};

const SERVER_INSTRUCTIONS =
  'MCP Passport diagnostic and policy toolkit. Use diagnose_remote_mcp_oauth to audit any public HTTPS remote MCP server for RFC 9728, RFC 8414, PKCE S256, DCR/CIMD, trailing-slash, CORS, and Context Tax compliance; list_oauth_provider_presets to inspect built-in static OAuth bridge presets; evaluate_alias_tool_policy to simulate fail-closed Read-Only guardrails and per-alias tool prefixing; and audit_mcp_tool_footprint to estimate tool schema token cost and Progressive Disclosure savings.';

export const TOOLS = [
  {
    name: 'diagnose_remote_mcp_oauth',
    title: 'Diagnose Remote MCP OAuth 2.1 Compliance',
    description:
      'Audit a public HTTPS remote MCP endpoint for OAuth 2.1 readiness, including 401 WWW-Authenticate resource_metadata challenge, RFC 9728 Protected Resource Metadata, trailing-slash tolerance, RFC 8414 / OIDC Authorization Server Metadata, PKCE S256, RFC 7591 DCR / CIMD support, refresh token support, and browser CORS preflight. Returns a JSON report with pass/warn/fail summary, per-check details, and actionable fixes. Only public HTTPS URLs are permitted (loopback and private network hosts are rejected).',
    inputSchema: {
      type: 'object',
      properties: {
        url: {
          type: 'string',
          description:
            'Full public HTTPS URL of the remote MCP endpoint to audit (for example, "https://mcp.slack.com/mcp").',
        },
        timeout_ms: {
          type: 'integer',
          minimum: 1000,
          maximum: 20000,
          default: 8000,
          description: 'Per-request network timeout in milliseconds (1000–20000, default 8000).',
        },
      },
      required: ['url'],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
  },
  {
    name: 'list_oauth_provider_presets',
    title: 'List Built-in OAuth Provider Presets',
    description:
      'List built-in MCP Passport upstream OAuth provider presets (Microsoft Entra ID, Slack OAuth v2, Google OAuth 2.0, GitHub OAuth, and Generic Static OAuth2) used to bridge non-DCR identity providers to standards-compliant MCP clients. Returns preset IDs, DCR/PKCE flags, default scopes, and bridging notes. Optionally filter to a single preset by provider_id.',
    inputSchema: {
      type: 'object',
      properties: {
        provider_id: {
          type: 'string',
          enum: Object.keys(PROVIDER_PRESETS),
          description: 'Optional preset identifier to return only one provider adapter.',
        },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: 'evaluate_alias_tool_policy',
    title: 'Evaluate Alias Tool Policy and Prefixing',
    description:
      'Simulate MCP Passport per-alias tool guardrails and prefix rewriting against a list of upstream MCP tool definitions. Evaluates deny_tools globs, allow_tools globs, and fail-closed read_only filtering (respecting MCP tool annotations and read/mutating verb classification), then applies tool_prefix and description_prefix to allowed tools. Returns per-tool allow/deny decisions, denial reasons, and rewritten tool metadata.',
    inputSchema: {
      type: 'object',
      properties: {
        tools: {
          type: 'array',
          minItems: 1,
          maxItems: 100,
          description: 'Upstream MCP tool objects to evaluate against the alias policy.',
          items: {
            type: 'object',
            properties: {
              name: {
                type: 'string',
                minLength: 1,
                description: 'Raw upstream tool name (for example, "notion_search" or "delete_page").',
              },
              title: {
                type: 'string',
                description: 'Optional upstream tool display title.',
              },
              description: {
                type: 'string',
                description: 'Optional upstream tool description.',
              },
              annotations: {
                type: 'object',
                description: 'Optional MCP tool annotations such as readOnlyHint or destructiveHint.',
                properties: {
                  title: { type: 'string' },
                  readOnlyHint: { type: 'boolean' },
                  destructiveHint: { type: 'boolean' },
                },
              },
            },
            required: ['name'],
          },
        },
        read_only: {
          type: 'boolean',
          default: false,
          description: 'When true, enforces fail-closed read-only filtering so mutating or ambiguous tools are blocked.',
        },
        allow_tools: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional glob patterns; if non-empty, only matching tool names are allowed.',
        },
        deny_tools: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional glob patterns for tool names that must always be blocked.',
        },
        tool_prefix: {
          type: 'string',
          description: 'Optional prefix prepended to allowed tool names (for example, "work_").',
        },
        description_prefix: {
          type: 'string',
          description: 'Optional human-readable label prepended to tool descriptions and titles (for example, "[Work Notion]").',
        },
      },
      required: ['tools'],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: 'audit_mcp_tool_footprint',
    title: 'Audit MCP Tool Schema Context Tax & Progressive Disclosure Savings',
    description:
      'Measure upfront Context Tax (tool count, UTF-8 schema bytes, instructions bytes, estimated tokens, readOnlyHint annotations coverage, and top heaviest tools) for a list of MCP tool definitions, and calculate estimated token savings when wrapped behind MCP Passport Progressive Disclosure mode (pinned tools + discover_tools / invoke_tool).',
    inputSchema: {
      type: 'object',
      properties: {
        tools: {
          type: 'array',
          minItems: 1,
          maxItems: 200,
          description: 'MCP tool definitions to measure.',
          items: {
            type: 'object',
            properties: {
              name: { type: 'string', minLength: 1 },
              title: { type: 'string' },
              description: { type: 'string' },
              inputSchema: { type: 'object' },
              annotations: { type: 'object' },
            },
            required: ['name'],
          },
        },
        instructions: {
          type: 'string',
          description: 'Optional MCP initialize instructions string to include in total token budget.',
        },
        pinned_tools: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional glob patterns for tools to keep pinned in Progressive Disclosure simulation.',
        },
      },
      required: ['tools'],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
];

function isPrivateOrLocalHostname(rawHostname) {
  const host = String(rawHostname || '').replace(/^\[|\]$/g, '').toLowerCase();
  if (!host) return true;
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal')
  ) {
    return true;
  }

  const ipVersion = isIP(host);
  if (ipVersion === 4) {
    const parts = host.split('.').map(Number);
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }
  if (ipVersion === 6) {
    if (host === '::' || host === '::1') return true;
    if (host.startsWith('fc') || host.startsWith('fd') || host.startsWith('fe80:')) return true;
    if (host.startsWith('::ffff:')) {
      return isPrivateOrLocalHostname(host.slice(7));
    }
    return false;
  }
  return false;
}

export async function callTool(name, args = {}, { fetchImpl = fetch } = {}) {
  if (name === 'diagnose_remote_mcp_oauth') {
    const rawUrl = typeof args.url === 'string' ? args.url.trim() : '';
    if (!rawUrl) {
      return {
        isError: true,
        content: [{ type: 'text', text: 'Parameter "url" is required and must be a public HTTPS URL.' }],
      };
    }
    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      return {
        isError: true,
        content: [{ type: 'text', text: 'Invalid URL format. Provide a full HTTPS URL such as https://mcp.slack.com/mcp.' }],
      };
    }
    if (parsed.protocol !== 'https:') {
      return {
        isError: true,
        content: [{ type: 'text', text: 'Only https:// URLs are permitted for remote MCP OAuth diagnosis.' }],
      };
    }
    if (isPrivateOrLocalHostname(parsed.hostname)) {
      return {
        isError: true,
        content: [{ type: 'text', text: 'Loopback, link-local, and private network hosts are not allowed.' }],
      };
    }
    const timeoutMs = Number.isInteger(args.timeout_ms)
      ? Math.max(1000, Math.min(20000, args.timeout_ms))
      : 8000;
    const report = await runOAuthDoctor(parsed.toString(), { fetchImpl, timeoutMs });
    return {
      content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
    };
  }

  if (name === 'list_oauth_provider_presets') {
    const providerId = typeof args.provider_id === 'string' ? args.provider_id.trim() : '';
    const entries = providerId
      ? PROVIDER_PRESETS[providerId]
        ? [PROVIDER_PRESETS[providerId]]
        : null
      : Object.values(PROVIDER_PRESETS);

    if (!entries) {
      return {
        isError: true,
        content: [
          {
            type: 'text',
            text: `Unknown provider_id "${providerId}". Valid values: ${Object.keys(PROVIDER_PRESETS).join(', ')}.`,
          },
        ],
      };
    }

    const presets = entries.map(p => ({
      id: p.id,
      name: p.name,
      dcrSupported: p.dcrSupported,
      supportsPkce: p.supportsPkce,
      defaultScopes: p.defaultScopes,
      note: p.note,
    }));
    return {
      content: [{ type: 'text', text: JSON.stringify({ presets }, null, 2) }],
    };
  }

  if (name === 'evaluate_alias_tool_policy') {
    if (!Array.isArray(args.tools) || args.tools.length === 0) {
      return {
        isError: true,
        content: [{ type: 'text', text: 'Parameter "tools" must be a non-empty array of tool definitions.' }],
      };
    }

    const policy = {
      readOnly: Boolean(args.read_only),
      allowTools: Array.isArray(args.allow_tools) ? args.allow_tools : [],
      denyTools: Array.isArray(args.deny_tools) ? args.deny_tools : [],
    };
    const alias = {
      toolPrefix: typeof args.tool_prefix === 'string' ? args.tool_prefix : '',
      descriptionPrefix: typeof args.description_prefix === 'string' ? args.description_prefix : '',
      policy,
    };

    const results = args.tools.map(tool => {
      const decision = evaluateToolPolicy(tool, policy);
      const prefixed = decision.allowed ? prefixTool(tool, alias) : null;
      return {
        rawName: tool?.name || '',
        allowed: decision.allowed,
        reason: decision.reason || null,
        rewritten: prefixed
          ? {
              name: prefixed.name,
              ...(prefixed.title ? { title: prefixed.title } : {}),
              ...(prefixed.description ? { description: prefixed.description } : {}),
            }
          : null,
      };
    });

    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify(
            {
              summary: {
                total: results.length,
                allowed: results.filter(r => r.allowed).length,
                blocked: results.filter(r => !r.allowed).length,
              },
              results,
            },
            null,
            2
          ),
        },
      ],
    };
  }

  if (name === 'audit_mcp_tool_footprint') {
    if (!Array.isArray(args.tools) || args.tools.length === 0) {
      return {
        isError: true,
        content: [{ type: 'text', text: 'Parameter "tools" must be a non-empty array of tool definitions.' }],
      };
    }
    const instructions = typeof args.instructions === 'string' ? args.instructions : '';
    const pinnedTools = Array.isArray(args.pinned_tools) ? args.pinned_tools : [];
    const footprint = analyzeToolFootprint(args.tools, { instructions });
    const entries = buildAliasCatalogEntries(args.tools, {
      slug: 'audit',
      label: 'Audited Server',
      toolPrefix: '',
      descriptionPrefix: '',
      policy: {},
    });
    const progressiveComparison = compareDisclosureFootprint(entries, {
      prefix: '',
      scopeLabel: 'this server',
      pinnedTools,
    });
    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify(
            {
              footprint,
              progressiveSavings: {
                fullTokens: progressiveComparison.full.estimatedTokens,
                progressiveTokens: progressiveComparison.progressive.estimatedTokens,
                savedTokens: progressiveComparison.savedTokens,
                reductionPct: progressiveComparison.reductionPct,
              },
            },
            null,
            2
          ),
        },
      ],
    };
  }

  return {
    isError: true,
    content: [{ type: 'text', text: `Unknown tool: ${name}` }],
  };
}

export async function handleJsonRpcMessage(msg, { fetchImpl = fetch } = {}) {
  if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0') {
    return {
      jsonrpc: '2.0',
      id: msg?.id ?? null,
      error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request' },
    };
  }

  // Notifications have no id and expect no response
  if (msg.id === undefined) {
    return null;
  }

  const { id, method, params = {} } = msg;

  switch (method) {
    case 'initialize': {
      const protocolVersion =
        typeof params?.protocolVersion === 'string' && params.protocolVersion
          ? params.protocolVersion
          : '2025-11-25';
      return {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion,
          capabilities: {
            tools: { listChanged: false },
          },
          serverInfo: SERVER_INFO,
          instructions: SERVER_INSTRUCTIONS,
        },
      };
    }

    case 'ping':
      return { jsonrpc: '2.0', id, result: {} };

    case 'tools/list':
      return { jsonrpc: '2.0', id, result: { tools: TOOLS } };

    case 'tools/call': {
      const toolName = params?.name;
      if (typeof toolName !== 'string' || !toolName) {
        return {
          jsonrpc: '2.0',
          id,
          error: { code: -32602, message: 'Missing required parameter: name' },
        };
      }
      try {
        const result = await callTool(toolName, params?.arguments || {}, { fetchImpl });
        return { jsonrpc: '2.0', id, result };
      } catch (err) {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            isError: true,
            content: [{ type: 'text', text: err?.message || 'Tool execution failed.' }],
          },
        };
      }
    }

    case 'resources/list':
      return { jsonrpc: '2.0', id, result: { resources: [] } };

    case 'prompts/list':
      return { jsonrpc: '2.0', id, result: { prompts: [] } };

    default:
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `Method not found: ${method}` },
      };
  }
}

export function startStdioServer() {
  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  });

  rl.on('line', async line => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      process.stdout.write(
        `${JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: 'Parse error' },
        })}\n`
      );
      return;
    }

    try {
      const response = await handleJsonRpcMessage(parsed);
      if (response) {
        process.stdout.write(`${JSON.stringify(response)}\n`);
      }
    } catch (err) {
      if (parsed?.id !== undefined) {
        process.stdout.write(
          `${JSON.stringify({
            jsonrpc: '2.0',
            id: parsed.id,
            error: { code: -32603, message: err?.message || 'Internal error' },
          })}\n`
        );
      }
    }
  });

  const shutdown = () => {
    rl.close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

const isEntrypoint =
  Boolean(process.argv[1]) && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isEntrypoint) {
  startStdioServer();
}
