import {
  evaluateToolPolicy,
  isToolReadOnly,
  matchesPatternList,
  prefixTool,
} from './policy.js';

export const VALID_DISCLOSURE_MODES = new Set(['passthrough', 'progressive']);

const META_DISCOVER_BASE = 'discover_tools';
const META_INVOKE_BASE = 'invoke_tool';

const encoder = new TextEncoder();

export function utf8ByteLength(text) {
  return encoder.encode(String(text ?? '')).byteLength;
}

export function estimateTokensFromBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return 0;
  return Math.ceil(bytes / 4);
}

/**
 * Computes Context Tax / Tool Footprint metrics for a list of MCP tools
 * and optional server instructions.
 */
export function analyzeToolFootprint(tools, { instructions = '' } = {}) {
  const list = Array.isArray(tools) ? tools : [];
  const toolMetrics = list.map(tool => {
    const bytes = utf8ByteLength(JSON.stringify(tool));
    const ann = tool?.annotations && typeof tool.annotations === 'object' ? tool.annotations : null;
    const hasReadOnlyHint = typeof ann?.readOnlyHint === 'boolean';
    const hasDestructiveHint = typeof ann?.destructiveHint === 'boolean';
    const hasAnyAnnotation = Boolean(ann && Object.keys(ann).length > 0);
    return {
      name: String(tool?.name || ''),
      bytes,
      estimatedTokens: estimateTokensFromBytes(bytes),
      hasReadOnlyHint,
      hasDestructiveHint,
      hasAnyAnnotation,
      readOnly: isToolReadOnly(tool),
    };
  });

  const schemaBytes = utf8ByteLength(JSON.stringify(list));
  const instructionsBytes = utf8ByteLength(instructions || '');
  const totalBytes = schemaBytes + instructionsBytes;
  const estimatedSchemaTokens = estimateTokensFromBytes(schemaBytes);
  const estimatedInstructionsTokens = estimateTokensFromBytes(instructionsBytes);
  const estimatedTokens = estimateTokensFromBytes(totalBytes);

  const annotatedCount = toolMetrics.filter(t => t.hasAnyAnnotation).length;
  const readOnlyHintCount = toolMetrics.filter(t => t.hasReadOnlyHint).length;
  const missingReadOnlyHintCount = list.length - readOnlyHintCount;
  const annotationsCoverage = list.length > 0 ? Number((readOnlyHintCount / list.length).toFixed(3)) : 1;

  const heaviestTools = [...toolMetrics]
    .sort((a, b) => b.bytes - a.bytes)
    .slice(0, 5)
    .map(({ name, bytes, estimatedTokens: tokens }) => ({
      name,
      bytes,
      estimatedTokens: tokens,
    }));

  const lowerNames = list.map(t => String(t?.name || '').toLowerCase());
  const hasDiscoverMeta = lowerNames.some(
    n => n.includes('discover_tools') || n.includes('search_tools') || n.includes('list_tools')
  );
  const hasInvokeMeta = lowerNames.some(
    n => n.includes('invoke_tool') || n.includes('call_tool') || n.includes('execute_tool')
  );
  const progressiveDisclosureDetected = list.length <= 8 && hasDiscoverMeta && hasInvokeMeta;

  let grade = 'lean';
  if (estimatedTokens > 10000 || list.length > 35) {
    grade = 'heavy';
  } else if (estimatedTokens > 4000 || list.length > 15) {
    grade = 'moderate';
  }

  return {
    toolCount: list.length,
    schemaBytes,
    instructionsBytes,
    totalBytes,
    estimatedSchemaTokens,
    estimatedInstructionsTokens,
    estimatedTokens,
    annotatedCount,
    readOnlyHintCount,
    missingReadOnlyHintCount,
    annotationsCoverage,
    progressiveDisclosureDetected,
    grade,
    heaviestTools,
  };
}

export function getMetaToolNames(prefix = '') {
  const cleanPrefix = typeof prefix === 'string' ? prefix : '';
  return {
    discover: `${cleanPrefix}${META_DISCOVER_BASE}`,
    invoke: `${cleanPrefix}${META_INVOKE_BASE}`,
  };
}

export function isProgressiveAlias(alias) {
  return alias?.disclosure?.mode === 'progressive';
}

export function isToolPinned(entry, pinnedPatterns = []) {
  if (!Array.isArray(pinnedPatterns) || pinnedPatterns.length === 0) return false;
  return (
    matchesPatternList(entry.exposedName, pinnedPatterns) ||
    matchesPatternList(entry.rawName, pinnedPatterns)
  );
}

/**
 * Extracts concise parameter metadata from a JSON Schema object for lightweight discovery summaries.
 */
export function summarizeInputSchema(inputSchema) {
  if (!inputSchema || typeof inputSchema !== 'object') {
    return { requiredParams: [], optionalParams: [] };
  }
  const props = inputSchema.properties && typeof inputSchema.properties === 'object'
    ? Object.keys(inputSchema.properties)
    : [];
  const requiredSet = new Set(Array.isArray(inputSchema.required) ? inputSchema.required : []);
  const requiredParams = props.filter(p => requiredSet.has(p));
  const optionalParams = props.filter(p => !requiredSet.has(p));
  return { requiredParams, optionalParams };
}

function truncateText(text, maxLen = 180) {
  const clean = String(text ?? '').replace(/\s+/g, ' ').trim();
  if (clean.length <= maxLen) return clean;
  return `${clean.slice(0, maxLen - 1)}…`;
}

/**
 * Normalizes an alias's upstream tools into policy-filtered, prefixed catalog entries.
 * Denied tools are stripped here so discovery and execution remain fail-closed.
 */
export function buildAliasCatalogEntries(rawTools, alias, { forceAliasPrefix = false } = {}) {
  const list = Array.isArray(rawTools) ? rawTools : [];
  const effectiveAlias = forceAliasPrefix && !alias.toolPrefix
    ? { ...alias, toolPrefix: `${alias.slug.replace(/-/g, '_')}_` }
    : alias;

  const entries = [];
  for (const rawTool of list) {
    if (!rawTool || typeof rawTool !== 'object' || typeof rawTool.name !== 'string' || !rawTool.name) {
      continue;
    }
    const decision = evaluateToolPolicy(rawTool, alias.policy);
    if (!decision.allowed) continue;

    const exposedTool = prefixTool(rawTool, effectiveAlias);
    const paramSummary = summarizeInputSchema(exposedTool.inputSchema);
    entries.push({
      aliasSlug: alias.slug,
      aliasLabel: alias.label || alias.slug,
      rawName: rawTool.name,
      exposedName: exposedTool.name,
      title: exposedTool.title || exposedTool.annotations?.title || '',
      description: exposedTool.description || '',
      readOnly: isToolReadOnly(rawTool),
      requiredParams: paramSummary.requiredParams,
      optionalParams: paramSummary.optionalParams,
      rawTool,
      exposedTool,
    });
  }
  return entries;
}

/**
 * Deduplicates exposed tool names across multiple aliases in a bundle.
 * If two aliases collide (e.g. both configured toolPrefix=NONE), disambiguates with `<slug>__`.
 */
export function disambiguateBundleEntries(entries) {
  const counts = new Map();
  for (const entry of entries) {
    counts.set(entry.exposedName, (counts.get(entry.exposedName) || 0) + 1);
  }
  return entries.map(entry => {
    if ((counts.get(entry.exposedName) || 0) <= 1) return entry;
    const nextName = `${entry.aliasSlug.replace(/-/g, '_')}__${entry.exposedName}`;
    return {
      ...entry,
      exposedName: nextName,
      exposedTool: {
        ...entry.exposedTool,
        name: nextName,
      },
    };
  });
}

function tokenizeQuery(query) {
  return String(query ?? '')
    .toLowerCase()
    .split(/[\s,;/|]+/)
    .map(t => t.trim())
    .filter(Boolean);
}

/**
 * Scores and filters catalog entries for `discover_tools`.
 */
export function searchCatalogEntries(
  entries,
  { query = '', alias = '', toolNames = [], detail = 'summary', limit } = {}
) {
  const aliasFilter = String(alias || '').trim().toLowerCase();
  const explicitNames = Array.isArray(toolNames)
    ? toolNames.map(n => String(n || '').trim()).filter(Boolean)
    : [];
  const requestedDetail = detail === 'schema' || explicitNames.length > 0 ? 'schema' : 'summary';
  const defaultLimit = requestedDetail === 'schema' ? 5 : 25;
  const maxLimit = requestedDetail === 'schema' ? 20 : 60;
  const boundedLimit = Number.isInteger(limit)
    ? Math.max(1, Math.min(maxLimit, limit))
    : defaultLimit;

  let pool = aliasFilter
    ? entries.filter(e => e.aliasSlug.toLowerCase() === aliasFilter)
    : entries;

  if (explicitNames.length > 0) {
    const wanted = new Set(explicitNames);
    const matched = pool.filter(e => wanted.has(e.exposedName) || wanted.has(e.rawName));
    const sliced = matched.slice(0, boundedLimit);
    return {
      detail: 'schema',
      totalAvailable: pool.length,
      totalMatches: matched.length,
      returned: sliced.length,
      tools: sliced.map(formatCatalogItemSchema),
    };
  }

  const terms = tokenizeQuery(query);
  let ranked;
  if (terms.length === 0) {
    ranked = pool.map(entry => ({ entry, score: 1 }));
  } else {
    ranked = [];
    for (const entry of pool) {
      const nameL = entry.exposedName.toLowerCase();
      const rawL = entry.rawName.toLowerCase();
      const titleL = entry.title.toLowerCase();
      const descL = entry.description.toLowerCase();
      const aliasL = `${entry.aliasSlug} ${entry.aliasLabel}`.toLowerCase();
      const paramsL = [...entry.requiredParams, ...entry.optionalParams].join(' ').toLowerCase();

      let score = 0;
      let matchedTerms = 0;
      for (const term of terms) {
        let termScore = 0;
        if (nameL === term || rawL === term) termScore += 30;
        else if (nameL.includes(term) || rawL.includes(term)) termScore += 14;
        if (titleL.includes(term)) termScore += 10;
        if (aliasL.includes(term)) termScore += 8;
        if (descL.includes(term)) termScore += 5;
        if (paramsL.includes(term)) termScore += 3;
        if (termScore > 0) {
          matchedTerms++;
          score += termScore;
        }
      }
      if (matchedTerms > 0) {
        // Bonus when all query terms match
        if (matchedTerms === terms.length) score += 15;
        ranked.push({ entry, score });
      }
    }
    ranked.sort((a, b) => b.score - a.score || a.entry.exposedName.localeCompare(b.entry.exposedName));
  }

  const sliced = ranked.slice(0, boundedLimit).map(r => r.entry);
  return {
    detail: requestedDetail,
    totalAvailable: pool.length,
    totalMatches: ranked.length,
    returned: sliced.length,
    tools: sliced.map(requestedDetail === 'schema' ? formatCatalogItemSchema : formatCatalogItemSummary),
  };
}

function formatCatalogItemSummary(entry) {
  return {
    name: entry.exposedName,
    alias: entry.aliasSlug,
    ...(entry.title ? { title: entry.title } : {}),
    description: truncateText(entry.description, 180),
    readOnly: entry.readOnly,
    requiredParams: entry.requiredParams,
    ...(entry.optionalParams.length > 0 ? { optionalParams: entry.optionalParams.slice(0, 12) } : {}),
  };
}

function formatCatalogItemSchema(entry) {
  return {
    name: entry.exposedName,
    alias: entry.aliasSlug,
    ...(entry.title ? { title: entry.title } : {}),
    description: entry.description,
    readOnly: entry.readOnly,
    inputSchema: entry.exposedTool.inputSchema || { type: 'object', properties: {} },
    ...(entry.exposedTool.annotations ? { annotations: entry.exposedTool.annotations } : {}),
  };
}

/**
 * Resolves a tool requested via `invoke_tool` (or direct `tools/call`) against a catalog.
 */
export function resolveCatalogEntry(entries, requestedName, aliasHint = '') {
  const name = String(requestedName || '').trim();
  if (!name) return { ok: false, code: -32602, reason: 'Missing required parameter: name.' };

  const pool = aliasHint
    ? entries.filter(e => e.aliasSlug.toLowerCase() === String(aliasHint).trim().toLowerCase())
    : entries;

  const exactExposed = pool.filter(e => e.exposedName === name);
  if (exactExposed.length === 1) return { ok: true, entry: exactExposed[0] };

  const exactRaw = pool.filter(e => e.rawName === name);
  if (exactRaw.length === 1) return { ok: true, entry: exactRaw[0] };
  if (exactRaw.length > 1) {
    return {
      ok: false,
      code: -32602,
      reason: `Ambiguous tool name "${name}" matches multiple aliases (${exactRaw.map(e => e.exposedName).join(', ')}). Use the full prefixed tool name or pass the "alias" parameter.`,
    };
  }

  return { ok: false, code: -32602, reason: `Tool "${name}" was not found or is blocked by policy.` };
}

/**
 * Constructs the progressive disclosure tool list: pinned tools + `discover_tools` + `invoke_tool`.
 */
export function buildProgressiveToolList(
  entries,
  {
    prefix = '',
    descriptionPrefix = '',
    scopeLabel = 'this gateway',
    pinnedTools = [],
    includeAliasFilter = false,
    availableAliases = [],
    allReadOnly = false,
  } = {}
) {
  const metaNames = getMetaToolNames(prefix);
  const pinnedEntries = entries.filter(e => isToolPinned(e, pinnedTools));
  const pinnedNames = new Set(pinnedEntries.map(e => e.exposedName));
  const deferredEntries = entries.filter(e => !pinnedNames.has(e.exposedName));

  const aliasHintText =
    includeAliasFilter && availableAliases.length > 0
      ? ` Connected aliases: ${availableAliases.join(', ')}.`
      : '';

  const descLead = descriptionPrefix ? `${descriptionPrefix.trim()} ` : '';
  const discoverTool = {
    name: metaNames.discover,
    title: `${descLead}Discover Tools`.trim(),
    description:
      `${descLead}Search and inspect ${entries.length} available tool(s) in ${scopeLabel} ` +
      `(${deferredEntries.length} deferred, ${pinnedEntries.length} pinned).${aliasHintText} ` +
      `Call with a keyword query for compact summaries, or pass tool_names / detail="schema" to load full JSON parameter schemas before calling ${metaNames.invoke}.`,
    inputSchema: {
      type: 'object',
      properties: {
        query: {
          type: 'string',
          description: 'Optional keywords to search tool names, descriptions, or parameters. Omit to list all available tools.',
        },
        ...(includeAliasFilter
          ? {
              alias: {
                type: 'string',
                description: `Optional alias slug filter${availableAliases.length ? ` (${availableAliases.join(', ')})` : ''}.`,
              },
            }
          : {}),
        tool_names: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional exact tool name(s) to fetch full inputSchema definitions directly.',
        },
        detail: {
          type: 'string',
          enum: ['summary', 'schema'],
          default: 'summary',
          description: 'Use "summary" (default) for compact discovery or "schema" to return full inputSchema definitions.',
        },
        limit: {
          type: 'integer',
          minimum: 1,
          maximum: 60,
          description: 'Maximum number of tools to return.',
        },
      },
      additionalProperties: false,
    },
    annotations: {
      title: `${descLead}Discover Tools`.trim(),
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
    },
  };

  const invokeTool = {
    name: metaNames.invoke,
    title: `${descLead}Invoke Tool`.trim(),
    description:
      `${descLead}Execute a tool discovered via ${metaNames.discover} in ${scopeLabel}. ` +
      `Pass the exact tool name and its JSON arguments object. Alias read-only and allow/deny guardrails are enforced fail-closed.`,
    inputSchema: {
      type: 'object',
      properties: {
        name: {
          type: 'string',
          description: `Exact tool name returned by ${metaNames.discover}.`,
        },
        ...(includeAliasFilter
          ? {
              alias: {
                type: 'string',
                description: 'Optional alias slug to disambiguate when needed.',
              },
            }
          : {}),
        arguments: {
          type: 'object',
          description: 'JSON object matching the target tool inputSchema.',
        },
      },
      required: ['name'],
      additionalProperties: false,
    },
    annotations: {
      title: `${descLead}Invoke Tool`.trim(),
      readOnlyHint: allReadOnly,
      destructiveHint: false,
    },
  };

  return [...pinnedEntries.map(e => e.exposedTool), discoverTool, invokeTool];
}

/**
 * Estimates Context Tax savings of progressive disclosure vs passthrough for a catalog.
 */
export function compareDisclosureFootprint(entries, options = {}) {
  const fullTools = entries.map(e => e.exposedTool);
  const progressiveTools = buildProgressiveToolList(entries, options);
  const full = analyzeToolFootprint(fullTools);
  const progressive = analyzeToolFootprint(progressiveTools);
  const savedBytes = Math.max(0, full.schemaBytes - progressive.schemaBytes);
  const savedTokens = Math.max(0, full.estimatedTokens - progressive.estimatedTokens);
  const reductionPct =
    full.schemaBytes > 0 ? Math.round(((full.schemaBytes - progressive.schemaBytes) / full.schemaBytes) * 100) : 0;

  return {
    full,
    progressive,
    savedBytes,
    savedTokens,
    reductionPct,
  };
}
