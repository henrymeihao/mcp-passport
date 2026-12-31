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
