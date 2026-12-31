import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { callTool, handleJsonRpcMessage } from '../src/stdio.js';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function runStdioSession(messages, expectedResponses) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['src/stdio.js'], {
      cwd: rootDir,
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    const responses = [];
    let buffer = '';
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`stdio server timed out. stderr=${stderr}`));
    }, 8000);

    child.stderr.on('data', chunk => {
      stderr += chunk.toString('utf8');
    });

    child.stdout.on('data', chunk => {
      buffer += chunk.toString('utf8');
      const lines = buffer.split('\n');
      buffer = lines.pop() ?? '';
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        responses.push(JSON.parse(trimmed));
      }
      if (responses.length >= expectedResponses) {
        clearTimeout(timer);
        child.kill('SIGTERM');
      }
    });

    child.on('error', err => {
      clearTimeout(timer);
      reject(err);
    });

    child.on('close', () => {
      clearTimeout(timer);
      resolve({ responses, stderr });
    });

    for (const msg of messages) {
      child.stdin.write(`${JSON.stringify(msg)}\n`);
    }
  });
}

test('mcp-passport stdio server handles initialize, tools/list, and tools/call over stdio', async () => {
  const { responses } = await runStdioSession(
    [
      {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-11-25',
          capabilities: {},
          clientInfo: { name: 'stdio-test', version: '1.0.0' },
        },
      },
      { jsonrpc: '2.0', method: 'notifications/initialized' },
      { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
      {
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: {
          name: 'list_oauth_provider_presets',
          arguments: { provider_id: 'entra' },
        },
      },
    ],
    3
  );

  const initRes = responses.find(r => r.id === 1);
  assert.equal(initRes?.result?.serverInfo?.name, 'mcp-passport');

  const listRes = responses.find(r => r.id === 2);
  const names = (listRes?.result?.tools || []).map(t => t.name).sort();
  assert.deepEqual(names, [
    'audit_mcp_tool_footprint',
    'diagnose_remote_mcp_oauth',
    'evaluate_alias_tool_policy',
    'list_oauth_provider_presets',
  ]);

  const callRes = responses.find(r => r.id === 3);
  const parsed = JSON.parse(callRes.result.content[0].text);
  assert.equal(parsed.presets.length, 1);
  assert.equal(parsed.presets[0].id, 'entra');
  assert.equal(parsed.presets[0].dcrSupported, false);
});

test('evaluate_alias_tool_policy enforces fail-closed read-only mode and prefixing', async () => {
  const res = await callTool('evaluate_alias_tool_policy', {
    read_only: true,
    tool_prefix: 'work_',
    description_prefix: '[Work]',
    tools: [
      { name: 'search_pages', description: 'Search docs' },
      { name: 'delete_page', description: 'Delete a doc' },
    ],
  });
  const body = JSON.parse(res.content[0].text);
  assert.equal(body.summary.allowed, 1);
  assert.equal(body.summary.blocked, 1);
  assert.equal(body.results[0].rewritten.name, 'work_search_pages');
  assert.equal(body.results[0].rewritten.description, '[Work] Search docs');
  assert.equal(body.results[1].allowed, false);
});

test('diagnose_remote_mcp_oauth rejects non-HTTPS and private/loopback URLs', async () => {
  const httpRes = await callTool('diagnose_remote_mcp_oauth', { url: 'http://example.com/mcp' });
  assert.equal(httpRes.isError, true);

  const localRes = await callTool('diagnose_remote_mcp_oauth', { url: 'https://127.0.0.1/mcp' });
  assert.equal(localRes.isError, true);

  const metaRes = await callTool('diagnose_remote_mcp_oauth', { url: 'https://169.254.169.254/latest' });
  assert.equal(metaRes.isError, true);

  const notif = await handleJsonRpcMessage({ jsonrpc: '2.0', method: 'notifications/initialized' });
  assert.equal(notif, null);
});

test('audit_mcp_tool_footprint reports token cost and progressive disclosure savings', async () => {
  const res = await callTool('audit_mcp_tool_footprint', {
    instructions: 'Server instructions text',
    pinned_tools: ['read_doc'],
    tools: Array.from({ length: 12 }, (_, i) => ({
      name: i === 0 ? 'read_doc' : `op_${i}`,
      description: 'Operation guide '.repeat(25),
      inputSchema: { type: 'object', properties: { id: { type: 'string' } } },
      annotations: { readOnlyHint: true },
    })),
  });
  const body = JSON.parse(res.content[0].text);
  assert.equal(body.footprint.toolCount, 12);
  assert.equal(body.footprint.annotationsCoverage, 1);
  assert.ok(body.progressiveSavings.reductionPct > 0);
});
