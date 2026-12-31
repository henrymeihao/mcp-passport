import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  formatDoctorMarkdown,
  runBatchOAuthDoctor,
  runOAuthDoctor,
  shouldFailGate,
} from '../src/doctor.js';

const CLI_PATH = fileURLToPath(new URL('../packages/mcp-passport-cli/bin/mcp-passport-cli.mjs', import.meta.url));

test('runOAuthDoctor flags missing DCR and trailing-slash trap on Entra-like server', async () => {
  const mockFetch = async (url, init = {}) => {
    const u = String(url);
    if (init.method === 'OPTIONS') {
      return new Response(null, { status: 204 });
    }
    if (u === 'https://corp.example.com/mcp' && init.method === 'POST') {
      return new Response('Unauthorized', {
        status: 401,
        headers: {
          'WWW-Authenticate':
            'Bearer realm="OAuth", resource_metadata="https://corp.example.com/.well-known/oauth-protected-resource/mcp"',
        },
      });
    }
    if (u === 'https://corp.example.com/.well-known/oauth-protected-resource/mcp') {
      return Response.json({
        resource: 'https://corp.example.com/mcp',
        authorization_servers: ['https://login.microsoftonline.com/tenant123/v2.0'],
      });
    }
    if (u === 'https://corp.example.com/.well-known/oauth-protected-resource/mcp/') {
      return new Response('Not Found', { status: 404 });
    }
    if (u.includes('login.microsoftonline.com') && u.includes('openid-configuration')) {
      return Response.json({
        issuer: 'https://login.microsoftonline.com/tenant123/v2.0',
        authorization_endpoint: 'https://login.microsoftonline.com/tenant123/oauth2/v2.0/authorize',
        token_endpoint: 'https://login.microsoftonline.com/tenant123/oauth2/v2.0/token',
        code_challenge_methods_supported: ['S256'],
        // Intentionally NO registration_endpoint (Entra ID has no DCR!)
      });
    }
    return new Response('Not Found', { status: 404 });
  };

  const report = await runOAuthDoctor('https://corp.example.com/mcp', { fetchImpl: mockFetch });
  const dcr = report.checks.find(c => c.id === 'dcr_cimd');
  const slash = report.checks.find(c => c.id === 'trailing_slash');
  assert.equal(dcr.status, 'fail');
  assert.equal(slash.status, 'warn');
  assert.ok(report.fixes.some(f => f.includes('mcp-passport')));
});

test('runOAuthDoctor passes cleanly on standards-compliant MCP OAuth 2.1 endpoint', async () => {
  const mockFetch = async (url, init = {}) => {
    const u = String(url);
    if (init.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: {
          'Access-Control-Allow-Origin': 'https://claude.ai',
          'Access-Control-Allow-Headers': 'Authorization, Content-Type, Mcp-Session-Id',
        },
      });
    }
    if (u === 'https://hub.example.com/a/work/mcp' && init.method === 'GET') {
      return new Response('Unauthorized', { status: 401 });
    }
    if (u === 'https://hub.example.com/a/work/mcp' && init.method === 'POST') {
      return new Response('Unauthorized', {
        status: 401,
        headers: {
          'WWW-Authenticate':
            'Bearer realm="OAuth", resource_metadata="https://hub.example.com/.well-known/oauth-protected-resource/a/work/mcp"',
        },
      });
    }
    if (u.startsWith('https://hub.example.com/.well-known/oauth-protected-resource/a/work/mcp')) {
      return Response.json({
        resource: 'https://hub.example.com/a/work/mcp',
        authorization_servers: ['https://hub.example.com'],
      });
    }
    if (u === 'https://hub.example.com/.well-known/oauth-authorization-server') {
      return Response.json({
        issuer: 'https://hub.example.com',
        authorization_endpoint: 'https://hub.example.com/authorize',
        token_endpoint: 'https://hub.example.com/oauth/token',
        registration_endpoint: 'https://hub.example.com/oauth/register',
        code_challenge_methods_supported: ['S256'],
        grant_types_supported: ['authorization_code', 'refresh_token'],
      });
    }
    return new Response('Not Found', { status: 404 });
  };

  const report = await runOAuthDoctor('https://hub.example.com/a/work/mcp', { fetchImpl: mockFetch });
  assert.equal(report.summary.fail, 0);
  assert.equal(report.summary.warn, 0);
  assert.ok(report.summary.pass >= 9);
  const methodCheck = report.checks.find(c => c.id === 'http_method_semantics');
  assert.equal(methodCheck.status, 'pass');
});

test('runOAuthDoctor flags missing Allow on 405 GET probe and strict CORS header gaps', async () => {
  const mockFetch = async (url, init = {}) => {
    const u = String(url);
    if (init.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: {
          'Access-Control-Allow-Origin': 'https://claude.ai',
          'Access-Control-Allow-Headers': 'Content-Type',
        },
      });
    }
    if (u === 'https://stateless.example.com/mcp' && init.method === 'GET') {
      return new Response('Method Not Allowed', { status: 405 });
    }
    if (u === 'https://stateless.example.com/mcp' && init.method === 'POST') {
      return new Response('Unauthorized', {
        status: 401,
        headers: {
          'WWW-Authenticate':
            'Bearer realm="OAuth", resource_metadata="https://stateless.example.com/.well-known/oauth-protected-resource/mcp"',
        },
      });
    }
    if (u.startsWith('https://stateless.example.com/.well-known/oauth-protected-resource/mcp')) {
      return Response.json({
        resource: 'https://stateless.example.com/mcp',
        authorization_servers: ['https://stateless.example.com'],
      });
    }
    if (u === 'https://stateless.example.com/.well-known/oauth-authorization-server') {
      return Response.json({
        issuer: 'https://stateless.example.com',
        authorization_endpoint: 'https://stateless.example.com/authorize',
        token_endpoint: 'https://stateless.example.com/oauth/token',
        registration_endpoint: 'https://stateless.example.com/oauth/register',
        code_challenge_methods_supported: ['S256'],
        grant_types_supported: ['authorization_code', 'refresh_token'],
      });
    }
    return new Response('Not Found', { status: 404 });
  };

  const report = await runOAuthDoctor('https://stateless.example.com/mcp', { fetchImpl: mockFetch });
  assert.equal(report.checks.find(c => c.id === 'cors').status, 'warn');
  assert.equal(report.checks.find(c => c.id === 'http_method_semantics').status, 'warn');
  assert.equal(shouldFailGate(report, 'fail'), false);
  assert.equal(shouldFailGate(report, 'warn'), true);
  assert.equal(shouldFailGate(report, 'never'), false);

  const md = formatDoctorMarkdown(report);
  assert.match(md, /\| Status \| Check \| Details \|/);
  assert.match(md, /Streamable-HTTP GET Probe/);
});

test('runBatchOAuthDoctor and formatDoctorMarkdown handle multiple servers cleanly', async () => {
  const mockFetch = async (url, init = {}) => {
    const u = String(url);
    if (init.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: { 'Access-Control-Allow-Origin': 'https://claude.ai' },
      });
    }
    if (init.method === 'GET' && u.endsWith('/mcp')) {
      return new Response(null, { status: 405, headers: { Allow: 'POST, OPTIONS' } });
    }
    if (init.method === 'POST' && u.endsWith('/mcp')) {
      return new Response('Unauthorized', {
        status: 401,
        headers: {
          'WWW-Authenticate': `Bearer resource_metadata="${new URL(u).origin}/.well-known/oauth-protected-resource/mcp"`,
        },
      });
    }
    if (u.includes('/.well-known/oauth-protected-resource/mcp')) {
      const origin = new URL(u).origin;
      return Response.json({ resource: `${origin}/mcp`, authorization_servers: [origin] });
    }
    if (u.endsWith('/.well-known/oauth-authorization-server')) {
      const origin = new URL(u).origin;
      return Response.json({
        issuer: origin,
        authorization_endpoint: `${origin}/authorize`,
        token_endpoint: `${origin}/token`,
        ...(origin.includes('good') ? { registration_endpoint: `${origin}/register` } : {}),
        code_challenge_methods_supported: ['S256'],
      });
    }
    return new Response('Not Found', { status: 404 });
  };

  const reports = await runBatchOAuthDoctor(
    [
      { name: 'Good MCP', url: 'https://good.example.com/mcp' },
      { name: 'NoDCR MCP', url: 'https://nodcr.example.com/mcp' },
    ],
    { fetchImpl: mockFetch, concurrency: 2, retries: 0 }
  );

  assert.equal(reports.length, 2);
  assert.equal(reports[0].summary.fail, 0);
  assert.equal(reports[0].summary.warn, 0);
  assert.equal(reports[1].summary.fail, 1);

  const md = formatDoctorMarkdown(reports);
  assert.match(md, /\*\*Good MCP\*\*/);
  assert.match(md, /\*\*NoDCR MCP\*\*/);
  assert.match(md, /Clean Pass:\*\* 1\/2/);
});

test('mcp-passport-cli supports --help, --version, CI gate flags, and error handling', () => {
  const helpOut = execFileSync(process.execPath, [CLI_PATH, '--help'], { encoding: 'utf8' });
  assert.match(helpOut, /mcp-passport-cli v0\.3\.0/);
  assert.match(helpOut, /--fail-on/);
  assert.match(helpOut, /--format/);
  assert.match(helpOut, /--bearer/);
  assert.match(helpOut, /--skip-tools/);

  const verOut = execFileSync(process.execPath, [CLI_PATH, '--version'], { encoding: 'utf8' }).trim();
  assert.equal(verOut, '0.3.0');

  let badCmdCode = 0;
  try {
    execFileSync(process.execPath, [CLI_PATH, 'unknown-cmd'], { encoding: 'utf8', stdio: 'pipe' });
  } catch (err) {
    badCmdCode = err.status;
  }
  assert.equal(badCmdCode, 1);

  let badFlagCode = 0;
  try {
    execFileSync(process.execPath, [CLI_PATH, 'https://example.com/mcp', '--fail-on=bogus'], {
      encoding: 'utf8',
      stdio: 'pipe',
    });
  } catch (err) {
    badFlagCode = err.status;
  }
  assert.equal(badFlagCode, 1);

  // Verify --file with invalid URL + --fail-on never returns exit code 0 and valid JSON
  const dir = mkdtempSync(join(tmpdir(), 'mcp-cli-test-'));
  try {
    const targetsPath = join(dir, 'targets.json');
    writeFileSync(targetsPath, JSON.stringify([{ name: 'Broken', url: 'not-a-url' }]));
    const jsonOut = execFileSync(
      process.execPath,
      [CLI_PATH, 'doctor', '--file', targetsPath, '--format', 'json', '--fail-on', 'never'],
      { encoding: 'utf8' }
    );
    const parsed = JSON.parse(jsonOut);
    assert.equal(parsed.summary.total, 1);
    assert.equal(parsed.summary.withFailures, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('runOAuthDoctor audits Context Tax & tool annotations when authHeader is supplied', async () => {
  const heavyTools = Array.from({ length: 40 }, (_, i) => ({
    name: `tool_${i}`,
    description: 'Verbose parameter guide '.repeat(45),
    inputSchema: { type: 'object', properties: { q: { type: 'string' } } },
    ...(i < 10 ? { annotations: { readOnlyHint: true } } : {}),
  }));

  const mockFetch = async (url, init = {}) => {
    const u = String(url);
    const auth = init.headers?.Authorization || init.headers?.authorization || '';
    if (init.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: {
          'Access-Control-Allow-Origin': 'https://claude.ai',
          'Access-Control-Allow-Headers': 'Authorization, Content-Type',
        },
      });
    }
    if (init.method === 'GET' && u.endsWith('/mcp')) {
      return new Response('Unauthorized', { status: 401 });
    }
    if (init.method === 'POST' && u.endsWith('/mcp')) {
      if (auth !== 'Bearer secret-audit-token') {
        return new Response('Unauthorized', {
          status: 401,
          headers: {
            'WWW-Authenticate': 'Bearer resource_metadata="https://fat.example.com/.well-known/oauth-protected-resource/mcp"',
          },
        });
      }
      const rpc = JSON.parse(String(init.body || '{}'));
      if (rpc.method === 'initialize') {
        return Response.json({
          jsonrpc: '2.0',
          id: rpc.id,
          result: { protocolVersion: '2025-11-25', instructions: 'Long instructions '.repeat(120) },
        });
      }
      if (rpc.method === 'tools/list') {
        return Response.json({ jsonrpc: '2.0', id: rpc.id, result: { tools: heavyTools } });
      }
    }
    if (u.startsWith('https://fat.example.com/.well-known/oauth-protected-resource/mcp')) {
      return Response.json({ resource: 'https://fat.example.com/mcp', authorization_servers: ['https://fat.example.com'] });
    }
    if (u === 'https://fat.example.com/.well-known/oauth-authorization-server') {
      return Response.json({
        issuer: 'https://fat.example.com',
        authorization_endpoint: 'https://fat.example.com/authorize',
        token_endpoint: 'https://fat.example.com/token',
        registration_endpoint: 'https://fat.example.com/register',
        code_challenge_methods_supported: ['S256'],
      });
    }
    return new Response('Not Found', { status: 404 });
  };

  const report = await runOAuthDoctor('https://fat.example.com/mcp', {
    fetchImpl: mockFetch,
    authHeader: 'Bearer secret-audit-token',
  });
  assert.equal(report.metadata.toolFootprint.probed, true);
  assert.equal(report.metadata.toolFootprint.toolCount, 40);
  assert.equal(report.metadata.toolFootprint.grade, 'heavy');
  assert.equal(report.checks.find(c => c.id === 'context_tax').status, 'warn');
  assert.equal(report.checks.find(c => c.id === 'tool_annotations').status, 'warn');
  assert.ok(report.fixes.some(f => f.includes('Progressive Disclosure')));

  const md = formatDoctorMarkdown(report);
  assert.match(md, /### Context Tax \/ Tool Footprint/);
  assert.match(md, /Heaviest Tools/);
});
