import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { runOAuthDoctor } from '../src/doctor.js';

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
  assert.ok(report.summary.pass >= 8);
});

test('mcp-passport-cli supports --help, --version, and doctor subcommand error handling', () => {
  const helpOut = execFileSync(process.execPath, [CLI_PATH, '--help'], { encoding: 'utf8' });
  assert.match(helpOut, /mcp-passport-cli v0\.1\.0/);
  assert.match(helpOut, /npx mcp-passport-cli doctor/);

  const verOut = execFileSync(process.execPath, [CLI_PATH, '--version'], { encoding: 'utf8' }).trim();
  assert.equal(verOut, '0.1.0');

  let badCmdCode = 0;
  try {
    execFileSync(process.execPath, [CLI_PATH, 'unknown-cmd'], { encoding: 'utf8', stdio: 'pipe' });
  } catch (err) {
    badCmdCode = err.status;
  }
  assert.equal(badCmdCode, 1);
});
