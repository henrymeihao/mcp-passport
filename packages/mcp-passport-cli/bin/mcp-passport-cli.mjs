#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { runOAuthDoctor } from '../src/doctor.js';

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

const rawArgs = process.argv.slice(2);
const versionFlag = rawArgs.includes('-v') || rawArgs.includes('--version');
if (versionFlag) {
  console.log(pkg.version);
  process.exit(0);
}

const jsonFlag = rawArgs.includes('--json');
const helpFlag = rawArgs.includes('-h') || rawArgs.includes('--help');
const positional = rawArgs.filter(a => !a.startsWith('-'));

let command = 'doctor';
let targetUrl = null;

if (positional[0] === 'doctor') {
  targetUrl = positional[1] || null;
} else if (positional[0] && /^https?:\/\//i.test(positional[0])) {
  targetUrl = positional[0];
} else if (positional[0]) {
  command = positional[0];
}

function printHelp() {
  console.log(`mcp-passport-cli v${pkg.version} — Official CLI for MCP Passport

Diagnose remote MCP OAuth 2.1, RFC 9728, RFC 8414, PKCE S256, DCR/CIMD,
trailing-slash (AADSTS9010010), and CORS issues in 2 seconds.

Usage:
  npx mcp-passport-cli <remote-mcp-url> [--json]
  npx mcp-passport-cli doctor <remote-mcp-url> [--json]

Options:
  --json         Output machine-readable JSON report
  -v, --version  Show CLI version
  -h, --help     Show this help message

Examples:
  npx mcp-passport-cli https://mcp.notion.com/mcp
  npx mcp-passport-cli doctor https://my-hub.workers.dev/a/work-notion/mcp --json

MCP Passport (multi-account aliases & OAuth/DCR bridge for remote MCPs):
  https://github.com/henrymeihao/mcp-passport
`);
}

if (helpFlag || (command === 'doctor' && !targetUrl)) {
  printHelp();
  process.exit(helpFlag ? 0 : 1);
}

if (command !== 'doctor') {
  console.error(`Unknown command or invalid URL: "${command}"\n`);
  printHelp();
  process.exit(1);
}

const COLORS = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  red: '\x1b[31m',
  cyan: '\x1b[36m',
};

const report = await runOAuthDoctor(targetUrl);

if (jsonFlag) {
  console.log(JSON.stringify(report, null, 2));
  process.exit(report.summary.fail > 0 ? 2 : 0);
}

console.log(
  `\n${COLORS.bold}${COLORS.cyan}MCP Passport CLI · OAuth Doctor${COLORS.reset}  ${COLORS.dim}${report.target}${COLORS.reset}\n`
);

for (const check of report.checks) {
  const icon =
    check.status === 'pass'
      ? `${COLORS.green}✔ PASS${COLORS.reset}`
      : check.status === 'warn'
        ? `${COLORS.yellow}▲ WARN${COLORS.reset}`
        : `${COLORS.red}✖ FAIL${COLORS.reset}`;
  console.log(`  ${icon}  ${COLORS.bold}${check.title}${COLORS.reset}`);
  console.log(`         ${COLORS.dim}${check.detail}${COLORS.reset}`);
}

console.log(
  `\nSummary: ${COLORS.green}${report.summary.pass} passed${COLORS.reset}, ${COLORS.yellow}${report.summary.warn} warnings${COLORS.reset}, ${COLORS.red}${report.summary.fail} failed${COLORS.reset}`
);

if (report.fixes.length > 0) {
  console.log(`\n${COLORS.bold}Recommended Fixes:${COLORS.reset}`);
  for (const fix of report.fixes) {
    console.log(`  • ${fix}`);
  }
}
console.log('');
process.exit(report.summary.fail > 0 ? 2 : 0);
