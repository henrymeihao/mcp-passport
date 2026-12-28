#!/usr/bin/env node
import { runOAuthDoctor } from '../src/doctor.js';

const args = process.argv.slice(2);
const jsonFlag = args.includes('--json');
const targetUrl = args.find(a => !a.startsWith('-'));

const helpFlag = args.includes('-h') || args.includes('--help');
if (!targetUrl || helpFlag) {
  console.log(`mcp-auth-doctor — Diagnose remote MCP OAuth 2.1 / RFC 9728 / RFC 8414 / DCR / CORS issues

Usage:
  npx mcp-auth-doctor <remote-mcp-url> [--json]

Examples:
  npx mcp-auth-doctor https://mcp.notion.com/mcp
  npx mcp-auth-doctor https://my-hub.workers.dev/a/work-notion/mcp --json

Part of MCP Passport (multi-account aliases & OAuth/DCR bridge for remote MCPs):
  https://github.com/henrymeihao/mcp-passport
`);
  process.exit(helpFlag ? 0 : 1);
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

console.log(`\n${COLORS.bold}${COLORS.cyan}MCP Auth Doctor${COLORS.reset}  ${COLORS.dim}${report.target}${COLORS.reset}\n`);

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
