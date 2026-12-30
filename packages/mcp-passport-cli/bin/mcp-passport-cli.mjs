#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import {
  formatDoctorMarkdown,
  runBatchOAuthDoctor,
  runOAuthDoctor,
  shouldFailGate,
} from '../src/doctor.js';

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

function printHelp() {
  console.log(`mcp-passport-cli v${pkg.version} — Official CLI & CI Gate for MCP Passport

Diagnose remote MCP OAuth 2.1, RFC 9728, RFC 8414, PKCE S256, DCR/CIMD,
trailing-slash (AADSTS9010010), CORS preflight, and Streamable-HTTP 405/Allow semantics.

Usage:
  npx mcp-passport-cli <remote-mcp-url...> [options]
  npx mcp-passport-cli doctor <remote-mcp-url...> [options]
  npx mcp-passport-cli doctor --file <targets.json|targets.txt> [options]

Options:
  --format <text|json|markdown>  Output format (default: text)
  --json                         Shorthand for --format json
  --markdown                     Shorthand for --format markdown
  --fail-on <fail|warn|never>    Exit code 2 threshold for CI gates (default: fail)
  -f, --file <path>              Load target URLs from a JSON array or newline text file
  --timeout <ms>                 Per-request timeout in ms (default: 8000)
  --concurrency <n>              Max concurrent probes in batch mode (default: 4)
  -v, --version                  Show CLI version
  -h, --help                     Show this help message

Examples:
  npx mcp-passport-cli https://mcp.slack.com/mcp
  npx mcp-passport-cli doctor https://mcp.example.com/mcp --fail-on warn --markdown
  npx mcp-passport-cli doctor --file scorecard/servers.json --format json --fail-on never

MCP Passport (multi-account aliases & OAuth/DCR bridge for remote MCPs):
  https://github.com/henrymeihao/mcp-passport
`);
}

function parseCliArgs(argv) {
  const opts = {
    help: false,
    version: false,
    format: 'text',
    failOn: 'fail',
    file: null,
    timeoutMs: 8000,
    concurrency: 4,
    positional: [],
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '-v' || arg === '--version') {
      opts.version = true;
    } else if (arg === '--json') {
      opts.format = 'json';
    } else if (arg === '--markdown' || arg === '--md') {
      opts.format = 'markdown';
    } else if (arg === '--format') {
      opts.format = argv[++i] || '';
    } else if (arg.startsWith('--format=')) {
      opts.format = arg.slice('--format='.length);
    } else if (arg === '--fail-on') {
      opts.failOn = argv[++i] || '';
    } else if (arg.startsWith('--fail-on=')) {
      opts.failOn = arg.slice('--fail-on='.length);
    } else if (arg === '-f' || arg === '--file') {
      opts.file = argv[++i] || '';
    } else if (arg.startsWith('--file=')) {
      opts.file = arg.slice('--file='.length);
    } else if (arg === '--timeout') {
      opts.timeoutMs = Number.parseInt(argv[++i] || '', 10);
    } else if (arg.startsWith('--timeout=')) {
      opts.timeoutMs = Number.parseInt(arg.slice('--timeout='.length), 10);
    } else if (arg === '--concurrency') {
      opts.concurrency = Number.parseInt(argv[++i] || '', 10);
    } else if (arg.startsWith('--concurrency=')) {
      opts.concurrency = Number.parseInt(arg.slice('--concurrency='.length), 10);
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      opts.positional.push(arg);
    }
  }

  if (!['text', 'json', 'markdown'].includes(opts.format)) {
    throw new Error(`Invalid --format "${opts.format}". Expected text, json, or markdown.`);
  }
  if (!['fail', 'warn', 'never'].includes(opts.failOn)) {
    throw new Error(`Invalid --fail-on "${opts.failOn}". Expected fail, warn, or never.`);
  }
  if (!Number.isFinite(opts.timeoutMs) || opts.timeoutMs < 500 || opts.timeoutMs > 60000) {
    throw new Error('Invalid --timeout value. Expected an integer between 500 and 60000.');
  }
  if (!Number.isFinite(opts.concurrency) || opts.concurrency < 1 || opts.concurrency > 16) {
    throw new Error('Invalid --concurrency value. Expected an integer between 1 and 16.');
  }

  return opts;
}

function loadTargetsFromFile(filePath) {
  const raw = readFileSync(filePath, 'utf8').trim();
  if (!raw) return [];
  if (raw.startsWith('[') || raw.startsWith('{')) {
    const parsed = JSON.parse(raw);
    const items = Array.isArray(parsed) ? parsed : parsed.servers || parsed.targets;
    if (!Array.isArray(items)) {
      throw new Error(`JSON file "${filePath}" must contain an array or a { servers: [...] } object.`);
    }
    return items.map(item => {
      if (typeof item === 'string') return { url: item };
      if (item && typeof item.url === 'string') return item;
      throw new Error(`Invalid target entry in "${filePath}": missing url.`);
    });
  }
  return raw
    .split(/\r?\n/)
    .map(line => line.trim())
    .filter(line => line && !line.startsWith('#'))
    .map(url => ({ url }));
}

let opts;
try {
  opts = parseCliArgs(process.argv.slice(2));
} catch (err) {
  console.error(`${err.message}\n`);
  printHelp();
  process.exit(1);
}

if (opts.version) {
  console.log(pkg.version);
  process.exit(0);
}

if (opts.help) {
  printHelp();
  process.exit(0);
}

let command = 'doctor';
let urlArgs = [];

if (opts.positional[0] === 'doctor') {
  urlArgs = opts.positional.slice(1);
} else if (opts.positional[0] && /^https?:\/\//i.test(opts.positional[0])) {
  urlArgs = opts.positional;
} else if (opts.positional[0]) {
  command = opts.positional[0];
}

if (command !== 'doctor') {
  console.error(`Unknown command or invalid URL: "${command}"\n`);
  printHelp();
  process.exit(1);
}

let targets = urlArgs.map(url => ({ url }));
if (opts.file) {
  try {
    targets = [...targets, ...loadTargetsFromFile(opts.file)];
  } catch (err) {
    console.error(`Failed to read target file "${opts.file}": ${err.message}`);
    process.exit(1);
  }
}

if (targets.length === 0) {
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

function printTextReport(report) {
  const heading = report.name ? `${report.name} · ${report.target}` : report.target;
  console.log(
    `\n${COLORS.bold}${COLORS.cyan}MCP Passport CLI · OAuth Doctor${COLORS.reset}  ${COLORS.dim}${heading}${COLORS.reset}\n`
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
}

const isBatch = Boolean(opts.file) || targets.length > 1;

if (!isBatch) {
  const report = await runOAuthDoctor(targets[0].url, { timeoutMs: opts.timeoutMs });
  if (opts.format === 'json') {
    console.log(JSON.stringify(report, null, 2));
  } else if (opts.format === 'markdown') {
    console.log(formatDoctorMarkdown(report));
  } else {
    printTextReport(report);
  }
  process.exit(shouldFailGate(report, opts.failOn) ? 2 : 0);
}

const reports = await runBatchOAuthDoctor(targets, {
  concurrency: opts.concurrency,
  timeoutMs: opts.timeoutMs,
});

if (opts.format === 'json') {
  const summary = {
    total: reports.length,
    clean: reports.filter(r => r.summary.fail === 0 && r.summary.warn === 0).length,
    withWarnings: reports.filter(r => r.summary.fail === 0 && r.summary.warn > 0).length,
    withFailures: reports.filter(r => r.summary.fail > 0).length,
  };
  console.log(
    JSON.stringify(
      {
        generatedAt: new Date().toISOString(),
        cliVersion: pkg.version,
        summary,
        results: reports,
      },
      null,
      2
    )
  );
} else if (opts.format === 'markdown') {
  console.log(formatDoctorMarkdown(reports));
} else {
  for (const report of reports) {
    const status =
      report.summary.fail > 0
        ? `${COLORS.red}FAIL${COLORS.reset}`
        : report.summary.warn > 0
          ? `${COLORS.yellow}WARN${COLORS.reset}`
          : `${COLORS.green}PASS${COLORS.reset}`;
    const label = report.name ? `${report.name} (${report.target})` : report.target;
    console.log(
      `  [${status}] ${label} — ${report.summary.pass}P / ${report.summary.warn}W / ${report.summary.fail}F`
    );
  }
  const clean = reports.filter(r => r.summary.fail === 0 && r.summary.warn === 0).length;
  const failed = reports.filter(r => r.summary.fail > 0).length;
  console.log(`\nBatch Summary: ${clean}/${reports.length} clean pass, ${failed}/${reports.length} failed\n`);
}

process.exit(shouldFailGate(reports, opts.failOn) ? 2 : 0);
