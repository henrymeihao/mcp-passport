# mcp-passport-cli

Official zero-dependency CLI & CI quality gate for **[MCP Passport](https://github.com/henrymeihao/mcp-passport)** — diagnose **remote MCP OAuth 2.1** issues in 2 seconds. Catches silent `401 Unauthorized` loops, missing RFC 9728/8414 metadata, Microsoft Entra ID / Slack DCR rejections, trailing-slash `AADSTS9010010` traps, missing PKCE `S256`, broken browser CORS preflights, and RFC 9110 `405 Allow` gaps on Streamable-HTTP `GET` probes.

## Usage

```bash
npx mcp-passport-cli https://mcp.example.com/mcp
```

CI quality gate with Markdown summary, JSON output, and batch lists:

```bash
# Strict CI gate + Markdown table for GitHub Actions Step Summary
npx mcp-passport-cli doctor https://mcp.example.com/mcp --fail-on fail --markdown >> "$GITHUB_STEP_SUMMARY"

# Fail on warnings too
npx mcp-passport-cli doctor https://mcp.example.com/mcp --fail-on warn --json

# Audit multiple endpoints or a JSON/text target list
npx mcp-passport-cli doctor --file scorecard/servers.json --format markdown --fail-on never

# Audit an authenticated server's Context Tax / Tool Schema Footprint as well
npx mcp-passport-cli doctor https://mcp.example.com/mcp --bearer "$MCP_TOKEN" --markdown
```

### GitHub Actions Drop-In

```yaml
- name: MCP OAuth 2.1 CI Gate
  run: |
    npx -y mcp-passport-cli doctor https://your-mcp.example.com/mcp \
      --fail-on fail \
      --markdown >> "$GITHUB_STEP_SUMMARY"
```

### Options

- `--format <text|json|markdown>` — Output format (`--json` and `--markdown` shorthands supported)
- `--fail-on <fail|warn|never>` — Exit code `2` threshold (default: `fail`)
- `-f, --file <path>` — Load target URLs from a JSON array (`string[]` or `{ name, url }[]`) or newline text file
- `--bearer <token>` — Bearer token (or env `MCP_PASSPORT_BEARER`) to also audit authenticated `tools/list` Context Tax & safety annotations
- `--header <Name: Value>` — Extra HTTP header for authenticated `tools/list` audit (repeatable)
- `--skip-tools` — Skip `tools/list` Context Tax & annotations checks
- `--timeout <ms>` — Per-request timeout in ms (default: `8000`)
- `--concurrency <n>` — Max concurrent probes in batch mode (default: `4`)

## What It Checks (Up to 12 Automated Checks)

1. **HTTPS Transport** — verifies remote MCP uses HTTPS.
2. **401 `WWW-Authenticate` Challenge (RFC 9728 §5.1)** — probes Streamable-HTTP `initialize` and verifies `resource_metadata="..."`.
3. **Protected Resource Metadata (RFC 9728)** — fetches `/.well-known/oauth-protected-resource<path>` and checks `resource` parity.
4. **Trailing-Slash Sensitivity** — catches servers that break when clients like Claude Code append `/` (Entra `AADSTS9010010` trap).
5. **Authorization Server Metadata (RFC 8414 / OIDC)** — discovers `authorization_endpoint` and `token_endpoint`.
6. **PKCE `S256` Support** — verifies OAuth 2.1 mandatory PKCE support.
7. **Dynamic Client Registration (RFC 7591 DCR) & CIMD** — flags enterprise IdPs (Entra ID, Slack) that block automatic onboarding.
8. **Refresh Token Support** — checks `refresh_token` grant advertisement.
9. **CORS Preflight (`OPTIONS`)** — verifies `2xx` preflight, `Access-Control-Allow-Origin` for `https://claude.ai`, and required `Authorization` / `Content-Type` allow headers.
10. **Streamable-HTTP `GET` Probe (RFC 9110 / MCP)** — verifies `GET` SSE probes return `401`, `200 text/event-stream`, or `405` with an RFC 9110 `Allow` header advertising `POST`.
11. **Context Tax / Tool Schema Footprint** *(public endpoints or when `--bearer` / `--header` is supplied)* — measures total tool count, schema + instructions bytes, estimated upfront tokens, top heaviest tools, and progressive disclosure detection.
12. **Tool Safety Annotations (`readOnlyHint`)** *(when `tools/list` is audited)* — checks how many exposed tools declare `annotations.readOnlyHint` for safe read-only guardrails.

## Weekly Live Scorecard

See how 20 official first-party remote MCP servers score every week: **[Live Scorecard](https://henrymeihao.github.io/mcp-passport/scorecard/)**.

## Need Multi-Account Aliases or an Entra/Slack DCR Bridge?

Deploy **[MCP Passport](https://github.com/henrymeihao/mcp-passport)** on Cloudflare Workers (1-click deploy on the free tier) to get:
- Multiple accounts for the same remote MCP (`/a/work-notion/mcp` + `/a/personal-notion/mcp`) with automatic tool prefixing
- One upstream login shared across Claude Code, Codex CLI, Cursor, and `claude.ai`
- Built-in Entra ID / Slack / Google / GitHub static OAuth bridges with server-side silent token refresh
- Per-alias fail-closed Read-Only guardrails

## License

MIT
