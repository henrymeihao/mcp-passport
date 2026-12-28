# mcp-auth-doctor

Zero-dependency CLI to diagnose **remote MCP OAuth 2.1** issues in 2 seconds — catches silent `401 Unauthorized` loops, missing RFC 9728/8414 metadata, Microsoft Entra ID / Slack DCR rejections, trailing-slash `AADSTS9010010` traps, missing PKCE `S256`, and broken CORS preflights.

## Usage

```bash
npx mcp-auth-doctor https://mcp.example.com/mcp
```

JSON output for CI / scripts:

```bash
npx mcp-auth-doctor https://mcp.example.com/mcp --json
```

Exit codes: `0` when no checks fail, `2` when one or more checks fail.

## What It Checks

1. **HTTPS Transport** — verifies remote MCP uses HTTPS.
2. **401 `WWW-Authenticate` Challenge (RFC 9728 §5.1)** — probes Streamable-HTTP `initialize` and verifies `resource_metadata="..."`.
3. **Protected Resource Metadata (RFC 9728)** — fetches `/.well-known/oauth-protected-resource<path>` and checks `resource` parity.
4. **Trailing-Slash Sensitivity** — catches servers that break when clients like Claude Code append `/` (Entra `AADSTS9010010` trap).
5. **Authorization Server Metadata (RFC 8414 / OIDC)** — discovers `authorization_endpoint` and `token_endpoint`.
6. **PKCE `S256` Support** — verifies OAuth 2.1 mandatory PKCE support.
7. **Dynamic Client Registration (RFC 7591 DCR) & CIMD** — flags enterprise IdPs (Entra ID, Slack) that block automatic onboarding.
8. **Refresh Token Support** — checks `refresh_token` grant advertisement.
9. **CORS Preflight (`OPTIONS`)** — verifies browser-based MCP clients (`claude.ai`, ChatGPT) aren't blocked.

## Need Multi-Account Aliases or an Entra/Slack DCR Bridge?

`mcp-auth-doctor` is part of **[MCP Passport](https://github.com/henrymeihao/mcp-passport)** — a self-hosted Cloudflare Worker that gives you:
- Multiple accounts for the same remote MCP (`/a/work-notion/mcp` + `/a/personal-notion/mcp`) with automatic tool prefixing
- One upstream login shared across Claude Code, Codex CLI, Cursor, and `claude.ai`
- Built-in Entra ID / Slack / Google / GitHub static OAuth bridges with server-side silent token refresh
- Per-alias fail-closed Read-Only guardrails

## License

MIT
