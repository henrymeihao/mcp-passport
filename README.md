# MCP Passport

**Your self-hosted personal MCP identity hub on Cloudflare Workers** — bind multiple accounts to the same remote MCP server, share one upstream login across Claude / Codex / Cursor / ChatGPT, bridge Microsoft Entra ID & Slack DCR gaps, and keep rotating OAuth refresh tokens alive server-side.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/henrymeihao/mcp-passport)
[![CI](https://github.com/henrymeihao/mcp-passport/actions/workflows/ci.yml/badge.svg)](https://github.com/henrymeihao/mcp-passport/actions/workflows/ci.yml)
[![npm: mcp-passport-cli](https://img.shields.io/npm/v/mcp-passport-cli?label=mcp-passport-cli&color=10b981)](https://www.npmjs.com/package/mcp-passport-cli)
[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](./LICENSE)

![MCP Passport Admin Dashboard](./docs/admin-dashboard.png)

---

## Why MCP Passport?

| Pain Point | What Breaks Today | How MCP Passport Solves It |
|---|---|---|
| **Multi-account deadlock** (`claude-code#27302`) | Claude keys remote MCPs by URL, blocking work + personal Notion/Gmail/GitHub | Exposes isolated `/a/work-notion/mcp` & `/a/personal-notion/mcp` endpoints with automatic tool prefixing (`work_notion_*` vs `personal_notion_*`) |
| **Cross-client login fatigue** | Claude Code, Codex CLI, Cursor, and ChatGPT each force separate logins and race rotating refresh tokens | Authenticate upstream **once** in your Worker; connect every AI client to your gateway with single-flight server-side refresh |
| **Enterprise DCR walls** (`codex#17265`) | Microsoft Entra ID & Slack reject Dynamic Client Registration; trailing slashes trigger `AADSTS9010010` | Speaks standard MCP OAuth 2.1 + DCR + PKCE downstream, bridges to static IdP apps upstream, and normalizes RFC 8707 `resource` indicators |
| **Daily disconnects** (`claude-code#65036`) | Clients drop sessions every 24h when refresh fails | Stores encrypted upstream `refresh_token` in KV, proactively warms via 30-min Cron, and auto-refreshes on `401` |
| **All-or-nothing permissions** | Scary to give AI write access to work email or prod Slack | Per-alias **Read-Only Guardrail** + `allowTools`/`denyTools` globs enforced fail-closed on both `tools/list` and `tools/call` |

---

## Architecture

```text
Claude Code ──┐                                        ┌── /a/work-notion/mcp ──▶ Upstream Notion MCP (Work token)
Codex CLI   ──┼── Standard MCP OAuth 2.1 + DCR + PKCE ─┤
Cursor      ──┤   (RFC 9728 / RFC 8414 / RFC 8707)     ├── /a/personal-notion/mcp ▶ Upstream Notion MCP (Personal, Read-Only)
claude.ai   ──┘                                        └── /a/corp-slack/mcp ───▶ Upstream Slack MCP (Static OAuth v2 bridge)
                          │
              [ Cloudflare Worker: MCP Passport ]
              • OAuthAuthorizationServer + per-alias OAuthResourceServer
              • AES-256-GCM encrypted upstream token vault (AAD-bound per alias)
              • Single-flight rotating refresh_token renewal + 30m Cron warmer
              • JSON-RPC & SSE tool/prompt prefixing + fail-closed policy filter
```

---

## Quick Start (3 Minutes)

### Option A: 1-Click Deploy to Cloudflare

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/henrymeihao/mcp-passport)

1. Click **Deploy to Cloudflare** to provision the Worker with `OAUTH_KV` and `VAULT_KV`.
2. In **Workers & Pages → `mcp-passport` → Settings → Variables and Secrets**, set:
   - `PUBLIC_ORIGIN` (Text): your Worker URL without trailing slash (e.g. `https://mcp-passport.<subdomain>.workers.dev`)
   - `OWNER_LOGIN_SECRET` (Secret): random 32+ char secret (`openssl rand -hex 32`)
   - `VAULT_ENCRYPTION_KEY` (Secret): a **distinct** random 32+ char secret (`openssl rand -hex 32`)
3. Visit `https://<your-worker>/admin`, unlock with `OWNER_LOGIN_SECRET`, add your aliases, and copy the ready-to-paste `claude mcp add` / `codex mcp add` / Cursor snippets.

### Option B: CLI Deploy

```bash
git clone https://github.com/henrymeihao/mcp-passport.git
cd mcp-passport
npm install

npx wrangler kv namespace create mcp-passport-oauth
npx wrangler kv namespace create mcp-passport-vault
# Copy wrangler.jsonc -> wrangler.local.jsonc and fill in your two KV IDs + PUBLIC_ORIGIN

npx wrangler deploy -c wrangler.local.jsonc
openssl rand -hex 32 | npx wrangler secret put OWNER_LOGIN_SECRET -c wrangler.local.jsonc
openssl rand -hex 32 | npx wrangler secret put VAULT_ENCRYPTION_KEY -c wrangler.local.jsonc
```

---

## Official `mcp-passport-cli`

Diagnose any remote MCP server's RFC 9728, RFC 8414, PKCE `S256`, DCR/CIMD, trailing-slash, and CORS compliance in one command (published on npm as [`mcp-passport-cli`](https://www.npmjs.com/package/mcp-passport-cli), zero dependencies):

```bash
npx mcp-passport-cli https://mcp.example.com/mcp
# Explicit subcommand + JSON output for CI:
npx mcp-passport-cli doctor https://mcp.example.com/mcp --json
```

You can also run OAuth Doctor interactively from the **OAuth Doctor** tab inside `/admin`.

---

## Local Development & Verification

```bash
cp .dev.vars.example .dev.vars
# Fill in two distinct 32+ char secrets in .dev.vars
npm run dev
```

Run the full automated test suite (unit tests + Wrangler dry-run + real Miniflare multi-account OAuth/MCP proxy E2E):

```bash
npm run verify
```

---

## Security Model

- **Strict secret separation**: `OWNER_LOGIN_SECRET` (login/consent) and `VAULT_ENCRYPTION_KEY` (AES-256-GCM encryption) must be ≥32 chars and distinct.
- **AAD-bound ciphertext**: every upstream token/secret is encrypted with AES-256-GCM using an HKDF-derived key and AAD bound to `token:<slug>` or `secret:<slug>`, preventing cross-alias ciphertext replay.
- **Per-alias RFC 8707 audience isolation**: a downstream access token minted for `/a/work-mail/mcp` is rejected (`401`) on `/a/personal-mail/mcp`.
- **Fail-closed read-only policy**: mutating tools are hidden on `tools/list` *and* blocked (`-32003`) on `tools/call`.
- **Token hygiene**: downstream Bearer tokens are stripped before forwarding upstream; upstream tokens never leave your Worker.
- **SSRF protection**: private/loopback upstream URLs are blocked by default outside local test mode.
- **Instant global revocation**: increment `AUTH_EPOCH` to invalidate all active downstream grants and admin sessions immediately, or revoke individual clients/aliases in `/admin`.

See [SECURITY.md](./SECURITY.md) for deployment hardening guidelines.

## License

[MIT](./LICENSE)
