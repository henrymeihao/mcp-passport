# MCP Passport

**Your self-hosted personal MCP identity hub on Cloudflare Workers** — bind multiple accounts to the same remote MCP server, share one upstream login across Claude / Codex / Cursor / ChatGPT, bridge Microsoft Entra ID & Slack DCR gaps, and keep rotating OAuth refresh tokens alive server-side.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/henrymeihao/mcp-passport)
[![CI](https://github.com/henrymeihao/mcp-passport/actions/workflows/ci.yml/badge.svg)](https://github.com/henrymeihao/mcp-passport/actions/workflows/ci.yml)
[![npm: mcp-passport-cli](https://img.shields.io/npm/v/mcp-passport-cli?label=mcp-passport-cli&color=10b981)](https://www.npmjs.com/package/mcp-passport-cli)
[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](./LICENSE)

![MCP Passport Demo](./docs/demo.gif)

---

## Try in 5 Seconds (Zero Setup)

No Cloudflare account needed to test your remote MCP server first. Run the zero-dependency [`mcp-passport-cli`](https://www.npmjs.com/package/mcp-passport-cli) to diagnose RFC 9728, RFC 8414, PKCE `S256`, DCR/CIMD, trailing-slash traps, and CORS compliance live:

```bash
npx mcp-passport-cli https://mcp.slack.com/mcp
```

Real output against `https://mcp.slack.com/mcp`:

```text
MCP Passport CLI · OAuth Doctor  https://mcp.slack.com/mcp

  ✔ PASS  HTTPS Transport
         Using HTTPS (https://mcp.slack.com).
  ✔ PASS  401 WWW-Authenticate Challenge (RFC 9728 §5.1)
         Returned 401 with resource_metadata="https://mcp.slack.com/.well-known/oauth-protected-resource".
  ▲ WARN  Protected Resource Metadata (RFC 9728)
         Found at https://mcp.slack.com/.well-known/oauth-protected-resource (resource="https://mcp.slack.com", auth_servers=["https://mcp.slack.com"]).
  ▲ WARN  Trailing-Slash Sensitivity (Claude Code / Entra Trap)
         https://mcp.slack.com/.well-known/oauth-protected-resource/mcp/ returned HTTP 404. Clients that append "/" to resource URLs may fail auth.
  ✔ PASS  Authorization Server Metadata (RFC 8414 / OIDC)
         Found at https://mcp.slack.com/.well-known/oauth-authorization-server (issuer="https://mcp.slack.com").
  ✔ PASS  PKCE S256 Support (OAuth 2.1 Required)
         code_challenge_methods_supported = ["S256"].
  ✖ FAIL  Client Registration (DCR / CIMD)
         Neither registration_endpoint (RFC 7591 DCR) nor CIMD is advertised. Claude Code, Codex CLI, and Cursor will fail automatic onboarding (common with Microsoft Entra ID & Slack).
  ✔ PASS  Refresh Token Grant Support
         grant_types_supported includes refresh_token.
  ▲ WARN  CORS Preflight (Web MCP Clients)
         OPTIONS HTTP 401 without Access-Control-Allow-Origin for https://claude.ai (browser-based MCP clients may be blocked).

Summary: 5 passed, 3 warnings, 1 failed
```

Need machine-readable output or a CI quality gate in GitHub Actions?

```bash
# Strict CI gate + Markdown table directly into GitHub Actions Step Summary
npx mcp-passport-cli doctor https://mcp.example.com/mcp --fail-on fail --markdown >> "$GITHUB_STEP_SUMMARY"

# Batch audit from a JSON/text list
npx mcp-passport-cli doctor --file scorecard/servers.json --format json --fail-on never
```

Drop-in GitHub Actions job for any remote MCP server repo:

```yaml
- name: MCP OAuth 2.1 CI Gate
  run: |
    npx -y mcp-passport-cli doctor https://your-mcp.example.com/mcp \
      --fail-on fail \
      --markdown >> "$GITHUB_STEP_SUMMARY"
```

You can also run OAuth Doctor interactively from the **OAuth Doctor** tab inside `/admin`.

> **Weekly Live Scorecard:** GitHub Actions re-audits **20 official first-party remote MCP servers** (Linear, Figma, GitHub, Slack, Notion, Stripe, Cloudflare, Supabase, etc.) every week. Browse the **[Interactive Live Scorecard](https://henrymeihao.github.io/mcp-passport/scorecard/)**, the auto-updated [docs/scorecard/README.md](./docs/scorecard/README.md), or the original analysis in [docs/oauth-audit-2026.md](./docs/oauth-audit-2026.md).

---

## Why MCP Passport?

| Pain Point | What Breaks Today | How MCP Passport Solves It |
|---|---|---|
| **Multi-account deadlock** (`claude-code#27302`) | Claude keys remote MCPs by URL, blocking work + personal Notion/Gmail/GitHub | Exposes isolated `/a/work-notion/mcp` & `/a/personal-notion/mcp` endpoints with automatic tool prefixing (`work_notion_*` vs `personal_notion_*`) |
| **Cross-client login fatigue** | Claude Code, Codex CLI, Cursor, and ChatGPT each force separate logins and race rotating refresh tokens | Authenticate upstream **once** in your Worker; connect every AI client to your gateway with single-flight server-side refresh |
| **Enterprise DCR walls** (`codex#17265`) | Microsoft Entra ID & Slack reject Dynamic Client Registration; trailing slashes trigger `AADSTS9010010` | Speaks standard MCP OAuth 2.1 + DCR + PKCE downstream, bridges to static IdP apps upstream, and normalizes RFC 8707 `resource` indicators |
| **Daily disconnects** (`claude-code#65036`) | Clients drop sessions every 24h when refresh fails | Stores encrypted upstream `refresh_token` in KV, proactively warms via 30-min Cron, and auto-refreshes on `401` |
| **All-or-nothing permissions** | Scary to give AI write access to work email or prod Slack | Per-alias **Read-Only Guardrail** + `allowTools`/`denyTools` globs enforced fail-closed on both `tools/list` and `tools/call` |
| **MCP Context Tax (tool bloat)** | Loading 30–100+ tool schemas upfront burns 10k–40k tokens before the user types a word | Per-alias **Progressive Disclosure** (`pinnedTools` + `discover_tools` / `invoke_tool`) and **Unified Multi-Alias Hub Bundles** (`/bundle/<slug>/mcp`) with strict per-alias token & policy isolation |

---

## Architecture

```text
Claude Code ──┐                                        ┌── /a/work-notion/mcp ──▶ Upstream Notion MCP (Work token)
Codex CLI   ──┼── Standard MCP OAuth 2.1 + DCR + PKCE ─┤
Cursor      ──┤   (RFC 9728 / RFC 8414 / RFC 8707)     ├── /a/personal-notion/mcp ▶ Upstream Notion MCP (Personal, Read-Only)
claude.ai   ──┘                                        ├── /a/corp-slack/mcp ───▶ Upstream Slack MCP (Static OAuth v2 bridge)
                                                       └── /bundle/personal/mcp ─▶ Unified Progressive Hub (ocb + mail + sms)
                          │
              [ Cloudflare Worker: MCP Passport ]
              • OAuthAuthorizationServer + per-alias / per-bundle OAuthResourceServer
              • AES-256-GCM encrypted upstream token vault (AAD-bound per alias)
              • Single-flight rotating refresh_token renewal + 30m Cron warmer
              • Progressive Disclosure (`pinnedTools` + `discover_tools` / `invoke_tool`)
              • JSON-RPC & SSE tool/prompt prefixing + fail-closed policy filter
```

---

## Progressive Disclosure & Unified Hub Bundles

1. **Per-Alias Progressive Disclosure (`disclosure.mode = "progressive"`)**:
   - Default remains `passthrough` (zero change for clients that already lazy-load MCP tools natively).
   - When enabled on large toolsets (such as Notion, GitHub, or Obsidian Context Bridge), `tools/list` exposes only your configured `pinnedTools` plus two lightweight meta-tools (`<prefix>discover_tools` and `<prefix>invoke_tool`).
   - Policy filtering (`readOnly`, `allowTools`, `denyTools`) stays **fail-closed**: blocked tools never appear in `discover_tools` and are rejected (`-32003`) on `invoke_tool`.
2. **Unified Multi-Alias Hub Bundles (`/bundle/<slug>/mcp`)**:
   - Group multiple aliases (for example `ocb`, `qq-mail`, and `sms`) behind one single OAuth 2.1 endpoint (`/bundle/personal/mcp`) with its own RFC 9728 metadata and RFC 8707 audience isolation.
   - Member aliases still keep completely isolated upstream OAuth tokens and per-alias read-only/allow/deny guardrails.
3. **Context Tax / Tool Footprint Audit (`mcp-passport-cli`)**:
   - Pass `--bearer "$TOKEN"` (or `MCP_PASSPORT_BEARER`) or probe any public MCP server to audit total tool count, schema & instructions bytes, estimated upfront tokens, `annotations.readOnlyHint` coverage, and heaviest tools.

---

## Quick Start (3 Minutes)

### Option A: 1-Click Deploy to Cloudflare

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/henrymeihao/mcp-passport)

1. Click **Deploy to Cloudflare** — the wizard auto-provisions `OAUTH_KV` and `VAULT_KV` from `wrangler.jsonc` and prompts for three values:
   - `PUBLIC_ORIGIN`: your Worker HTTPS origin without trailing slash (e.g. `https://mcp-passport.<subdomain>.workers.dev`)
   - `OWNER_LOGIN_SECRET`: random 32+ char secret (`openssl rand -hex 32`)
   - `VAULT_ENCRYPTION_KEY`: a **distinct** random 32+ char secret (`openssl rand -hex 32`)
2. If you didn't know your exact `workers.dev` subdomain before the first deploy, set or update `PUBLIC_ORIGIN` in **Workers & Pages → `mcp-passport` → Settings → Variables and Secrets** right after provisioning.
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

## Admin Dashboard

![MCP Passport Admin Dashboard](./docs/admin-dashboard.png)

---

## Local Development & Verification

```bash
cp .dev.vars.example .dev.vars
# In .dev.vars, set two distinct 32+ char secrets and uncomment:
#   PUBLIC_ORIGIN=http://127.0.0.1:8787
#   ALLOW_INSECURE_LOCAL_ORIGIN=true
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

## Glama MCP Directory

Listed on [Glama MCP Servers](https://glama.ai/mcp/servers/henrymeihao/mcp-passport), where you can browse the server details, check its quality score, or test MCP servers online using [Glama MCP Inspector](https://glama.ai/mcp/inspector).

## License

[MIT](./LICENSE)
