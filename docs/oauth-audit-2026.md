# I Audited 20 Official Remote MCP Servers for OAuth 2.1 — Only 5/20 Pass Cleanly

*Live probe date: December 29, 2026 · Reproducible with `npx mcp-passport-cli doctor <url> --json`*

Over the past few months, remote Model Context Protocol (MCP) servers have gone from prototypes to official first-party endpoints shipped by Linear, Figma, GitHub, Slack, Notion, Stripe, Cloudflare, Supabase, and others.

Yet in practice, connecting remote MCP servers across **Claude Code, Codex CLI, Cursor, and `claude.ai`** still breaks far more often than it should: silent `401 Unauthorized` loops, enterprise servers rejecting automatic client onboarding, and sessions disconnecting every 24 hours despite valid refresh tokens.

To see whether the friction was mostly on the client side or the server side, I wrote a zero-dependency diagnostic CLI ([`mcp-passport-cli`](https://www.npmjs.com/package/mcp-passport-cli)) and ran live HTTP probes against **20 official first-party remote MCP endpoints** on December 29, 2026.

---

## Summary of Findings

Out of **20 official first-party remote MCP servers**:

- **Only 5 / 20 (25%) passed all 9 checks with zero warnings or failures**: **Linear**, **Figma**, **Atlassian (`/v2/mcp`)**, **Square**, and **Canva**.
- **4 / 20 (20%) failed hard on client registration (no RFC 7591 DCR and no CIMD)**: **GitHub**, **Box**, **Asana**, and **Slack**.
- **7 / 17 non-root endpoints (41%) hit the trailing-slash 404 trap**: **Notion**, **Cloudflare Bindings**, **PayPal**, **Intercom**, **Supabase**, **Asana**, and **Slack** all return HTTP `404` when a client requests `/.well-known/oauth-protected-resource/<path>/` with a trailing slash.
- **9 / 20 (45%) miss browser CORS preflight headers for `https://claude.ai`**: **Sentry**, **Neon**, **PostHog**, **Stripe**, **Vercel**, **Supabase**, **Zapier**, **Asana**, and **Slack**.

---

## Methodology (9 Automated Checks)

Every server was probed unauthenticated using [`npx mcp-passport-cli`](https://www.npmjs.com/package/mcp-passport-cli) (`v0.1.0`), which executes 9 checks based on the MCP Authorization specification (OAuth 2.1, RFC 9728, RFC 8414, RFC 7591 / CIMD, RFC 8707):

1. **HTTPS Transport** — verifies HTTPS.
2. **401 `WWW-Authenticate` Challenge (RFC 9728 §5.1)** — sends an unauthenticated Streamable-HTTP `initialize` POST and checks for `401` + `resource_metadata="..."`.
3. **Protected Resource Metadata (RFC 9728)** — fetches `/.well-known/oauth-protected-resource<path>` and checks whether `resource` matches the MCP endpoint URL.
4. **Trailing-Slash Tolerance** *(path-based endpoints only)* — tests `/.well-known/oauth-protected-resource<path>/` to catch clients that append `/` (the classic Claude Code / Entra ID `AADSTS9010010` trap).
5. **Authorization Server Metadata (RFC 8414 / OIDC)** — discovers `authorization_endpoint` and `token_endpoint` from the advertised `authorization_servers`.
6. **PKCE `S256` Support** — confirms `S256` in `code_challenge_methods_supported`.
7. **Client Registration (DCR / CIMD)** — checks for either RFC 7591 `registration_endpoint` or Client ID Metadata Document (`client_id_metadata_document_supported`) support.
8. **Refresh Token Support** — checks whether `refresh_token` is advertised in `grant_types_supported`.
9. **CORS Preflight (`OPTIONS`)** — sends an `OPTIONS` preflight with `Origin: https://claude.ai` to see whether browser-based MCP clients are allowed through.

The CLI intentionally separates **hard `FAIL`s** (missing required spec discovery or registration mechanisms, exit code `2`) from **`WARN`s** (edge-case interoperability traps like trailing-slash sensitivity or browser-only CORS headers, exit code `0`).

---

## Full Results Table (20 Official Remote MCP Endpoints)

| # | Platform | Official Remote MCP Endpoint | Score (P/W/F) | DCR / CIMD | Trailing `/` | CORS (`claude.ai`) | Notes |
| :-: | :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| 1 | **Linear** | `https://mcp.linear.app/mcp` | **9 / 0 / 0** | Pass | Pass | Pass | Full OAuth 2.1 + DCR + CIMD + CORS |
| 2 | **Figma** | `https://mcp.figma.com/mcp` | **9 / 0 / 0** | Pass | Pass | Pass | Full OAuth 2.1 + DCR + CIMD + CORS |
| 3 | **Atlassian (v2)** | `https://mcp.atlassian.com/v2/mcp` | **9 / 0 / 0** | Pass | Pass | Pass | Clean on `/v2/mcp` *(legacy `/v1/mcp` fails RFC 9728)* |
| 4 | **Square** | `https://mcp.squareup.com/mcp` | **9 / 0 / 0** | Pass | Pass | Pass | Full OAuth 2.1 + DCR + CORS |
| 5 | **Canva** | `https://mcp.canva.com/mcp` | **9 / 0 / 0** | Pass | Pass | Pass | Full OAuth 2.1 + DCR + CORS |
| 6 | **Notion** | `https://mcp.notion.com/mcp` | **8 / 1 / 0** | Pass | Warn | Pass | Trailing `/` on RFC 9728 path returns HTTP 404 |
| 7 | **Cloudflare Bindings** | `https://bindings.mcp.cloudflare.com/mcp` | **8 / 1 / 0** | Pass | Warn | Pass | Trailing `/` on RFC 9728 path returns HTTP 404 |
| 8 | **PayPal** | `https://mcp.paypal.com/mcp` | **8 / 1 / 0** | Pass | Warn | Pass | Trailing `/` on RFC 9728 path returns HTTP 404 |
| 9 | **Intercom** | `https://mcp.intercom.com/mcp` | **8 / 1 / 0** | Pass | Warn | Pass | Trailing `/` on RFC 9728 path returns HTTP 404 |
| 10 | **Sentry** | `https://mcp.sentry.dev/mcp` | **8 / 1 / 0** | Pass | Pass | Warn | `OPTIONS` 204 omits `ACAO` for `https://claude.ai` |
| 11 | **Neon** | `https://mcp.neon.tech/mcp` | **8 / 1 / 0** | Pass | Pass | Warn | `OPTIONS` 204 omits `ACAO` for `https://claude.ai` |
| 12 | **PostHog** | `https://mcp.posthog.com/mcp` | **8 / 1 / 0** | Pass | Pass | Warn | `OPTIONS` 401 omits `ACAO` for `https://claude.ai` |
| 13 | **Stripe** | `https://mcp.stripe.com` | **7 / 1 / 0** | Pass | — *(root)* | Warn | `OPTIONS` 204 omits `ACAO` for `https://claude.ai` |
| 14 | **Vercel** | `https://mcp.vercel.com` | **7 / 1 / 0** | Pass | — *(root)* | Warn | `OPTIONS` 204 omits `ACAO` for `https://claude.ai` |
| 15 | **Supabase** | `https://mcp.supabase.com/mcp` | **7 / 2 / 0** | Pass | Warn | Warn | Trailing `/` returns 404 + `OPTIONS` omits `ACAO` |
| 16 | **Zapier** | `https://mcp.zapier.com/api/mcp/mcp` | **7 / 2 / 0** | Pass | Pass | Warn | `401 WWW-Authenticate` omits `resource_metadata` + CORS |
| 17 | **GitHub** | `https://api.githubcopilot.com/mcp` | **8 / 0 / 1** | **Fail** | Pass | Pass | `github.com/login/oauth` advertises RFC 8414 but no DCR or CIMD |
| 18 | **Box** | `https://mcp.box.com/` | **7 / 0 / 1** | **Fail** | — *(root)* | Pass | No DCR or CIMD advertised |
| 19 | **Asana** | `https://mcp.asana.com/v2/mcp` | **6 / 2 / 1** | **Fail** | Warn | Warn | No DCR/CIMD + trailing `/` 404 + `OPTIONS` 401 CORS |
| 20 | **Slack** | `https://mcp.slack.com/mcp` | **5 / 3 / 1** | **Fail** | Warn | Warn | No DCR/CIMD + `resource` mismatch (`mcp.slack.com` vs `/mcp`) + trailing `/` 404 + CORS |

*(Bonus probes: **Hugging Face** at `https://huggingface.co/mcp` scored 8P/1W/0F — full OAuth 2.1 + DCR + CIMD + CORS, with one warning only because it also accepts unauthenticated public `HTTP 200` calls. **Cloudflare Observability** at `https://observability.mcp.cloudflare.com/mcp` matched Bindings at 8P/1W/0F.)*

---

## Three Real-World Patterns Behind the Failures

### 1. Enterprise IdPs still refuse anonymous Dynamic Client Registration
If you've ever wondered why `https://mcp.slack.com/mcp` or `https://api.githubcopilot.com/mcp` works in one first-party app (like VS Code or `claude.ai`) but immediately fails in Codex CLI or a custom MCP client (`openai/codex#17265`), this is why.

Big first-party clients pre-register static OAuth apps with GitHub, Slack, and Microsoft Entra ID out of band. Standard MCP clients relying on RFC 7591 DCR or CIMD hit a wall because `registration_endpoint` simply isn't there.

### 2. The trailing-slash 404 trap is everywhere
41% of path-based endpoints in this sample return `404` if a client appends `/` to the protected-resource discovery URL. Even worse, when clients append `/` to the RFC 8707 `resource` indicator during the authorization handshake against strict IdPs like Microsoft Entra ID, the token request fails outright (`AADSTS9010010`).

Handling both `/mcp` and `/mcp/` on `/.well-known/oauth-protected-resource`—and normalizing trailing slashes on RFC 8707 resource validation—is a 5-line server fix that eliminates an entire class of cross-client auth bugs.

### 3. Desktop CLI works, browser MCP clients break
Almost half the servers (9/20) return `OPTIONS` `204` or `401` without `Access-Control-Allow-Origin` for `https://claude.ai`. That goes completely unnoticed if a team only tests against local desktop/CLI hosts (Claude Code, Cursor, Codex), then breaks the moment someone connects from a browser-based MCP client.

---

## How to Reproduce (or Audit Your Own Server)

You can re-run any row in this table in two seconds with zero installation:

```bash
npx mcp-passport-cli https://mcp.slack.com/mcp
```

Or run it in CI with JSON output (exits `0` on pass/warn, `2` on fail):

```bash
npx mcp-passport-cli doctor https://your-mcp.example.com/mcp --json
```

---

## Need a Workaround for Non-DCR Servers, Daily Disconnects, or Multi-Account Deadlocks?

If you're stuck on:
- **Multi-account lockouts** (`anthropics/claude-code#27302`, 800+ reactions) — unable to connect both a Work and Personal Notion/Gmail/GitHub account because clients key remote MCPs by URL,
- **Daily token disconnects** (`anthropics/claude-code#65036`) — clients failing to auto-refresh rotating OAuth tokens, or
- **Non-DCR IdPs** (`openai/codex#17265`) — Slack, Microsoft Entra ID, GitHub, Box, Asana,

I built **[MCP Passport](https://github.com/henrymeihao/mcp-passport)** (MIT, 1-click deploy on your own Cloudflare Workers free tier) to sit in front of upstream remote MCPs:

- Maps one upstream URL to isolated canonical aliases (`/a/work-notion/mcp`, `/a/personal-notion/mcp`) with automatic tool prefixing (`work_notion_*` vs `personal_notion_*`).
- Keeps upstream tokens AES-256-GCM encrypted in your own Cloudflare KV with single-flight rotating refresh and a 30-minute Cron warmer—authenticate once, share across Claude Code, Codex, Cursor, and `claude.ai`.
- Bridges static OAuth IdPs (Entra ID, Slack, Google, GitHub, Generic OAuth2) behind a standards-compliant MCP OAuth 2.1 + DCR + PKCE facade.
- Enforces optional per-alias fail-closed Read-Only guardrails on both `tools/list` and `tools/call`.

Feedback, corrections on any endpoint URL, and PRs are welcome at [github.com/henrymeihao/mcp-passport](https://github.com/henrymeihao/mcp-passport).
