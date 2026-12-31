# Official Remote MCP OAuth 2.1 Live Scorecard

*Auto-updated weekly via GitHub Actions using `mcp-passport-cli v0.2.0` · Last live probe: **2026-12-30** (`2026-12-30T14:52:25.748Z`)*

> Interactive dashboard: **[Live Scorecard Page](https://henrymeihao.github.io/mcp-passport/scorecard/)** · Machine-readable data: [latest.json](./latest.json) · Server list: [scorecard/servers.json](../../scorecard/servers.json)

## Snapshot Summary

- **Clean Pass (0 fails, 0 warns):** **4 / 20** (20%)
- **Warnings Only (interoperability traps):** **12 / 20** (60%)
- **Hard Failures (missing discovery / DCR / CIMD):** **4 / 20** (20%)
- **Missing DCR / CIMD:** 4 / 20 endpoints
- **Trailing-Slash Trap (`/.well-known/.../mcp/`):** 7 / 17 path-based endpoints
- **Browser CORS Preflight Gaps (`claude.ai`):** 10 / 20 endpoints
- **Streamable-HTTP GET / 405 `Allow` Gaps:** 1 / 20 endpoints

## Live Results Table

| # | Platform | Endpoint | Score (P/W/F) | DCR / CIMD | Trailing `/` | CORS | GET / 405 | Context Tax | Notes |
| :-: | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| 1 | **Linear** | `https://mcp.linear.app/mcp` | **10 / 0 / 0** | Pass | Pass | Pass | Pass | — | All checks passed cleanly |
| 2 | **Atlassian (v2)** | `https://mcp.atlassian.com/v2/mcp` | **10 / 0 / 0** | Pass | Pass | Pass | Pass | — | All checks passed cleanly |
| 3 | **Square** | `https://mcp.squareup.com/mcp` | **10 / 0 / 0** | Pass | Pass | Pass | Pass | — | All checks passed cleanly |
| 4 | **Canva** | `https://mcp.canva.com/mcp` | **10 / 0 / 0** | Pass | Pass | Pass | Pass | — | All checks passed cleanly |
| 5 | **Figma** | `https://mcp.figma.com/mcp` | **9 / 1 / 0** | Pass | Pass | Pass | Warn | — | GET/405 Allow gap |
| 6 | **Notion** | `https://mcp.notion.com/mcp` | **9 / 1 / 0** | Pass | Warn | Pass | Pass | — | Trailing `/` 404 |
| 7 | **PayPal** | `https://mcp.paypal.com/mcp` | **9 / 1 / 0** | Pass | Warn | Pass | Pass | — | Trailing `/` 404 |
| 8 | **Intercom** | `https://mcp.intercom.com/mcp` | **9 / 1 / 0** | Pass | Warn | Pass | Pass | — | Trailing `/` 404 |
| 9 | **Sentry** | `https://mcp.sentry.dev/mcp` | **9 / 1 / 0** | Pass | Pass | Warn | Pass | — | CORS preflight gap |
| 10 | **Neon** | `https://mcp.neon.tech/mcp` | **9 / 1 / 0** | Pass | Pass | Warn | Pass | — | CORS preflight gap |
| 11 | **PostHog** | `https://mcp.posthog.com/mcp` | **9 / 1 / 0** | Pass | Pass | Warn | Pass | — | CORS preflight gap |
| 12 | **Stripe** | `https://mcp.stripe.com` | **8 / 1 / 0** | Pass | — | Warn | Pass | — | CORS preflight gap |
| 13 | **Vercel** | `https://mcp.vercel.com` | **8 / 1 / 0** | Pass | — | Warn | Pass | — | CORS preflight gap |
| 14 | **Cloudflare Bindings** | `https://bindings.mcp.cloudflare.com/mcp` | **8 / 2 / 0** | Pass | Warn | Warn | Pass | — | Trailing `/` 404 · CORS preflight gap |
| 15 | **Supabase** | `https://mcp.supabase.com/mcp` | **8 / 2 / 0** | Pass | Warn | Warn | Pass | — | Trailing `/` 404 · CORS preflight gap |
| 16 | **Zapier** | `https://mcp.zapier.com/api/mcp/mcp` | **8 / 2 / 0** | Pass | Pass | Warn | Pass | — | 401 challenge gap · CORS preflight gap |
| 17 | **GitHub** | `https://api.githubcopilot.com/mcp` | **9 / 0 / 1** | **Fail** | Pass | Pass | Pass | — | No DCR/CIMD |
| 18 | **Box** | `https://mcp.box.com/` | **8 / 0 / 1** | **Fail** | — | Pass | Pass | — | No DCR/CIMD |
| 19 | **Asana** | `https://mcp.asana.com/v2/mcp` | **7 / 2 / 1** | **Fail** | Warn | Warn | Pass | — | Trailing `/` 404 · No DCR/CIMD · CORS preflight gap |
| 20 | **Slack** | `https://mcp.slack.com/mcp` | **6 / 3 / 1** | **Fail** | Warn | Warn | Pass | — | RFC 9728 mismatch · Trailing `/` 404 · No DCR/CIMD |

## Reproduce Locally or Use in Your Own CI

```bash
# Diagnose any single endpoint in 2 seconds (zero install)
npx mcp-passport-cli https://mcp.slack.com/mcp

# Use as a CI quality gate in GitHub Actions
npx mcp-passport-cli doctor https://your-mcp.example.com/mcp --fail-on fail --markdown >> "$GITHUB_STEP_SUMMARY"

# Re-run this entire 20-server benchmark
npx mcp-passport-cli doctor --file scorecard/servers.json --format markdown --fail-on never
```

Want to add an official remote MCP endpoint or correct a URL? Edit [`scorecard/servers.json`](../../scorecard/servers.json) and open a PR.
