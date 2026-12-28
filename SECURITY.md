# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `mcp-passport` (such as OAuth redirect bypass, cross-alias token leakage, policy bypass, or SSRF), please report it privately to the repository maintainer instead of opening a public issue.

## Deployment Security Checklist

1. Generate two **distinct** high-entropy secrets (`openssl rand -hex 32`) for `OWNER_LOGIN_SECRET` and `VAULT_ENCRYPTION_KEY`.
2. Keep `ALLOW_PRIVATE_UPSTREAM_FOR_TESTS` unset (or `false`) and `ALLOW_INSECURE_LOCAL_ORIGIN` unset (or `false`) in production.
3. Restrict `ALLOWED_REDIRECT_ORIGINS` and `ALLOWED_MCP_ORIGINS` to the exact AI clients you actually use.
4. Set `ALLOW_LOOPBACK_REDIRECTS=false` if you only connect hosted web clients (`claude.ai`, `chatgpt.com`).
5. Rotate `AUTH_EPOCH` (e.g., `1` -> `2`) whenever you want to invalidate every issued downstream token and admin session immediately.
