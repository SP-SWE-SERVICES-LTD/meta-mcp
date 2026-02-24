# Security Audit: Meta Ads MCP Production Hardening

## Scope
- Repository: `SP-SWE-SERVICES-LTD/meta-mcp`
- Audit date: 2026-02-24
- Baseline reviewed for evidence: commit `2220b1415e7a7c29cbaa4ce2f998e1435af02604` (pre-phase-1 hardening)
- Threat model focus: autonomous agent workflow with mutation permissions (campaign/ad/audience/creative lifecycle)

## Findings Summary
| ID | Severity | Finding | Status |
|---|---|---|---|
| F-01 | Critical | Default JWT secret fallback enables token forgery | Fixed in Phase 1 |
| F-02 | High | Session token leakage via query parameter flow | Fixed in Phase 1 |
| F-03 | High | Sensitive logs leak cookies/state/session context | Fixed in Phase 1 |
| F-04 | High | OAuth tools return raw access tokens | Fixed in Phase 1 |
| F-05 | High | Session token exposed in HTML and `localStorage` | Fixed in Phase 1 |
| F-06 | High | SSRF risk in image URL ingestion | Fixed in Phase 1 |
| F-07 | High | Mutation tools lacked explicit confirmation guardrails | Fixed in Phase 1 |
| F-08 | High | Plaintext token persistence in storage/config paths | Partially fixed in Phase 1 |
| F-09 | Medium | Supply-chain/runtime install flow used unpinned package execution | Partially fixed in Phase 1 |

---

## F-01: Default JWT Secret Fallback Enables Token Forgery
- Severity: `Critical`
- Risk: Any actor aware of the default secret can forge valid session JWTs and impersonate users.
- Exploit path:
1. Deploy service without `JWT_SECRET`.
2. Forge HS256 token signed with known fallback value.
3. Use forged token against authenticated API/MCP paths.
- Evidence:
  - `src/utils/user-auth.ts:152` (`process.env.JWT_SECRET || 'your-secret-key-change-in-production'`)
  - `src/utils/user-auth.ts:172-178` (token signing with fallback-derived secret)
  - `src/utils/user-auth.ts:188-189` (verification with same fallback)
- Remediation:
  - Removed fallback.
  - Added fail-fast validation requiring strong secret length/quality.
  - Added tests for missing/weak secret rejection.
- Needs manual verification:
  - Verify deployment environment injects strong `JWT_SECRET` in all environments.

## F-02: Session Token Leakage via Query Parameters
- Severity: `High`
- Risk: Session tokens in URLs leak via browser history, logs, analytics/referrer headers.
- Exploit path:
1. OAuth callback redirects to dashboard with `?token=...`.
2. Token appears in logs/history/referrer.
3. Reuse token to authenticate.
- Evidence:
  - `api/auth/callback.ts:121-122` (redirect included `?token=${sessionToken}`)
  - `api/dashboard.ts:13-20` (accepted token from query string)
- Remediation:
  - Removed query-token redirect and query-token auth path.
  - Cookie/header auth only.
  - Added route-level regression tests for query-token rejection.
- Needs manual verification:
  - Confirm edge/proxy/CDN logs do not preserve historic leaked query strings.

## F-03: Sensitive Logging Leaked Cookie/State/Session Context
- Severity: `High`
- Risk: Logs could expose session material and OAuth state values, increasing account takeover and CSRF bypass risk.
- Exploit path:
1. Sensitive values emitted to logs.
2. Logs accessible to operators or compromised log sink.
3. Replay/exploitation using leaked data.
- Evidence:
  - `api/auth/callback.ts:47-53` (logged `receivedState`, `cookieState`, `allCookies`, full cookie map)
  - `api/auth/callback.ts:59-65` (debug response echoed cookie state/cookies)
  - `api/auth/callback.ts:109-114` (logged session token preview/cookie settings)
  - `api/dashboard.ts:21-34` (logged cookies and query token info)
  - `api/auth/login.ts:13` (logged OAuth state)
  - `src/index.ts:43` (logged token prefix)
- Remediation:
  - Added centralized redaction helper (`src/utils/security-log.ts`).
  - Replaced sensitive logs and reduced auth-path log verbosity.
- Needs manual verification:
  - Confirm external log processors don’t retain pre-fix raw logs indefinitely.

## F-04: OAuth Tools Returned Raw Access Tokens
- Severity: `High`
- Risk: MCP tool output can be captured by agent transcripts/tool telemetry, leaking production credentials.
- Exploit path:
1. Agent invokes OAuth token exchange tool.
2. Tool response includes raw `access_token`.
3. Token exfiltrated from transcript/history.
- Evidence:
  - `src/tools/oauth.ts:79` (`access_token: result.accessToken`)
  - `src/tools/oauth.ts:136` (`access_token: result.accessToken`)
  - `src/tools/oauth.ts:198` (`access_token: result.accessToken`)
- Remediation:
  - Replaced raw token output with masked preview + redacted marker.
- Needs manual verification:
  - Confirm any downstream prompt logging also redacts tool outputs.

## F-05: Session Token in `localStorage` and Rendered HTML
- Severity: `High`
- Risk: XSS, extension compromise, or shoulder surfing can steal tokens from DOM/script/localStorage.
- Exploit path:
1. Dashboard renders session token in HTML/JS config.
2. Token persisted in `localStorage`.
3. Any script execution context can read and exfiltrate.
- Evidence:
  - `api/dashboard.ts:377-380` (displayed token preview in UI)
  - `api/dashboard.ts:399-400` (embedded full bearer token in config example)
  - `api/dashboard.ts:432` (`localStorage.setItem('sessionToken', ...)`)
  - `api/dashboard.ts:458-459` (embedded token in clipboard config template)
  - `api/dashboard.ts:478` (inline auth header bearer token)
  - `api/index.ts:287` (auth check used `localStorage` token)
- Remediation:
  - Removed localStorage/session-token rendering.
  - Shifted browser auth flow to HttpOnly cookie + server-side auth checks.
- Needs manual verification:
  - Confirm CSP and XSS protections are in place for hosted frontend routes.

## F-06: SSRF Risk from Arbitrary Image URL Fetch/Upload
- Severity: `High`
- Risk: Agent-triggered URL fetch could hit internal metadata/private services or download oversized/malicious payloads.
- Exploit path:
1. Submit attacker-controlled `image_url`.
2. Server fetches arbitrary host without host/IP/scheme validation.
3. Internal probing, data exfiltration, or resource exhaustion.
- Evidence:
  - `src/meta-client.ts:922` (`fetch(imageUrl)` with no safety checks)
  - `src/meta-client.ts:930-933` (reads full body into memory, trusts content-type)
  - No private IP/localhost/HTTPS/content-type/size guard in upload path.
- Remediation:
  - Added `src/utils/ssrf-protection.ts` with:
    - HTTPS-only enforcement
    - localhost/private/link-local blocklists
    - DNS resolution checks
    - image content-type allowlist
    - size/timeout limits
  - Enforced in `uploadImageFromUrl`.
- Needs manual verification:
  - Validate outbound network egress policy at infrastructure layer.
  - Validate DNS-rebinding resistance in runtime/network stack.

## F-07: Mutation Tools Lacked Explicit Guardrails
- Severity: `High`
- Risk: Autonomous agent or prompt injection could trigger irreversible writes with no explicit operator confirmation.
- Exploit path:
1. Tool called with mutating parameters.
2. Mutation executes immediately.
3. Campaign/ad/audience changes or deletions occur unintentionally.
- Evidence:
  - `src/types/mcp-tools.ts:19-116` (mutation schemas lacked `confirm`/`dry_run`)
  - `src/tools/campaigns.ts:135-138,213-214,253,293` (immediate mutations)
  - `api/mcp.ts:385-447,475-520,548-567,600-619` (mutation endpoints without explicit guard)
- Remediation:
  - Added shared guard (`src/utils/mutation-security.ts`) requiring `confirm: true`.
  - Added optional `dry_run: true` to major mutation schemas and handlers.
  - Added structured mutation audit logging.
  - Added compatibility bypass env for staged rollout.
- Needs manual verification:
  - Confirm all external wrappers/clients now send `confirm: true` intentionally.

## F-08: Plaintext Token Persistence Risk in Storage/Config
- Severity: `High`
- Risk: Token theft from Redis/KV records or local config files enables full account/API misuse.
- Exploit path:
1. Tokens stored in plaintext in session/token records and local app config.
2. Storage or endpoint compromise exposes raw credentials.
3. Credentials reused against Meta APIs.
- Evidence:
  - `src/utils/user-auth.ts:136-137` (session model included access/refresh token fields)
  - `src/utils/user-auth.ts:204-208` (stored full session object)
  - `src/utils/user-auth.ts:230-238` (stored token object without encryption)
  - `scripts/setup-mcp.js:206-211,226-228` (writes `META_ACCESS_TOKEN` into local Claude config env)
- Remediation:
  - Removed session-token persistence of access/refresh tokens.
  - Added optional AES-GCM token encryption-at-rest helper for stored token records.
  - Added production requirement for encryption key.
- Needs manual verification:
  - Confirm `TOKEN_ENCRYPTION_KEY` is deployed in production.
  - Confirm host filesystem permissions and endpoint hardening for local config paths.

## F-09: Supply-Chain / Runtime Install Flow Risk
- Severity: `Medium`
- Risk: Unpinned package install/execute may run unexpected package version or lifecycle scripts.
- Exploit path:
1. Setup flow executes `npm install -g meta-ads-mcp` and `npx -y meta-ads-mcp`.
2. Registry compromise/typosquat/version drift causes untrusted code execution.
- Evidence:
  - `scripts/setup-mcp.js:217` (global install unpinned)
  - `scripts/setup-mcp.js:225` (npx invocation unpinned)
  - `scripts/setup-mcp.js` pre-fix did not disable install scripts.
- Remediation:
  - Pinned install/execution to explicit package version from local manifest.
  - Added `--ignore-scripts` for global install path.
- Needs manual verification:
  - Add provenance/signature verification policy in CI/release process.
  - Validate private registry pinning or npm provenance requirements.

---

## Residual Risk Notes
- MCP server still executes broad mutation capabilities by design; guardrails reduce accidental misuse but do not provide tenant-level RBAC.
- Existing verbose debug logs in non-auth tool paths should continue to be reviewed to avoid future sensitive data exposure.
- Infrastructure controls (WAF, egress policy, secret rotation, log retention/access controls) remain critical for full production posture.
