# Hardening Plan: Production MCP Automation Safety

## Assumptions
- Mutation functionality remains enabled.
- Primary risk is autonomous or semi-autonomous execution against production ad assets.
- Preference is explicit controls with low operational surprise.

## Phase 1 (Today): Highest Risk Reduction, Minimal Breakage

| Item | Effort | Blast Radius | Outcome |
|---|---|---|---|
| Enforce strong `JWT_SECRET` with fail-fast startup | S | Medium | Prevents forgery from default/weak secrets |
| Remove query-param session token auth | S | Medium | Eliminates token leakage via URL/referrer/history |
| Redact/remove sensitive auth logs | M | Low | Reduces token/state/cookie exposure in logs |
| Stop returning raw OAuth access tokens in tool output | S | Medium | Reduces credential leakage in MCP transcripts |
| Remove `localStorage`/HTML token exposure; use HttpOnly cookie path | M | Medium | Mitigates browser token theft vectors |
| Add SSRF guardrails for image URL ingestion | M | Medium | Blocks internal network fetch abuse and oversized payloads |
| Add mutation guardrails (`confirm: true`, optional `dry_run`) | M | High | Adds explicit safety barrier for agent-driven writes |
| Add structured mutation audit logs | S | Low | Adds operational traceability for writes |
| Add token-at-rest protection hooks + production key requirement | M | Medium | Reduces plaintext token exposure in storage |
| Add targeted security regression tests | M | Low | Prevents immediate security regressions |

Phase 1 status: Implemented in this change set.

## Phase 2 (This Week): Stronger Controls and Policy

| Item | Effort | Blast Radius | Outcome |
|---|---|---|---|
| Introduce role/intent policy layer for mutating tools (allowlist per tool/object/account) | M | High | Constrains automation to approved operations |
| Add per-tool/account mutation rate limits and circuit-breaker | M | Medium | Limits runaway spend/change amplification |
| Add dual-control mode for destructive ops (human approval queue) | M | High | Prevents single-agent destructive actions |
| Add stricter outbound egress controls (network-level SSRF backstop) | M | Medium | Enforces infra-layer SSRF defense in depth |
| Centralize structured audit logs to SIEM with immutable retention | M | Low | Improves incident investigation and compliance |
| Replace broad debug logging with policy-driven log levels | S | Low | Reduces accidental future sensitive logging |
| Add secret rotation policy and short-lived token usage docs/runbook | S | Medium | Lowers blast radius of credential exposure |

## Phase 3 (Later): Architectural Hardening

| Item | Effort | Blast Radius | Outcome |
|---|---|---|---|
| Split control-plane (policy/approval) from execution-plane (Meta API calls) | L | High | Limits direct mutation authority in agent runtime |
| Move tokens to dedicated secret manager/KMS-backed envelope encryption | M | Medium | Stronger key governance and revocation posture |
| Add signed action plans for autonomous workflows (plan hash + policy attest) | L | Medium | Improves non-repudiation and replay resistance |
| Add per-tenant/actor RBAC + scoped credentials | L | High | Prevents cross-tenant or over-scoped mutation risk |
| Continuous dependency provenance verification in CI/CD | M | Low | Reduces supply-chain execution risk |
| Full threat-model + tabletop incident exercise for automation misuse scenarios | M | Low | Improves readiness for abuse/failure conditions |

## Compatibility and Migration Notes
- Mutating tools now require explicit `confirm: true` by default.
- Transitional bypass is available via `META_MCP_ALLOW_UNCONFIRMED_MUTATIONS=true` (temporary migration aid only).
- `dry_run: true` is available on major mutations to support safe client migration and planning.
- Production deployments must provide:
  - Strong `JWT_SECRET`
  - `TOKEN_ENCRYPTION_KEY` (for encrypted token persistence)
