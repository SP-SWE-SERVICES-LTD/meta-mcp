import { redactSensitive } from "./security-log.js";

export interface MutationGuardOptions {
  toolName: string;
  confirm?: boolean;
  dryRun?: boolean;
  userId?: string;
  target?: string;
  payload?: unknown;
}

export interface MutationGuardResult {
  allowed: boolean;
  dryRun: boolean;
  response?: {
    content: Array<{ type: "text"; text: string }>;
    isError?: boolean;
  };
}

type MutationStatus = "blocked" | "dry_run" | "success" | "failed";

const CONFIRM_BYPASS_ENV = "META_MCP_ALLOW_UNCONFIRMED_MUTATIONS";

function jsonResponse(payload: unknown, isError = false) {
  return {
    content: [{ type: "text" as const, text: JSON.stringify(payload, null, 2) }],
    ...(isError ? { isError: true } : {}),
  };
}

function shouldRequireConfirm(): boolean {
  return process.env[CONFIRM_BYPASS_ENV] !== "true";
}

export function writeMutationAuditLog(
  event: MutationGuardOptions & { status: MutationStatus; error?: unknown }
): void {
  const record = redactSensitive({
    event_type: "mutation_audit",
    timestamp: new Date().toISOString(),
    tool: event.toolName,
    status: event.status,
    actor: event.userId ?? "unknown",
    target: event.target,
    dry_run: !!event.dryRun,
    payload: event.payload,
    error: event.error,
  });

  console.info(JSON.stringify(record));
}

export function enforceMutationGuard(options: MutationGuardOptions): MutationGuardResult {
  if (shouldRequireConfirm() && options.confirm !== true) {
    writeMutationAuditLog({ ...options, status: "blocked" });
    return {
      allowed: false,
      dryRun: false,
      response: jsonResponse(
        {
          success: false,
          error: "Explicit confirmation required for mutating operations",
          tool: options.toolName,
          required_input: { confirm: true },
          compatibility_note:
            "Set META_MCP_ALLOW_UNCONFIRMED_MUTATIONS=true temporarily to bypass while migrating clients.",
        },
        true
      ),
    };
  }

  if (options.dryRun === true) {
    writeMutationAuditLog({ ...options, status: "dry_run" });
    return {
      allowed: true,
      dryRun: true,
      response: jsonResponse({
        success: true,
        dry_run: true,
        tool: options.toolName,
        message: "Dry run enabled. No mutation was executed.",
        target: options.target,
        proposed_payload: redactSensitive(options.payload),
      }),
    };
  }

  return {
    allowed: true,
    dryRun: false,
  };
}
