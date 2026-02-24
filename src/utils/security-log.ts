const SENSITIVE_KEY_PATTERN =
  /(token|authorization|cookie|secret|password|state|session|jwt|access_token|refresh_token)/i;

const REDACTED = "[REDACTED]";

function redactString(value: string): string {
  if (value.length <= 8) {
    return REDACTED;
  }

  return `${value.slice(0, 4)}...${value.slice(-4)}`;
}

export function redactSensitive<T>(value: T): T {
  if (value === null || value === undefined) {
    return value;
  }

  if (Array.isArray(value)) {
    return value.map((item) => redactSensitive(item)) as T;
  }

  if (typeof value === "object") {
    const redactedObject: Record<string, unknown> = {};
    for (const [key, objectValue] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_KEY_PATTERN.test(key)) {
        redactedObject[key] =
          typeof objectValue === "string" ? redactString(objectValue) : REDACTED;
      } else {
        redactedObject[key] = redactSensitive(objectValue);
      }
    }
    return redactedObject as T;
  }

  if (typeof value === "string" && /(Bearer\s+|EAAB|EAAG|EAA|session_token=)/i.test(value)) {
    return redactString(value) as T;
  }

  return value;
}

export function safeJsonStringify(value: unknown): string {
  try {
    return JSON.stringify(redactSensitive(value));
  } catch {
    return JSON.stringify({ message: "Unable to serialize value for logging" });
  }
}

export function logInfo(message: string, meta?: unknown): void {
  if (meta === undefined) {
    console.info(message);
    return;
  }

  console.info(message, safeJsonStringify(meta));
}

export function logWarn(message: string, meta?: unknown): void {
  if (meta === undefined) {
    console.warn(message);
    return;
  }

  console.warn(message, safeJsonStringify(meta));
}

export function logError(message: string, meta?: unknown): void {
  if (meta === undefined) {
    console.error(message);
    return;
  }

  console.error(message, safeJsonStringify(meta));
}
