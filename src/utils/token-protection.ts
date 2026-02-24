import { createCipheriv, createDecipheriv, createHash, randomBytes } from "crypto";

const ENCRYPTION_PREFIX = "enc:v1:";
const ALGORITHM = "aes-256-gcm";

function getEncryptionKey(): Buffer | null {
  const keyInput = process.env.TOKEN_ENCRYPTION_KEY;
  if (!keyInput) {
    return null;
  }

  if (keyInput.length >= 64 && /^[0-9a-f]+$/i.test(keyInput)) {
    return Buffer.from(keyInput.slice(0, 64), "hex");
  }

  if (keyInput.startsWith("base64:")) {
    const decoded = Buffer.from(keyInput.slice("base64:".length), "base64");
    if (decoded.length >= 32) {
      return decoded.subarray(0, 32);
    }
  }

  return createHash("sha256").update(keyInput).digest();
}

function getKeyOrThrow(): Buffer {
  const key = getEncryptionKey();
  if (!key) {
    throw new Error(
      "TOKEN_ENCRYPTION_KEY is required for secure token storage in production"
    );
  }
  return key;
}

export function assertTokenEncryptionConfiguredForProduction(): void {
  if (process.env.NODE_ENV === "production" && !getEncryptionKey()) {
    throw new Error(
      "TOKEN_ENCRYPTION_KEY must be configured in production to protect stored tokens"
    );
  }
}

export function encryptToken(token: string): string {
  const key = getKeyOrThrow();
  const iv = randomBytes(12);
  const cipher = createCipheriv(ALGORITHM, key, iv);
  const encrypted = Buffer.concat([cipher.update(token, "utf8"), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return `${ENCRYPTION_PREFIX}${Buffer.concat([iv, authTag, encrypted]).toString("base64")}`;
}

export function decryptToken(token: string): string {
  if (!token.startsWith(ENCRYPTION_PREFIX)) {
    return token;
  }

  const key = getKeyOrThrow();
  const payload = Buffer.from(token.slice(ENCRYPTION_PREFIX.length), "base64");
  const iv = payload.subarray(0, 12);
  const authTag = payload.subarray(12, 28);
  const encrypted = payload.subarray(28);

  const decipher = createDecipheriv(ALGORITHM, key, iv);
  decipher.setAuthTag(authTag);
  const decrypted = Buffer.concat([decipher.update(encrypted), decipher.final()]);
  return decrypted.toString("utf8");
}

export function maybeEncryptToken(token: string): string {
  const key = getEncryptionKey();
  if (!key) {
    return token;
  }

  const iv = randomBytes(12);
  const cipher = createCipheriv(ALGORITHM, key, iv);
  const encrypted = Buffer.concat([cipher.update(token, "utf8"), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `${ENCRYPTION_PREFIX}${Buffer.concat([iv, authTag, encrypted]).toString("base64")}`;
}

export function maybeDecryptToken(token: string): string {
  if (!token.startsWith(ENCRYPTION_PREFIX)) {
    return token;
  }
  return decryptToken(token);
}
