import { lookup } from "dns/promises";
import { isIP } from "net";
import { URL } from "url";

const BLOCKED_HOSTNAMES = new Set(["localhost", "localhost.localdomain"]);
const ALLOWED_IMAGE_CONTENT_TYPES = new Set([
  "image/jpeg",
  "image/png",
  "image/gif",
  "image/webp",
]);

export interface UrlValidationResult {
  ok: boolean;
  reason?: string;
}

export function isPrivateOrUnsafeIp(ipAddress: string): boolean {
  const ipVersion = isIP(ipAddress);
  if (ipVersion === 4) {
    const octets = ipAddress.split(".").map((part) => Number(part));
    const [a, b] = octets;

    if (a === 10) return true;
    if (a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 0) return true;

    return false;
  }

  if (ipVersion === 6) {
    const normalized = ipAddress.toLowerCase();
    return (
      normalized === "::1" ||
      normalized.startsWith("fc") ||
      normalized.startsWith("fd") ||
      normalized.startsWith("fe80") ||
      normalized === "::"
    );
  }

  return true;
}

export async function validateSafeImageUrl(imageUrl: string): Promise<UrlValidationResult> {
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(imageUrl);
  } catch {
    return { ok: false, reason: "Invalid URL format" };
  }

  if (parsedUrl.protocol !== "https:") {
    return { ok: false, reason: "Only HTTPS image URLs are allowed" };
  }

  const hostname = parsedUrl.hostname.toLowerCase();
  if (BLOCKED_HOSTNAMES.has(hostname)) {
    return { ok: false, reason: "Localhost URLs are not allowed" };
  }

  if (isIP(hostname) && isPrivateOrUnsafeIp(hostname)) {
    return { ok: false, reason: "Private, loopback, or link-local IPs are not allowed" };
  }

  try {
    const resolved = await lookup(hostname, { all: true, verbatim: true });
    if (resolved.length === 0) {
      return { ok: false, reason: "Unable to resolve host" };
    }

    for (const entry of resolved) {
      if (isPrivateOrUnsafeIp(entry.address)) {
        return {
          ok: false,
          reason: "URL resolves to a private, loopback, or link-local IP address",
        };
      }
    }
  } catch {
    return { ok: false, reason: "Unable to resolve URL host" };
  }

  return { ok: true };
}

export function isAllowedImageContentType(contentTypeHeader: string | null): boolean {
  if (!contentTypeHeader) {
    return false;
  }

  const contentType = contentTypeHeader.split(";")[0].trim().toLowerCase();
  return ALLOWED_IMAGE_CONTENT_TYPES.has(contentType);
}

export function getImageDownloadLimits() {
  const maxBytesFromEnv = Number(process.env.META_IMAGE_MAX_DOWNLOAD_BYTES);
  const timeoutMsFromEnv = Number(process.env.META_IMAGE_DOWNLOAD_TIMEOUT_MS);

  return {
    maxBytes:
      Number.isFinite(maxBytesFromEnv) && maxBytesFromEnv > 0
        ? maxBytesFromEnv
        : 10 * 1024 * 1024,
    timeoutMs:
      Number.isFinite(timeoutMsFromEnv) && timeoutMsFromEnv > 0
        ? timeoutMsFromEnv
        : 10_000,
  };
}
