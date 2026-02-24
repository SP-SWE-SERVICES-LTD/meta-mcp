import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { UserAuthManager } from "../src/utils/user-auth.js";
import { redactSensitive } from "../src/utils/security-log.js";
import { enforceMutationGuard } from "../src/utils/mutation-security.js";
import {
  isAllowedImageContentType,
  isPrivateOrUnsafeIp,
  validateSafeImageUrl,
} from "../src/utils/ssrf-protection.js";

const originalJwtSecret = process.env.JWT_SECRET;
const originalBypassSetting = process.env.META_MCP_ALLOW_UNCONFIRMED_MUTATIONS;

test("rejects missing JWT secret", async () => {
  delete process.env.JWT_SECRET;
  await assert.rejects(
    UserAuthManager.createSessionToken("user_1"),
    /JWT_SECRET must be configured/
  );
});

test("rejects weak JWT secret", async () => {
  process.env.JWT_SECRET = "weak-secret";
  await assert.rejects(
    UserAuthManager.createSessionToken("user_2"),
    /JWT_SECRET is too weak/
  );
});

test("accepts strong JWT secret", async () => {
  process.env.JWT_SECRET = "test-jwt-secret-with-at-least-thirty-two-characters";
  const token = await UserAuthManager.createSessionToken("user_3");
  assert.equal(typeof token, "string");
  assert.ok(token.length > 20);
});

test("redacts token and cookie fields in logs", () => {
  const redacted = redactSensitive({
    accessToken: "EAABabcdefghijklmnopqrstuv",
    cookie: "session_token=abcdef123456",
    oauth_state: "sensitive-state-value",
    nested: { authorization: "Bearer secret-token-value" },
  });

  assert.notEqual(redacted.accessToken, "EAABabcdefghijklmnopqrstuv");
  assert.notEqual(redacted.cookie, "session_token=abcdef123456");
  assert.notEqual(redacted.oauth_state, "sensitive-state-value");
  assert.notEqual(redacted.nested.authorization, "Bearer secret-token-value");
});

test("blocks unsafe SSRF URL patterns", async () => {
  const nonHttps = await validateSafeImageUrl("http://example.com/image.jpg");
  const localhost = await validateSafeImageUrl("https://localhost/image.png");
  const privateIp = await validateSafeImageUrl("https://127.0.0.1/image.png");

  assert.equal(nonHttps.ok, false);
  assert.equal(localhost.ok, false);
  assert.equal(privateIp.ok, false);
});

test("validates IP classes and content types", () => {
  assert.equal(isPrivateOrUnsafeIp("10.0.0.1"), true);
  assert.equal(isPrivateOrUnsafeIp("172.20.10.5"), true);
  assert.equal(isPrivateOrUnsafeIp("192.168.1.100"), true);
  assert.equal(isPrivateOrUnsafeIp("8.8.8.8"), false);

  assert.equal(isAllowedImageContentType("image/jpeg"), true);
  assert.equal(isAllowedImageContentType("image/webp; charset=utf-8"), true);
  assert.equal(isAllowedImageContentType("text/html"), false);
});

test("enforces confirm=true for mutating operations", () => {
  delete process.env.META_MCP_ALLOW_UNCONFIRMED_MUTATIONS;

  const blocked = enforceMutationGuard({
    toolName: "delete_campaign",
    confirm: false,
    target: "123",
  });

  assert.equal(blocked.allowed, false);
  assert.equal(blocked.response?.isError, true);
});

test("supports mutation dry-run mode", () => {
  delete process.env.META_MCP_ALLOW_UNCONFIRMED_MUTATIONS;

  const dryRun = enforceMutationGuard({
    toolName: "update_campaign",
    confirm: true,
    dryRun: true,
    payload: { status: "PAUSED" },
  });

  assert.equal(dryRun.allowed, true);
  assert.equal(dryRun.dryRun, true);
  assert.ok(dryRun.response?.content[0].text.includes("dry_run"));
});

test("rejects query token auth patterns in routes", () => {
  const dashboardPath = path.join(process.cwd(), "api", "dashboard.ts");
  const callbackPath = path.join(process.cwd(), "api", "auth", "callback.ts");
  const dashboardSource = fs.readFileSync(dashboardPath, "utf8");
  const callbackSource = fs.readFileSync(callbackPath, "utf8");

  assert.equal(/req\.query\.token/.test(dashboardSource), false);
  assert.equal(/\?token=/.test(dashboardSource), false);
  assert.equal(/\?token=/.test(callbackSource), false);
  assert.equal(/res\.redirect\(302,\s*`?\/api\/dashboard`?\)/.test(callbackSource), true);
});

test.after(() => {
  if (originalJwtSecret === undefined) {
    delete process.env.JWT_SECRET;
  } else {
    process.env.JWT_SECRET = originalJwtSecret;
  }

  if (originalBypassSetting === undefined) {
    delete process.env.META_MCP_ALLOW_UNCONFIRMED_MUTATIONS;
  } else {
    process.env.META_MCP_ALLOW_UNCONFIRMED_MUTATIONS = originalBypassSetting;
  }
});
