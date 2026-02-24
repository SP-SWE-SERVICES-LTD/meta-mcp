import { UserAuthManager, type UserSession } from "./user-auth.js";

export interface RequestAuthHeaders {
  authorization?: string | null;
  cookie?: string | null;
}

function parseCookieHeader(cookieHeader: string | null | undefined): Map<string, string> {
  const cookieMap = new Map<string, string>();
  if (!cookieHeader) {
    return cookieMap;
  }

  cookieHeader.split(";").forEach((cookie) => {
    const [name, ...valueParts] = cookie.trim().split("=");
    if (name && valueParts.length > 0) {
      cookieMap.set(name, valueParts.join("="));
    }
  });

  return cookieMap;
}

export function getSessionTokenFromCookie(cookieHeader: string | null | undefined): string | null {
  const cookieMap = parseCookieHeader(cookieHeader);
  return cookieMap.get("session_token") || null;
}

export async function authenticateRequest(
  headers: RequestAuthHeaders
): Promise<UserSession | null> {
  if (headers.authorization) {
    const userFromAuthHeader = await UserAuthManager.authenticateUser(
      headers.authorization
    );
    if (userFromAuthHeader) {
      return userFromAuthHeader;
    }
  }

  const sessionToken = getSessionTokenFromCookie(headers.cookie);
  if (!sessionToken) {
    return null;
  }

  const decoded = await UserAuthManager.verifySessionToken(sessionToken);
  if (!decoded) {
    return null;
  }

  return UserAuthManager.getUserSession(decoded.userId);
}
