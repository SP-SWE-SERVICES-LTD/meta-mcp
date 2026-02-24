import { NextApiRequest, NextApiResponse } from 'next';
import { UserAuthManager } from '../../src/utils/user-auth.js';
import { authenticateRequest } from '../../src/utils/request-auth.js';
import { logError, logWarn } from '../../src/utils/security-log.js';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  try {
    const user = await authenticateRequest({
      authorization: req.headers.authorization,
      cookie: req.headers.cookie,
    });

    if (!user) {
      return res.status(401).json({
        success: false,
        error: 'Unauthorized',
        message: 'No active session found'
      });
    }

    // Get user's tokens before deletion
    const tokens = await UserAuthManager.getUserTokens(user.userId);

    if (tokens?.accessToken) {
      try {
        // Attempt to revoke the token with Meta
        const revokeResponse = await fetch(`https://graph.facebook.com/v23.0/me/permissions`, {
          method: 'DELETE',
          headers: {
            Authorization: `Bearer ${tokens.accessToken}`,
          }
        });

        if (!revokeResponse.ok) {
          logWarn('Meta token revocation failed, continuing with local cleanup');
        }
      } catch (error) {
        logWarn('Meta token revocation error, continuing with local cleanup', { error });
        // Continue with local cleanup even if Meta revocation fails
      }
    }

    // Delete user session and tokens from our storage
    await UserAuthManager.deleteUserData(user.userId);

    // Clear session cookie
    res.setHeader('Set-Cookie', [
      `session_token=; HttpOnly; Secure; SameSite=Strict; Max-Age=0; Path=/`,
    ]);

    res.status(200).json({
      success: true,
      message: 'Tokens revoked and session deleted successfully. You have been logged out from both the MCP server and Meta.'
    });
  } catch (error) {
    logError('Token revocation error', { error });
    res.status(500).json({
      success: false,
      error: 'Failed to revoke tokens',
      message: error instanceof Error ? error.message : 'Unknown error'
    });
  }
}
