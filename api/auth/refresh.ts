import { NextApiRequest, NextApiResponse } from 'next';
import { UserAuthManager } from '../../src/utils/user-auth.js';
import { authenticateRequest } from '../../src/utils/request-auth.js';
import { logError } from '../../src/utils/security-log.js';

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
        message: 'Please login to refresh your tokens'
      });
    }

    // Attempt to refresh the user's tokens
    const refreshSuccess = await UserAuthManager.refreshUserToken(user.userId);

    if (!refreshSuccess) {
      return res.status(400).json({
        success: false,
        error: 'Token refresh failed',
        message: 'Unable to refresh your Meta access token. You may need to re-authenticate.'
      });
    }

    // Get updated token information
    const updatedTokens = await UserAuthManager.getUserTokens(user.userId);

    res.status(200).json({
      success: true,
      message: 'Tokens refreshed successfully',
      tokenInfo: {
        hasToken: !!updatedTokens?.accessToken,
        tokenType: updatedTokens?.tokenType,
        updatedAt: new Date().toISOString(),
      }
    });
  } catch (error) {
    logError('Token refresh error', { error });
    res.status(500).json({
      success: false,
      error: 'Failed to refresh tokens',
      message: error instanceof Error ? error.message : 'Unknown error'
    });
  }
}
