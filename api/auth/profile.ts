import { NextApiRequest, NextApiResponse } from 'next';
import { UserAuthManager } from '../../src/utils/user-auth.js';
import { authenticateRequest } from '../../src/utils/request-auth.js';
import { logError } from '../../src/utils/security-log.js';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'GET') {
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
        message: 'Please login to access your profile'
      });
    }

    // Return user profile
    const userTokens = await UserAuthManager.getUserTokens(user.userId);
    res.status(200).json({
      success: true,
      user: {
        id: user.userId,
        name: user.name,
        email: user.email,
        metaUserId: user.metaUserId,
        createdAt: user.createdAt,
        lastUsed: user.lastUsed,
      },
      mcpEndpoint: `https://${req.headers.host}/api/mcp`,
      tokenStatus: {
        hasToken: !!userTokens?.accessToken,
        expiration: user.tokenExpiration ?? null,
        isExpired: user.tokenExpiration ? new Date() > user.tokenExpiration : false,
      }
    });
  } catch (error) {
    logError('Profile error', { error });
    res.status(500).json({
      success: false,
      error: 'Failed to get profile',
      message: error instanceof Error ? error.message : 'Unknown error'
    });
  }
}
