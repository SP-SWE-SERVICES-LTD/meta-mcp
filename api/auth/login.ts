import { NextApiRequest, NextApiResponse } from 'next';
import { UserAuthManager } from '../../src/utils/user-auth.js';
import { logError, logInfo } from '../../src/utils/security-log.js';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'GET') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  try {
    // Generate OAuth state for CSRF protection
    const state = await UserAuthManager.generateOAuthState();
    logInfo('Generated OAuth state for login request');
    
    // Store state in a secure cookie for validation later
    const isProduction = req.headers.host?.includes('vercel.app') || req.headers.host?.includes('netlify.app');
    
    // Different cookie settings for different environments
    const cookieOptions = isProduction 
      ? `HttpOnly; Secure; SameSite=Lax; Max-Age=600; Path=/`
      : `HttpOnly; SameSite=Lax; Max-Age=600; Path=/`;
    
    logInfo('Setting OAuth state cookie', { isProduction, host: req.headers.host });
    
    res.setHeader('Set-Cookie', [
      `oauth_state=${state}; ${cookieOptions}`, // 10 minutes
    ]);

    // Generate Meta OAuth URL
    const authUrl = UserAuthManager.generateMetaOAuthUrl(state);

    // Return the authorization URL
    res.status(200).json({
      success: true,
      authUrl: authUrl,
      message: 'Redirect user to this URL to begin OAuth flow'
    });
  } catch (error) {
    logError('OAuth login error', { error });
    res.status(500).json({
      success: false,
      error: 'Failed to generate authorization URL',
      message: error instanceof Error ? error.message : 'Unknown error'
    });
  }
}
