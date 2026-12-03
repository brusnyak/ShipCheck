import { logger } from '../logger';

import type { NextFunction, Request, Response } from 'express';
import { getApp, getApps, initializeApp } from 'firebase-admin/app';
import { getAuth, type DecodedIdToken } from 'firebase-admin/auth';
import firebaseConfig from '../../../firebase-applet-config.json' with { type: 'json' };

const isConfigured =
  Boolean(firebaseConfig.projectId) &&
  firebaseConfig.projectId !== 'remixed-project-id';

if (isConfigured) {
  if (!getApps().length) {
    initializeApp({
      projectId: firebaseConfig.projectId,
    });
  } else {
    getApp();
  }
}

export interface AuthRequest extends Request {
  user?: DecodedIdToken;
}

function tryResolveTestUser(token: string): DecodedIdToken | null {
  if (
    (process.env.NODE_ENV === 'test' || process.env.VITEST === 'true') &&
    process.env.TEST_AUTH_BYPASS === 'true' &&
    token.startsWith('test-uid:')
  ) {
    const raw = token.slice('test-uid:'.length);
    const [uidPart, emailPart] = raw.split('|');
    const uid = uidPart || 'test_user';
    const email = emailPart || `${uid}@shipcheck.test`;
    return {
      uid,
      email,
      email_verified: true,
    } as DecodedIdToken;
  }
  return null;
}

export async function requireAuth(
  req: AuthRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Sign in to manage projects and deploy webhooks.' });
    return;
  }

  const token = authHeader.slice('Bearer '.length).trim();
  if (!token) {
    res.status(401).json({ error: 'Missing authentication token.' });
    return;
  }

  const testUser = tryResolveTestUser(token);
  if (testUser) {
    req.user = testUser;
    next();
    return;
  }

  if (!isConfigured) {
    res.status(503).json({ error: 'Authentication service is not configured.' });
    return;
  }

  try {
    const decoded = await getAuth().verifyIdToken(token);
    req.user = decoded;
    next();
  } catch (err) {
    logger.error('Firebase token verification failed:', { error: String(err) });
    res.status(401).json({ error: 'Invalid or expired authentication session.' });
  }
}

export async function optionalAuth(
  req: AuthRequest,
  _res: Response,
  next: NextFunction
): Promise<void> {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    next();
    return;
  }
  const token = authHeader.slice('Bearer '.length).trim();
  if (!token) {
    next();
    return;
  }

  const testUser = tryResolveTestUser(token);
  if (testUser) {
    req.user = testUser;
    next();
    return;
  }

  if (!isConfigured) {
    next();
    return;
  }

  try {
    req.user = await getAuth().verifyIdToken(token);
  } catch {
    // Ignore invalid optional tokens
  }
  next();
}
