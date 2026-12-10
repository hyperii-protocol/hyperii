import type { NextFunction, Request, Response } from 'express';
import jwt from 'jsonwebtoken';
import { config } from '../config.js';

export interface AuthUser {
  id: number;
  email: string;
  fullName: string;
  role: string;
}

export interface AuthenticatedRequest extends Request {
  user?: AuthUser;
}

export function signAuthToken(user: AuthUser): string {
  return jwt.sign(user, config.jwtSecret, { expiresIn: '12h' });
}

export function extractOptionalUser(req: AuthenticatedRequest): AuthUser | undefined {
  const authHeader = req.header('Authorization');
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return undefined;
  }
  const token = authHeader.slice(7).trim();
  try {
    return jwt.verify(token, config.jwtSecret) as AuthUser;
  } catch {
    return undefined;
  }
}

export function requireAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction,
): void {
  const user = extractOptionalUser(req);
  if (!user) {
    res.status(401).json({
      ok: false,
      error: 'Authentication required. Please sign in.',
    });
    return;
  }
  req.user = user;
  next();
}

export function requireAdmin(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction,
): void {
  if (!req.user) {
    res.status(401).json({ ok: false, error: 'Authentication required.' });
    return;
  }
  if (req.user.role !== 'admin') {
    res.status(403).json({
      ok: false,
      error: 'Admin privileges required to publish or manage posts.',
    });
    return;
  }
  next();
}
