import bcrypt from 'bcryptjs';
import { Router, type Request, type Response } from 'express';
import { pool } from '../db.js';
import {
  type AuthenticatedRequest,
  requireAuth,
  signAuthToken,
} from '../middleware/auth.js';

export function createAuthRouter(): Router {
  const router = Router();

  router.post('/register', async (req: Request, res: Response) => {
    if (
      typeof req.body?.email !== 'string' ||
      typeof req.body?.password !== 'string' ||
      (req.body?.fullName !== undefined && typeof req.body?.fullName !== 'string')
    ) {
      res.status(400).json({
        ok: false,
        error: 'Email, password, and fullName must be strings.',
      });
      return;
    }
    const email = req.body.email.trim().toLowerCase();
    const password = req.body.password;
    const fullName = (req.body.fullName ?? 'Blog Reader').trim() || 'Blog Reader';

    if (!email || !email.includes('@') || password.length < 6) {
      res.status(400).json({
        ok: false,
        error: 'Valid email and password (min 6 chars) are required.',
      });
      return;
    }

    try {
      const passwordHash = await bcrypt.hash(password, 10);
      const result = await pool.query<{
        id: number;
        email: string;
        full_name: string;
        role: string;
      }>(
        `INSERT INTO users (email, password_hash, full_name, role)
         VALUES ($1, $2, $3, 'reader')
         RETURNING id, email, full_name, role`,
        [email, passwordHash, fullName],
      );
      const row = result.rows[0];
      const user = {
        id: row.id,
        email: row.email,
        fullName: row.full_name,
        role: row.role,
      };
      const token = signAuthToken(user);
      res.status(201).json({ ok: true, token, user });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const isDuplicate = msg.includes('duplicate key') || msg.includes('23505');
      res.status(isDuplicate ? 409 : 500).json({
        ok: false,
        error: isDuplicate ? 'An account with this email already exists.' : msg,
      });
    }
  });

  router.post('/login', async (req: Request, res: Response) => {
    if (typeof req.body?.email !== 'string' || typeof req.body?.password !== 'string') {
      res.status(400).json({ ok: false, error: 'Email and password must be strings.' });
      return;
    }
    const email = req.body.email.trim().toLowerCase();
    const password = req.body.password;

    if (!email || !password) {
      res.status(400).json({ ok: false, error: 'Email and password are required.' });
      return;
    }

    try {
      const result = await pool.query<{
        id: number;
        email: string;
        password_hash: string;
        full_name: string;
        role: string;
      }>(
        `SELECT id, email, password_hash, full_name, role
         FROM users WHERE email = $1 LIMIT 1`,
        [email],
      );

      const row = result.rows[0];
      if (!row || !(await bcrypt.compare(password, row.password_hash))) {
        res.status(401).json({ ok: false, error: 'Invalid email or password.' });
        return;
      }

      const user = {
        id: row.id,
        email: row.email,
        fullName: row.full_name,
        role: row.role,
      };
      const token = signAuthToken(user);
      res.json({ ok: true, token, user });
    } catch (err) {
      res.status(500).json({
        ok: false,
        error: err instanceof Error ? err.message : 'Database login error',
      });
    }
  });

  router.get('/me', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    try {
      const result = await pool.query<{
        id: number;
        email: string;
        full_name: string;
        role: string;
      }>('SELECT id, email, full_name, role FROM users WHERE id = $1 LIMIT 1', [req.user!.id]);

      const row = result.rows[0];
      if (!row) {
        res.status(401).json({ ok: false, error: 'User account not found.' });
        return;
      }
      res.json({
        ok: true,
        user: {
          id: row.id,
          email: row.email,
          fullName: row.full_name,
          role: row.role,
        },
      });
    } catch (err) {
      res.status(500).json({
        ok: false,
        error: err instanceof Error ? err.message : 'Failed to load profile',
      });
    }
  });

  return router;
}
