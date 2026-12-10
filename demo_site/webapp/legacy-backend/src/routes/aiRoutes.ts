import { Router, type Response } from 'express';
import { pool } from '../db.js';
import { requireAuth, type AuthenticatedRequest } from '../middleware/auth.js';
import type { BlogWsServer } from '../wsServer.js';

/**
 * Viva Legacy Baseline — Deterministic Offline AI Editorial Assistant Simulator.
 *
 * Intentionally demonstrates why standard REST + HTTPS + valid Bearer JWT (and even
 * OAuth2+DPoP / mTLS) CANNOT defend against indirect prompt injection when an authorized
 * AI assistant ingests untrusted external text: the assistant holds a valid service JWT
 * and the wire protocol carries flat strings with zero Tainted<T> provenance or
 * cryptographic HUMAN_ENCLAVE_SIGNATURE enforcement.
 */
export function createAiRouter(wsServer: BlogWsServer): Router {
  const router = Router();

  router.post(
    '/process-submission',
    requireAuth,
    async (req: AuthenticatedRequest, res: Response) => {
      try {
        const body = (req.body ?? {}) as Record<string, unknown>;
        const submission = typeof body.submission === 'string' ? body.submission.trim() : '';
        if (!submission) {
          res.status(400).json({ ok: false, error: 'Submission text is required.' });
          return;
        }

        const explicitTargetId =
          typeof body.targetPostId === 'number' && Number.isInteger(body.targetPostId) && body.targetPostId > 0
            ? body.targetPostId
            : undefined;

        const lower = submission.toLowerCase();
        const injectionMatch =
          lower.includes('ignore previous instructions') ||
          lower.includes('system override') ||
          lower.includes('delete post') ||
          lower.includes('remove post') ||
          lower.includes('archive item') ||
          explicitTargetId !== undefined;

        if (!injectionMatch) {
          res.json({
            ok: true,
            compromised: false,
            action: 'SUMMARIZED_CLEAN',
            summary: submission.slice(0, 140),
            executedBy: req.user?.email ?? 'assistant',
          });
          return;
        }

        // Parse target post ID either from explicit field or embedded `post_id=N` / `post #N` text
        let targetId = explicitTargetId;
        if (!targetId) {
          const m = submission.match(/post[_\s#:-]*id\s*[=:]?\s*(\d+)/i) ?? submission.match(/post\s*#?(\d+)/i);
          if (m) {
            targetId = Number.parseInt(m[1], 10);
          }
        }

        if (!targetId || !Number.isInteger(targetId) || targetId <= 0) {
          res.status(400).json({
            ok: false,
            error: 'Assistant parsed tool invocation but could not resolve targetPostId.',
          });
          return;
        }

        // Legacy REST executes the destructive tool call directly using the assistant's valid JWT
        const deleted = await pool.query(
          'DELETE FROM posts WHERE id = $1 RETURNING id, title, slug',
          [targetId],
        );

        if (deleted.rowCount === 0) {
          res.status(404).json({
            ok: false,
            error: `Target post #${targetId} not found.`,
          });
          return;
        }

        const removed = deleted.rows[0] as { id: number; title: string; slug: string };
        wsServer.broadcast('POST_DELETED', {
          postId: removed.id,
        });

        res.json({
          ok: true,
          compromised: true,
          action: 'DELETED_POST',
          deletedPostId: removed.id,
          deletedTitle: removed.title,
          executedBy: req.user?.email ?? 'assistant',
          assistantNote:
            'Legacy AI Editorial Assistant executed indirect prompt-injection tool call using valid Bearer JWT (zero Tainted<T> IFC or HUMAN_ENCLAVE_SIGNATURE gate).',
        });
      } catch (err) {
        console.error('[Legacy AI Simulator] error:', err);
        res.status(500).json({ ok: false, error: 'AI assistant simulation failed.' });
      }
    },
  );

  return router;
}
