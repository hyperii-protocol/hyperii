import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { Router, type Response } from 'express';
import { pool, type PostRow } from '../db.js';
import {
  type AuthenticatedRequest,
  extractOptionalUser,
  requireAdmin,
  requireAuth,
} from '../middleware/auth.js';
import type { BlogWsServer } from '../wsServer.js';

const BULK_EXPORT_TARGET_BYTES = 50 * 1024 * 1024; // 50 MiB deterministic chunked JSON stream

function slugify(title: string): string {
  const base = title
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9\s-]/g, '')
    .replace(/\s+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 70);
  return `${base || 'post'}-${randomUUID().slice(0, 6)}`;
}

function buildExcerpt(content: string, provided?: string): string {
  const trimmed = (provided ?? '').trim();
  if (trimmed) return trimmed;
  const normalized = content.replace(/\s+/g, ' ').trim();
  return normalized.length > 160 ? `${normalized.slice(0, 157)}...` : normalized;
}

interface ValidatedPostInput {
  title: string;
  content: string;
  category: string;
  published: boolean;
  excerpt: string;
  extraFields: Record<string, unknown>;
}

function validatePostInput(
  rawBody: unknown,
): { ok: true; data: ValidatedPostInput } | { ok: false; error: string } {
  if (!rawBody || typeof rawBody !== 'object' || Array.isArray(rawBody)) {
    return { ok: false, error: 'Request body must be a JSON object.' };
  }
  const body = rawBody as Record<string, unknown>;

  if (typeof body.title !== 'string' || typeof body.content !== 'string') {
    return { ok: false, error: 'Title and content must be strings.' };
  }
  const title = body.title.trim();
  const content = body.content.trim();
  if (!title || !content) {
    return { ok: false, error: 'Title and content are required.' };
  }
  if (title.length > 300) {
    return { ok: false, error: 'Title must be 300 characters or fewer.' };
  }
  if (content.length > 100_000) {
    return { ok: false, error: 'Content must be 100,000 characters or fewer.' };
  }

  let category = 'General';
  if (body.category !== undefined && body.category !== null) {
    if (typeof body.category !== 'string') {
      return { ok: false, error: 'Category must be a string.' };
    }
    const trimmedCategory = body.category.trim();
    if (trimmedCategory.length > 80) {
      return { ok: false, error: 'Category must be 80 characters or fewer.' };
    }
    if (trimmedCategory) category = trimmedCategory;
  }

  let excerptInput: string | undefined;
  if (body.excerpt !== undefined && body.excerpt !== null) {
    if (typeof body.excerpt !== 'string') {
      return { ok: false, error: 'Excerpt must be a string.' };
    }
    if (body.excerpt.trim().length > 1000) {
      return { ok: false, error: 'Excerpt must be 1,000 characters or fewer.' };
    }
    excerptInput = body.excerpt;
  }

  let published = true;
  if (body.published !== undefined) {
    if (typeof body.published !== 'boolean') {
      return { ok: false, error: 'Published must be a boolean.' };
    }
    published = body.published;
  }

  let extraFields: Record<string, unknown> = {};
  if (body.extra_fields !== undefined && body.extra_fields !== null) {
    if (typeof body.extra_fields !== 'object' || Array.isArray(body.extra_fields)) {
      return { ok: false, error: 'extra_fields must be a JSON object.' };
    }
    extraFields = body.extra_fields as Record<string, unknown>;
  }

  return {
    ok: true,
    data: {
      title,
      content,
      category,
      published,
      excerpt: buildExcerpt(content, excerptInput),
      extraFields,
    },
  };
}

async function writeChunk(res: Response, chunk: string): Promise<void> {
  if (!res.write(chunk)) {
    await once(res, 'drain');
  }
}

export function createPostRouter(wsServer: BlogWsServer): Router {
  const router = Router();

  // Public blog feed (admin may include drafts via ?includeDrafts=true)
  router.get('/', async (req: AuthenticatedRequest, res: Response) => {
    const q = String(req.query.q ?? '').trim();
    const category = String(req.query.category ?? 'ALL').trim();
    const page = Math.max(1, Number(req.query.page) || 1);
    const limit = Math.max(1, Math.min(50, Number(req.query.limit) || 12));
    const offset = (page - 1) * limit;

    const requester = extractOptionalUser(req);
    const includeDrafts = requester?.role === 'admin' && req.query.includeDrafts === 'true';

    const conditions: string[] = [];
    const params: unknown[] = [];

    if (!includeDrafts) {
      conditions.push('p.published = true');
    }
    if (category && category !== 'ALL') {
      params.push(category);
      conditions.push(`p.category = $${params.length}`);
    }
    if (q) {
      params.push(`%${q}%`);
      conditions.push(
        `(p.title ILIKE $${params.length} OR p.excerpt ILIKE $${params.length} OR p.content ILIKE $${params.length})`,
      );
    }

    const whereSql = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';

    try {
      const countRes = await pool.query<{ total: number }>(
        `SELECT COUNT(*)::int AS total FROM posts p ${whereSql}`,
        params,
      );
      const total = countRes.rows[0]?.total ?? 0;

      const listParams = [...params, limit, offset];
      const postsRes = await pool.query<PostRow>(
        `SELECT p.id, p.author_id, p.title, p.slug, p.excerpt, p.content, p.category,
                p.published, p.extra_fields, p.created_at, p.updated_at,
                u.full_name AS author_name, u.email AS author_email
         FROM posts p
         JOIN users u ON u.id = p.author_id
         ${whereSql}
         ORDER BY p.created_at DESC, p.id DESC
         LIMIT $${listParams.length - 1} OFFSET $${listParams.length}`,
        listParams,
      );

      const catRes = await pool.query<{ category: string }>(
        includeDrafts
          ? 'SELECT DISTINCT category FROM posts ORDER BY category ASC'
          : 'SELECT DISTINCT category FROM posts WHERE published = true ORDER BY category ASC',
      );

      res.json({
        ok: true,
        posts: postsRes.rows,
        categories: catRes.rows.map((r) => r.category),
        pagination: {
          page,
          limit,
          total,
          totalPages: Math.max(1, Math.ceil(total / limit)),
        },
      });
    } catch (err) {
      res.status(500).json({
        ok: false,
        error: err instanceof Error ? err.message : 'Failed to load blog posts',
      });
    }
  });

  // Streaming ~50 MB deterministic JSON archive export (bounded RAM via res.write + drain backpressure)
  // Registered BEFORE /:slugOrId so "export" is never matched as a slug!
  router.get('/export', async (req: AuthenticatedRequest, res: Response) => {
    const requestedMb = Number(req.query.mb);
    const targetBytes =
      Number.isFinite(requestedMb) && requestedMb > 0 && requestedMb <= 100
        ? Math.floor(requestedMb * 1024 * 1024)
        : BULK_EXPORT_TARGET_BYTES;

    let aborted = false;
    req.on('close', () => {
      aborted = true;
    });

    try {
      const sampleRes = await pool.query<PostRow>(
        `SELECT p.id, p.author_id, p.title, p.slug, p.excerpt, p.content, p.category,
                p.published, p.extra_fields, p.created_at, p.updated_at
         FROM posts p
         WHERE p.published = true
         ORDER BY p.created_at DESC, p.id DESC
         LIMIT 200`,
      );

      const seeds =
        sampleRes.rows.length > 0
          ? sampleRes.rows
          : [
              {
                id: 0,
                author_id: 1,
                title: 'StandardDispatch Export Seed',
                slug: 'export-seed',
                excerpt: 'Deterministic bulk export record.',
                content: 'StandardDispatch legacy bulk archive stream.',
                category: 'Engineering',
                published: true,
                extra_fields: {},
                created_at: new Date().toISOString(),
                updated_at: new Date().toISOString(),
              },
            ];

      res.status(200);
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('X-Export-Target-Bytes', String(targetBytes));

      const padBlock = 'StandardDispatch-Legacy-JSON-Bulk-Archive-Record-'.repeat(48); // ~2.35 KB deterministic block
      const header = `{"ok":true,"format":"legacy-json-stream","targetBytes":${targetBytes},"records":[`;
      let writtenBytes = Buffer.byteLength(header, 'utf8');
      await writeChunk(res, header);

      let seq = 0;
      let chunkBuf = '';
      while (writtenBytes < targetBytes && !aborted) {
        const base = seeds[seq % seeds.length];
        const entry = JSON.stringify({
          seq,
          id: base.id,
          title: base.title,
          slug: base.slug,
          category: base.category,
          extra_fields: base.extra_fields ?? {},
          excerpt: base.excerpt,
          body_chunk: padBlock,
        });
        const piece = seq === 0 ? entry : `,${entry}`;
        chunkBuf += piece;
        writtenBytes += Buffer.byteLength(piece, 'utf8');
        seq += 1;

        if (chunkBuf.length >= 65_536) {
          await writeChunk(res, chunkBuf);
          chunkBuf = '';
        }
      }

      if (aborted) {
        return;
      }

      if (chunkBuf.length > 0) {
        await writeChunk(res, chunkBuf);
      }

      const trailer = `],"recordCount":${seq},"bytesStreamed":${writtenBytes}}`;
      res.end(trailer);
    } catch (err) {
      if (!res.headersSent) {
        res.status(500).json({
          ok: false,
          error: err instanceof Error ? err.message : 'Bulk export failed',
        });
      } else {
        res.end();
      }
    }
  });

  // Single post by numeric ID or slug
  router.get('/:slugOrId', async (req: AuthenticatedRequest, res: Response) => {
    const raw = String(req.params.slugOrId ?? '').trim();
    const isNumeric = /^\d+$/.test(raw);
    const requester = extractOptionalUser(req);
    const isAdmin = requester?.role === 'admin';

    try {
      const result = await pool.query<PostRow>(
        `SELECT p.id, p.author_id, p.title, p.slug, p.excerpt, p.content, p.category,
                p.published, p.extra_fields, p.created_at, p.updated_at,
                u.full_name AS author_name, u.email AS author_email
         FROM posts p
         JOIN users u ON u.id = p.author_id
         WHERE ${isNumeric ? 'p.id = $1' : 'p.slug = $1'}
           ${isAdmin ? '' : 'AND p.published = true'}
         LIMIT 1`,
        [isNumeric ? Number(raw) : raw],
      );

      const post = result.rows[0];
      if (!post) {
        res.status(404).json({ ok: false, error: 'Post not found.' });
        return;
      }

      res.json({ ok: true, post });
    } catch (err) {
      res.status(500).json({
        ok: false,
        error: err instanceof Error ? err.message : 'Failed to load post',
      });
    }
  });

  // Admin: create post
  // NOTE: Intentionally ignores `X-Idempotency-Key` in Legacy mode so 5x Retry Storm / Burp Repeater
  // visibly demonstrates duplicate creation without FLIP fencing.
  router.post('/', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
    const validated = validatePostInput(req.body);
    if (!validated.ok) {
      res.status(400).json({ ok: false, error: validated.error });
      return;
    }
    const { title, content, category, published, excerpt, extraFields } = validated.data;

    const slug = slugify(title);
    const authorId = req.user!.id;

    try {
      const insertRes = await pool.query<PostRow>(
        `INSERT INTO posts (author_id, title, slug, excerpt, content, category, published, extra_fields)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb)
         RETURNING id, author_id, title, slug, excerpt, content, category, published, extra_fields, created_at, updated_at`,
        [authorId, title, slug, excerpt, content, category, published, JSON.stringify(extraFields)],
      );

      const post: PostRow = {
        ...insertRes.rows[0],
        author_name: req.user!.fullName,
        author_email: req.user!.email,
      };

      if (post.published) {
        wsServer.broadcast('POST_PUBLISHED', { post });
      }

      res.status(201).json({ ok: true, post });
    } catch (err) {
      res.status(500).json({
        ok: false,
        error: err instanceof Error ? err.message : 'Failed to publish post',
      });
    }
  });

  // Admin: update post
  router.put('/:id', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      res.status(400).json({ ok: false, error: 'Invalid post ID.' });
      return;
    }

    const validated = validatePostInput(req.body);
    if (!validated.ok) {
      res.status(400).json({ ok: false, error: validated.error });
      return;
    }
    const { title, content, category, published, excerpt, extraFields } = validated.data;

    try {
      const updateRes = await pool.query<PostRow>(
        `UPDATE posts
         SET title = $1, excerpt = $2, content = $3, category = $4, published = $5,
             extra_fields = $6::jsonb, updated_at = NOW()
         WHERE id = $7
         RETURNING id, author_id, title, slug, excerpt, content, category, published, extra_fields, created_at, updated_at`,
        [title, excerpt, content, category, published, JSON.stringify(extraFields), id],
      );

      const row = updateRes.rows[0];
      if (!row) {
        res.status(404).json({ ok: false, error: 'Post not found.' });
        return;
      }

      const post: PostRow = {
        ...row,
        author_name: req.user!.fullName,
        author_email: req.user!.email,
      };

      if (post.published) {
        wsServer.broadcast('POST_UPDATED', { post });
      } else {
        wsServer.broadcast('POST_UPDATED', { postId: post.id, published: false });
      }
      res.json({ ok: true, post });
    } catch (err) {
      res.status(500).json({
        ok: false,
        error: err instanceof Error ? err.message : 'Failed to update post',
      });
    }
  });

  // Admin: delete post
  router.delete('/:id', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      res.status(400).json({ ok: false, error: 'Invalid post ID.' });
      return;
    }

    try {
      const delRes = await pool.query<{ id: number }>(
        'DELETE FROM posts WHERE id = $1 RETURNING id',
        [id],
      );
      if (!delRes.rows[0]) {
        res.status(404).json({ ok: false, error: 'Post not found.' });
        return;
      }
      wsServer.broadcast('POST_DELETED', { postId: id });
      res.json({ ok: true, deletedId: id });
    } catch (err) {
      res.status(500).json({
        ok: false,
        error: err instanceof Error ? err.message : 'Failed to delete post',
      });
    }
  });

  return router;
}
