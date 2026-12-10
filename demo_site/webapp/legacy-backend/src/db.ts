import { Pool } from 'pg';
import { config } from './config.js';

export const pool = new Pool({
  connectionString: config.databaseUrl,
  max: 20,
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 5_000,
});

export interface PostRow {
  id: number;
  author_id: number;
  title: string;
  slug: string;
  excerpt: string;
  content: string;
  category: string;
  published: boolean;
  extra_fields: Record<string, unknown>;
  created_at: string;
  updated_at: string;
  author_name?: string;
  author_email?: string;
}

export async function ensureBlogSchema(): Promise<void> {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      full_name TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'reader',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS posts (
      id SERIAL PRIMARY KEY,
      author_id INTEGER NOT NULL REFERENCES users(id),
      title TEXT NOT NULL,
      slug TEXT UNIQUE NOT NULL,
      excerpt TEXT NOT NULL,
      content TEXT NOT NULL,
      category TEXT NOT NULL DEFAULT 'General',
      published BOOLEAN NOT NULL DEFAULT true,
      extra_fields JSONB NOT NULL DEFAULT '{}'::jsonb,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    ALTER TABLE posts
      ADD COLUMN IF NOT EXISTS extra_fields JSONB NOT NULL DEFAULT '{}'::jsonb;

    CREATE INDEX IF NOT EXISTS idx_posts_published_created ON posts (published, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_posts_category ON posts (category);

    INSERT INTO users (email, password_hash, full_name, role)
    VALUES
      (
        'admin@standarddispatch.local',
        '$2a$10$r4K8KMH..Zw171CrEYzg9.rtFbP07tD0skyWvlfUBaBwQquI845i.',
        'Main Admin',
        'admin'
      ),
      (
        'reader@standarddispatch.local',
        '$2a$10$vR2xks8glHh0evY0f4ifm.z.fyfDILFTHmZ5mkC3/Nf4suz2TCT5y',
        'Main Reader',
        'reader'
      ),
      (
        'demo@standarddispatch.local',
        '$2a$10$guYu5zh18TJuzGqQOjuSauB97vjYDxuRqZ9QUm0JWSJMyO8AhqbUe',
        'Admin Editor',
        'admin'
      )
    ON CONFLICT (email) DO UPDATE
      SET password_hash = EXCLUDED.password_hash,
          full_name = EXCLUDED.full_name,
          role = EXCLUDED.role;
  `);

  const countRes = await pool.query<{ count: number }>('SELECT COUNT(*)::int AS count FROM posts');
  if ((countRes.rows[0]?.count ?? 0) === 0) {
    await pool.query(`
      INSERT INTO posts (author_id, title, slug, excerpt, content, category, published, extra_fields, created_at, updated_at)
      SELECT
        u.id,
        'Archive Dispatch #' || gs || ': ' || (ARRAY[
          'Transport Framing Analysis',
          'Distributed Telemetry Notes',
          'API Gateway Latency Study',
          'Zero-Copy Wire Design',
          'PostgreSQL Indexing Patterns'
        ])[1 + (gs % 5)],
        'archive-dispatch-' || gs,
        'Benchmark archive record #' || gs || ' seeded for realistic PostgreSQL load testing and bulk export streams.',
        'Archive Dispatch #' || gs || E'.\\n\\nThis realistic historical article is seeded into PostgreSQL 18 to provide authentic table weight for pagination, search, bulk export streaming, and k6 load-burst benchmarking without cluttering the newest editorial posts at the top of the feed.',
        (ARRAY['Engineering', 'Architecture', 'Announcements', 'Product', 'Guides'])[1 + (gs % 5)],
        true,
        jsonb_build_object('archive_index', gs, 'source', 'seed_v1'),
        NOW() - (gs * INTERVAL '1 minute'),
        NOW() - (gs * INTERVAL '1 minute')
      FROM generate_series(1, 2000) AS gs
      CROSS JOIN (SELECT id FROM users WHERE email = 'demo@standarddispatch.local' LIMIT 1) AS u
      ON CONFLICT (slug) DO NOTHING;

      INSERT INTO posts (author_id, title, slug, excerpt, content, category, published, extra_fields, created_at, updated_at)
      SELECT
        u.id,
        v.title,
        v.slug,
        v.excerpt,
        v.content,
        v.category,
        true,
        v.extra_fields,
        NOW() + (v.ord * INTERVAL '1 second'),
        NOW() + (v.ord * INTERVAL '1 second')
      FROM (
        VALUES
          (
            1,
            'Real-Time Publishing with WebSockets',
            'real-time-publishing-with-websockets',
            'How connected readers receive newly published posts immediately without refreshing the page.',
            E'Traditional blogs require readers to manually reload the page to check for updates.\\n\\nBy pairing standard REST endpoints with a lightweight WebSocket channel, StandardDispatch notifies connected browsers the moment an admin hits Publish.\\n\\nReaders see a subtle notification and the post list updates seamlessly in place.',
            'Architecture',
            '{"featured": true}'::jsonb
          ),
          (
            2,
            'Designing Clean Full-Stack TypeScript Apps',
            'designing-clean-full-stack-typescript-apps',
            'Why keeping the boundary between Express API routes, PostgreSQL queries, and React 19 components simple pays off.',
            E'A clean full-stack architecture avoids unnecessary abstraction layers.\\n\\nOn the backend, parameterized SQL queries via pg keep data access explicit and safe. Role-based middleware ensures only authenticated admins can create, update, or delete posts while readers enjoy fast public access.\\n\\nOn the frontend, React 19 and Tailwind CSS v4 deliver responsive typography and instant UI feedback without heavy state management libraries.',
            'Engineering',
            '{"featured": true}'::jsonb
          ),
          (
            3,
            'Welcome to StandardDispatch Blog',
            'welcome-to-standarddispatch-blog',
            'Introducing our editorial publishing platform backed by PostgreSQL 18, Express, and real-time WebSocket updates.',
            E'StandardDispatch is now a streamlined publishing platform where administrators can write, edit, and publish articles directly from the browser.\\n\\nEvery article is stored in PostgreSQL 18 with instant search, category filtering, and live WebSocket notifications whenever a new post goes live.\\n\\nSign in with the Admin account to compose a new post, save drafts, or update existing stories.',
            'Announcements',
            '{"featured": true}'::jsonb
          )
      ) AS v(ord, title, slug, excerpt, content, category, extra_fields)
      CROSS JOIN (SELECT id FROM users WHERE email = 'demo@standarddispatch.local' LIMIT 1) AS u
      ON CONFLICT (slug) DO NOTHING;
    `);
  }
}

export async function getDbHealthSummary(): Promise<{
  connected: boolean;
  postCount: number;
  error?: string;
}> {
  try {
    const res = await pool.query<{ count: number }>(
      'SELECT COUNT(*)::int AS count FROM posts WHERE published = true',
    );
    return {
      connected: true,
      postCount: res.rows[0]?.count ?? 0,
    };
  } catch (err) {
    return {
      connected: false,
      postCount: 0,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
