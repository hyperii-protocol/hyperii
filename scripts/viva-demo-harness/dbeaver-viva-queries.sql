-- =============================================================================
-- HyperII v3.0 vs. Legacy — DBeaver Community Live Viva Verification Queries
-- Connect side-by-side in DBeaver:
--   Connection 1 (Legacy PostgreSQL 18) : Host=127.0.0.1 Port=5433 DB=standarddispatch
--   Connection 2 (HyperII PostgreSQL 18): Host=127.0.0.1 Port=5434 DB=standarddispatch
-- =============================================================================

-- [BASELINE] Verify exact 2,012 seeded editorial stories + relational counts
SELECT
  COUNT(*) AS total_posts,
  COUNT(*) FILTER (WHERE published = TRUE) AS published_posts,
  COUNT(*) FILTER (WHERE published = FALSE) AS draft_posts
FROM posts;

-- [DEMO 2] Concurrent 5x Retry Storm Proof (Legacy = 5 duplicate rows, HyperII = 1 row)
SELECT id, title, slug, created_at
FROM posts
WHERE title LIKE 'VIVA-FLIP-BURST%'
ORDER BY id DESC;

SELECT COUNT(*) AS burst_duplicate_rows
FROM posts
WHERE title LIKE 'VIVA-FLIP-BURST%';

-- [DEMO 6] Zero-Rewrite Custom JSONB Attribute Proof
SELECT
  id,
  title,
  category,
  jsonb_pretty(metadata) AS metadata_jsonb,
  updated_at
FROM posts
WHERE metadata IS NOT NULL
  AND metadata <> '{}'::jsonb
ORDER BY updated_at DESC, id DESC
LIMIT 15;

-- [CLEANUP] Remove demo test posts added after seeded baseline (id > 2012)
-- DELETE FROM posts WHERE id > 2012;
