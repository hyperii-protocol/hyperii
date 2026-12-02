-- StandardDispatch — PostgreSQL Relational Schema & Realistic Seed Data

CREATE TABLE IF NOT EXISTS users (
  id SERIAL PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  full_name TEXT NOT NULL,
  bio TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL DEFAULT 'reader' CHECK (role IN ('admin', 'reader')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS posts (
  id SERIAL PRIMARY KEY,
  author_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  slug TEXT UNIQUE NOT NULL,
  excerpt TEXT NOT NULL,
  content TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT 'General',
  tags TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  published BOOLEAN NOT NULL DEFAULT true,
  views_count INTEGER NOT NULL DEFAULT 0,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS bookmarks (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (user_id, post_id)
);

ALTER TABLE posts ADD COLUMN IF NOT EXISTS metadata JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE INDEX IF NOT EXISTS idx_posts_published_created ON posts (published, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_posts_category ON posts (category);
CREATE INDEX IF NOT EXISTS idx_posts_views ON posts (views_count DESC);
CREATE INDEX IF NOT EXISTS idx_bookmarks_user ON bookmarks (user_id, created_at DESC);

-- Pre-seeded accounts for instant out-of-the-box evaluation:
--   Admin:  admin@standarddispatch.dev  / AdminPass123!
--   Reader: reader@standarddispatch.dev / ReaderPass123!
INSERT INTO users (email, password_hash, full_name, bio, role)
VALUES
  (
    'admin@standarddispatch.dev',
    '$2a$10$r4K8KMH..Zw171CrEYzg9.rtFbP07tD0skyWvlfUBaBwQquI845i.',
    'Elena Vance',
    'Managing Editor & Principal Systems Writer at StandardDispatch.',
    'admin'
  ),
  (
    'reader@standarddispatch.dev',
    '$2a$10$vR2xks8glHh0evY0f4ifm.z.fyfDILFTHmZ5mkC3/Nf4suz2TCT5y',
    'Marcus Reid',
    'Full-stack developer following architecture and distributed systems notes.',
    'reader'
  )
ON CONFLICT (email) DO NOTHING;

-- Seed 12 rich, authentic editorial stories if the posts table is empty
INSERT INTO posts (author_id, title, slug, excerpt, content, category, tags, published, views_count, metadata, created_at, updated_at)
SELECT
  u.id,
  v.title,
  v.slug,
  v.excerpt,
  v.content,
  v.category,
  v.tags,
  v.published,
  v.views_count,
  v.metadata,
  NOW() - (v.hours_ago * INTERVAL '1 hour'),
  NOW() - (v.hours_ago * INTERVAL '1 hour')
FROM (
  VALUES
    (
      1,
      'Welcome to StandardDispatch Editorial',
      'welcome-to-standarddispatch-editorial',
      'Introducing a focused publishing workspace built for technical teams, independent writers, and engineering blogs.',
      E'StandardDispatch was created with a clear goal: give engineering teams and independent authors a calm, responsive publishing platform without bloated plugin ecosystems.\n\nArticles are backed by PostgreSQL with structured JSONB metadata, instant search, category and tag discovery, personal reading lists, and real-time WebSocket updates whenever an editor publishes or revises a story.\n\nSign in as an Administrator to compose drafts, inspect real-time readership analytics, export archives to JSON or CSV, or sign in as a Reader to bookmark stories for later.',
      'Announcements',
      ARRAY['release', 'editorial', 'platform'],
      true,
      412,
      '{"featured": true, "edition": "2.0"}'::jsonb
    ),
    (
      4,
      'Designing Layered Node.js & TypeScript APIs That Age Well',
      'designing-layered-nodejs-typescript-apis',
      'Why separating routes, controllers, services, and SQL repositories eliminates coupling and makes maintenance predictable.',
      E'Small prototypes often place SQL queries directly inside Express route handlers. While fast on day one, that pattern turns into friction as soon as validation, authorization, and real-time notifications grow.\n\nSeparating responsibilities into explicit layers — validated configuration, middleware, controllers, domain services, and parameterized repositories — keeps every file focused on a single job.\n\nWhen every database query uses strict positional parameters and centralized JSON error handling, unexpected inputs produce clean 4xx errors instead of silent crashes or leaked stack traces.',
      'Engineering',
      ARRAY['typescript', 'nodejs', 'architecture'],
      true,
      328,
      '{"featured": true, "reading_level": "intermediate"}'::jsonb
    ),
    (
      9,
      'Real-Time Editorial Feeds with Lightweight WebSockets',
      'real-time-editorial-feeds-with-websockets',
      'Delivering instant article updates, live revision notifications, and reader presence across connected browsers.',
      E'Readers expect modern web applications to reflect changes without hammering the refresh button. Pairing standard REST APIs for queries and mutations with a lightweight WebSocket broadcast hub provides the best of both worlds.\n\nREST remains stateless, cache-friendly, and straightforward to test. Meanwhile, the WebSocket hub fans out compact JSON event envelopes whenever a story is published, updated, unpublished, or removed.\n\nEqually important is resilience: attaching error listeners to every client socket and applying exponential reconnect backoff ensures flaky networks never disrupt the server or spam client logs.',
      'Architecture',
      ARRAY['websockets', 'realtime', 'frontend'],
      true,
      289,
      '{"featured": true, "protocol": "RFC-6455"}'::jsonb
    ),
    (
      18,
      'PostgreSQL Indexing Patterns for Content Platforms',
      'postgresql-indexing-patterns-for-content-platforms',
      'Practical composite B-Tree indexes, JSONB attributes, and pagination queries that stay fast as archives grow.',
      E'As a publication grows from dozens to thousands of articles, naive queries begin scanning entire tables. Creating a composite index on (published, created_at DESC) lets PostgreSQL satisfy landing-page feeds directly from an index scan.\n\nCombining normalized relational columns with a flexible JSONB metadata column gives editors room for structured attributes — such as series numbers, edition labels, or external references — without running schema migrations for every editorial experiment.\n\nAlways pair search and filtering with explicit limits and offsets to guarantee predictable latency under concurrent traffic.',
      'Database',
      ARRAY['postgresql', 'sql', 'performance'],
      true,
      245,
      '{"db_engine": "PostgreSQL 17/18"}'::jsonb
    ),
    (
      29,
      'Building Accessible Modals and Keyboard-First Interfaces',
      'building-accessible-modals-keyboard-first-interfaces',
      'Small interaction details — Escape dismissal, clear focus rings, and non-blocking toasts — elevate web apps into real products.',
      E'Polish is rarely about flashy animations. Users notice when pressing Escape reliably dismisses a dialog, when destructive actions ask for calm inline confirmation rather than jarring browser popups, and when loading states use subtle skeletons instead of blank flashes.\n\nClear color contrast, generous line height for long-form prose, and responsive navigation make articles comfortable to read on wide desktop monitors and compact laptops alike.',
      'Design',
      ARRAY['ux', 'accessibility', 'css'],
      true,
      198,
      '{"wcag_target": "AA"}'::jsonb
    ),
    (
      44,
      'Zero-Dependency Local Development with Reproducible Scripts',
      'zero-dependency-local-development-scripts',
      'Automating environment creation, healthcheck polling, and clean teardown so new contributors boot in under a minute.',
      E'Nothing slows down an open-source repository faster than a three-page manual setup checklist. Replacing guesswork with dedicated startup and teardown scripts lets anyone clone a repository and run a single command.\n\nGood lifecycle scripts validate prerequisites upfront, initialize missing configuration files from safe templates, poll live HTTP health endpoints instead of sleeping blindly, and record PIDs so shutdown leaves zero orphaned background processes.',
      'Guides',
      ARRAY['devops', 'powershell', 'dx'],
      true,
      176,
      '{"os": "Windows 10/11"}'::jsonb
    ),
    (
      62,
      'Structured Error Handling Across Full-Stack Boundaries',
      'structured-error-handling-full-stack',
      'Consistent JSON error envelopes on the server paired with graceful inline feedback in React forms.',
      E'When an API returns HTML error pages for malformed JSON or dumps raw database errors to the browser, both users and developers lose trust. Centralizing Express error middleware guarantees that syntax errors, authorization failures, and validation issues always emit clean JSON with accurate HTTP status codes.\n\nOn the frontend, routing all requests through a single typed API client allows uniform parsing and clear, actionable error messages right inside the form where the user can fix them.',
      'Engineering',
      ARRAY['rest', 'error-handling', 'react'],
      true,
      154,
      '{"status_codes": [400, 401, 403, 404, 409]}'::jsonb
    ),
    (
      85,
      'Role-Based Access Control Without Over-Engineering',
      'role-based-access-control-without-over-engineering',
      'Enforcing clean reader and administrator boundaries consistently in both SQL queries and React components.',
      E'Effective authorization always lives on the server first. Hiding an Edit button in React improves clarity, but the backend middleware must independently verify JWT signatures and user roles on every write endpoint.\n\nEqually critical is draft isolation: non-admin queries must filter out unpublished records at the SQL layer regardless of query string parameters sent by a client.',
      'Architecture',
      ARRAY['security', 'jwt', 'rbac'],
      true,
      211,
      '{"roles": ["admin", "reader"]}'::jsonb
    ),
    (
      110,
      'Designing Portable Data Exports in JSON and CSV',
      'designing-portable-data-exports-json-csv',
      'Why giving editorial teams one-click data portability builds long-term confidence in self-hosted tools.',
      E'Your writing belongs to you. Providing clean JSON and RFC-4180 compliant CSV exports directly from the Analytics & Management view ensures teams can back up their catalog, run external reporting, or migrate archives effortlessly.\n\nProperly escaping quotes and newlines in CSV output avoids broken spreadsheets while keeping export endpoints lightweight and fast.',
      'Product',
      ARRAY['export', 'csv', 'json'],
      true,
      139,
      '{"formats": ["json", "csv"]}'::jsonb
    ),
    (
      140,
      'Self-Contained Web Apps: Designing for Offline Resilience',
      'self-contained-web-apps-offline-resilience',
      'Eliminating brittle third-party font CDNs and external image hotlinks so interfaces render identically everywhere.',
      E'Many web apps quietly fail behind corporate firewalls or on intermittent travel connections because they block rendering on third-party stylesheet CDNs.\n\nChoosing crisp system font stacks and bundling vector icons directly into the application eliminates external runtime dependencies, speeds up first paint, and improves user privacy simultaneously.',
      'Design',
      ARRAY['offline', 'performance', 'privacy'],
      true,
      167,
      '{"external_cdn_requests": 0}'::jsonb
    ),
    (
      172,
      'Managing Reading Lists and Reader Engagement',
      'managing-reading-lists-and-reader-engagement',
      'How persistent bookmarks and real-time view counters turn a static blog into an interactive knowledge hub.',
      E'Long-form technical articles are rarely finished in a single sitting. A lightweight relational bookmarks table keyed by (user_id, post_id) gives every signed-in reader a synchronized reading list across sessions.\n\nPaired with clean article view tracking and category breakdowns on the Analytics dashboard, editorial teams gain honest signal about what topics resonate most.',
      'Product',
      ARRAY['bookmarks', 'analytics', 'engagement'],
      true,
      121,
      '{"feature": "saved-stories"}'::jsonb
    ),
    (
      6,
      'Upcoming Editorial Roadmap: Q2 Publishing Enhancements',
      'upcoming-editorial-roadmap-q2-draft',
      'Internal working draft outlining upcoming collaborative workflows, series grouping, and scheduled publishing.',
      E'This article is saved as an unpublished draft visible exclusively to authenticated Administrators.\n\nPlanned Q2 enhancements include multi-author co-editing notes, scheduled publish timestamps, and RSS/Atom feed generation for syndicate readers.',
      'Announcements',
      ARRAY['roadmap', 'draft', 'planning'],
      false,
      0,
      '{"internal_review": true}'::jsonb
    )
) AS v(hours_ago, title, slug, excerpt, content, category, tags, published, views_count, metadata)
CROSS JOIN (SELECT id FROM users WHERE email = 'admin@standarddispatch.dev' LIMIT 1) AS u
ON CONFLICT (slug) DO NOTHING;

-- Seed 2,000 realistic archive stories positioned chronologically behind the 12 featured stories
-- so page 1 always highlights the flagship editorial articles while supporting large-catalog tests.
INSERT INTO posts (author_id, title, slug, excerpt, content, category, tags, published, views_count, metadata, created_at, updated_at)
SELECT
  u.id,
  'Archive Dispatch #' || g || ': ' || (ARRAY[
    'PostgreSQL Query Planning Notes',
    'API Gateway Latency Observations',
    'Structured Logging in Production Services',
    'WebSocket Fan-Out & Backpressure Patterns',
    'Container Memory Sizing Guidelines',
    'Schema Evolution with JSONB Columns'
  ])[1 + (g % 6)],
  'archive-dispatch-' || g,
  'Historical engineering brief #' || g || ' documenting operational lessons from production web platforms.',
  'Archive Dispatch #' || g || E' records repeatable architectural benchmarks, database indexing decisions, and operational checklists maintained by the StandardDispatch editorial archive.\n\nEach historical brief preserves structured JSONB metadata for downstream filtering, reporting, and long-term catalog portability.',
  (ARRAY['Engineering', 'Architecture', 'Database', 'Product', 'Design', 'Guides'])[1 + (g % 6)],
  ARRAY[
    (ARRAY['postgresql', 'typescript', 'websockets', 'analytics', 'offline', 'api'])[1 + (g % 6)],
    'archive'
  ],
  true,
  (g % 95) + 5,
  jsonb_build_object('archive_id', g, 'edition', 'archive-v2', 'series', 'Historical Briefs'),
  NOW() - ((240 + g) * INTERVAL '1 hour'),
  NOW() - ((240 + g) * INTERVAL '1 hour')
FROM generate_series(1, 2000) AS g
CROSS JOIN (SELECT id FROM users WHERE email = 'admin@standarddispatch.dev' LIMIT 1) AS u
WHERE (SELECT COUNT(*) FROM posts) < 2000
ON CONFLICT (slug) DO NOTHING;
