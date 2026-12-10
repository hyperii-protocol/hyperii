export interface FieldSchema {
  name: string;
  type: 'u64' | 'string' | 'bool' | 'jsonb';
  optional?: boolean;
}

export interface EntitySchema {
  name: string;
  table: string;
  fields: FieldSchema[];
}

export interface RouteDefinition {
  id: string;
  protocol: 'HTTP' | 'WS';
  method?: 'GET' | 'POST' | 'PUT' | 'DELETE';
  path: string;
  auth: 'public' | 'optional' | 'authenticated' | 'admin';
  requestFields?: string[];
  responseEntity?: string;
  summary: string;
}

/**
 * Declarative entity schemas for StandardDispatch Blog (shared PostgreSQL 18 schema).
 * Structured so an external CLI (`hyperii migrate`) can parse fields—including `extra_fields` JSONB—deterministically.
 */
export const ENTITY_SCHEMAS: EntitySchema[] = [
  {
    name: 'AuthUser',
    table: 'users',
    fields: [
      { name: 'id', type: 'u64' },
      { name: 'email', type: 'string' },
      { name: 'full_name', type: 'string' },
      { name: 'role', type: 'string' },
    ],
  },
  {
    name: 'BlogPost',
    table: 'posts',
    fields: [
      { name: 'id', type: 'u64' },
      { name: 'author_id', type: 'u64' },
      { name: 'title', type: 'string' },
      { name: 'slug', type: 'string' },
      { name: 'excerpt', type: 'string' },
      { name: 'content', type: 'string' },
      { name: 'category', type: 'string' },
      { name: 'published', type: 'bool' },
      { name: 'extra_fields', type: 'jsonb', optional: true },
      { name: 'created_at', type: 'string' },
      { name: 'updated_at', type: 'string' },
    ],
  },
];

/**
 * Complete declarative route & channel manifest for StandardDispatch Blog
 * (100% parity with all Express routes and WebSocket channels).
 */
export const ROUTE_MANIFEST: RouteDefinition[] = [
  {
    id: 'health_check',
    protocol: 'HTTP',
    method: 'GET',
    path: '/api/health',
    auth: 'public',
    summary: 'Database connectivity, published post count, and active WebSocket clients',
  },
  {
    id: 'routes_manifest',
    protocol: 'HTTP',
    method: 'GET',
    path: '/api/routes',
    auth: 'public',
    summary: 'Return declarative route and entity schema manifest',
  },
  {
    id: 'auth_register',
    protocol: 'HTTP',
    method: 'POST',
    path: '/api/auth/register',
    auth: 'public',
    requestFields: ['email', 'password', 'fullName'],
    responseEntity: 'AuthUser',
    summary: 'Register a new reader account and issue JWT',
  },
  {
    id: 'auth_login',
    protocol: 'HTTP',
    method: 'POST',
    path: '/api/auth/login',
    auth: 'public',
    requestFields: ['email', 'password'],
    responseEntity: 'AuthUser',
    summary: 'Authenticate reader or admin account and issue JWT',
  },
  {
    id: 'auth_me',
    protocol: 'HTTP',
    method: 'GET',
    path: '/api/auth/me',
    auth: 'authenticated',
    responseEntity: 'AuthUser',
    summary: 'Fetch current authenticated user profile',
  },
  {
    id: 'posts_list',
    protocol: 'HTTP',
    method: 'GET',
    path: '/api/posts',
    auth: 'optional',
    responseEntity: 'BlogPost',
    summary: 'List paginated blog posts with search, category filter, and optional admin drafts',
  },
  {
    id: 'posts_export',
    protocol: 'HTTP',
    method: 'GET',
    path: '/api/posts/export',
    auth: 'public',
    responseEntity: 'BlogPost',
    summary: 'Stream a deterministic 50 MB JSON archive payload for bulk-transfer benchmarking',
  },
  {
    id: 'posts_get',
    protocol: 'HTTP',
    method: 'GET',
    path: '/api/posts/:slugOrId',
    auth: 'optional',
    responseEntity: 'BlogPost',
    summary: 'Fetch a single blog post by numeric ID or slug',
  },
  {
    id: 'posts_create',
    protocol: 'HTTP',
    method: 'POST',
    path: '/api/posts',
    auth: 'admin',
    requestFields: ['title', 'category', 'excerpt', 'content', 'published', 'extra_fields'],
    responseEntity: 'BlogPost',
    summary: 'Create a new blog post (with dynamic extra_fields JSONB) and broadcast POST_PUBLISHED event',
  },
  {
    id: 'posts_update',
    protocol: 'HTTP',
    method: 'PUT',
    path: '/api/posts/:id',
    auth: 'admin',
    requestFields: ['title', 'category', 'excerpt', 'content', 'published', 'extra_fields'],
    responseEntity: 'BlogPost',
    summary: 'Update an existing blog post (with dynamic extra_fields JSONB) and broadcast POST_UPDATED event',
  },
  {
    id: 'posts_delete',
    protocol: 'HTTP',
    method: 'DELETE',
    path: '/api/posts/:id',
    auth: 'admin',
    summary: 'Delete a blog post and broadcast POST_DELETED event',
  },
  {
    id: 'events_stream',
    protocol: 'WS',
    path: '/ws',
    auth: 'public',
    summary: 'Real-time plaintext broadcast stream for POST_PUBLISHED, POST_UPDATED, and POST_DELETED',
  },
];
