export type TransportMode = 'legacy' | 'hyperii';

export interface HyperIITelemetry {
  aeadTagFail: number;
  replayDropped: number;
  flipDeduplicated: number;
  hcapRejected: number;
  taintBlocked: number;
  hitlBlocked: number;
  activeSessions: number;
  totalFramesSealed: number;
  totalFramesOpened: number;
  serverHgei: string;
  clientHgei?: string;
}

export interface HCapBundle {
  chain: string[];
  tokenIdHex: string;
  issuerHgei: string;
  audienceHgei: string;
  targetServiceHgei: string;
  parentTransportPkHex: string;
  parentHcapPkHex: string;
  allowedOps: number[];
  maxCostBudget: number;
  grantExpiryUtcS: number;
  heartbeatWindowS: number;
}

export interface AuthUser {
  id: number;
  email: string;
  fullName: string;
  role: string;
}

export interface BlogPost {
  id: number;
  author_id: number;
  title: string;
  slug: string;
  excerpt: string;
  content: string;
  category: string;
  published: boolean;
  extra_fields?: Record<string, unknown>;
  created_at: string;
  updated_at: string;
  author_name?: string;
  author_email?: string;
  flip_deduplicated?: boolean;
}

export interface BackendHealth {
  ok: boolean;
  service: string;
  postgres: {
    connected: boolean;
    postCount: number;
    error?: string;
  };
  activeWsClients: number;
}

export interface AuthResponse {
  ok: boolean;
  token: string;
  user: AuthUser;
  hcapBundle?: HCapBundle;
}

export interface PostsQuery {
  q?: string;
  category?: string;
  page?: number;
  limit?: number;
  includeDrafts?: boolean;
}

export interface PostsResponse {
  ok: boolean;
  posts: BlogPost[];
  categories: string[];
  pagination: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
  };
}

export interface PostPayload {
  id?: number;
  title: string;
  category: string;
  excerpt: string;
  content: string;
  published: boolean;
  extra_fields?: Record<string, unknown>;
}

export interface BulkExportStats {
  bytesReceived: number;
  durationMs: number;
  mbPerSec: number;
}

export interface BlogWsMessage {
  type?: 'POST_PUBLISHED' | 'POST_UPDATED' | 'POST_DELETED';
  post?: BlogPost;
  postId?: number;
  published?: boolean;
}
