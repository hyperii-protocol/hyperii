import type {
  AuthResponse,
  AuthUser,
  BackendHealth,
  BlogPost,
  BlogWsMessage,
  BulkExportStats,
  HyperIITelemetry,
  PostPayload,
  PostsQuery,
  PostsResponse,
} from '../types';

export interface ApiTransport {
  getHealth(): Promise<BackendHealth>;
  login(email: string, password: string): Promise<AuthResponse>;
  register(email: string, password: string, fullName: string): Promise<AuthResponse>;
  getMe(token: string): Promise<AuthUser>;
  listPosts(query: PostsQuery, token?: string | null): Promise<PostsResponse>;
  createPost(
    payload: PostPayload,
    token: string,
    options?: { idempotencyKey?: string },
  ): Promise<BlogPost>;
  updatePost(id: number, payload: PostPayload, token: string): Promise<BlogPost>;
  deletePost(id: number, token: string): Promise<void>;
  bulkExport(onProgress?: (bytesReceived: number) => void): Promise<BulkExportStats>;
  subscribeEvents(handlers: {
    onStatusChange: (connected: boolean) => void;
    onMessage: (msg: BlogWsMessage) => void;
    onTelemetry?: (telemetry: HyperIITelemetry) => void;
  }): () => void;
}

export type BlogTransport = ApiTransport;
