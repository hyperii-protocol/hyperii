import type {
  AnalyticsOverview,
  Article,
  ArticleListQuery,
  ArticleListResponse,
  ArticlePayload,
  AuthResponse,
  AuthUser,
  HealthResponse,
  TriageSubmissionResponse,
} from '../types/models';

/**
 * Clean 1-file transport interface decoupling all UI components from the underlying
 * HTTP/REST transport implementation.
 */
export interface EditorialTransport {
  getHealth(): Promise<HealthResponse>;
  login(email: string, password: string): Promise<AuthResponse>;
  register(email: string, password: string, fullName: string): Promise<AuthResponse>;
  getMe(token: string): Promise<AuthUser>;
  updateProfile(token: string, fullName: string, bio: string): Promise<AuthResponse>;
  changePassword(token: string, currentPassword: string, newPassword: string): Promise<void>;
  listArticles(query: ArticleListQuery, token?: string | null): Promise<ArticleListResponse>;
  getArticle(slugOrId: string | number, token?: string | null): Promise<Article>;
  createArticle(payload: ArticlePayload, token: string): Promise<Article>;
  updateArticle(id: number, payload: ArticlePayload, token: string): Promise<Article>;
  deleteArticle(id: number, token: string): Promise<void>;
  listBookmarks(token: string): Promise<Article[]>;
  addBookmark(postId: number, token: string): Promise<void>;
  removeBookmark(postId: number, token: string): Promise<void>;
  getAnalytics(): Promise<AnalyticsOverview>;
  submitEditorialTriage(
    submission: string,
    token: string,
    targetPostId?: number,
    sanitizePolicy?: 'clean_summary' | 'none',
  ): Promise<TriageSubmissionResponse>;
  downloadExport(format: 'json' | 'csv', token?: string | null): Promise<{ filename: string; bytes: number }>;
  clearSession?(): void;
}
