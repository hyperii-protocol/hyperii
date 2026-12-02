export type UserRole = 'admin' | 'reader';

export type AppView = 'stories' | 'saved' | 'analytics' | 'admin' | 'account';

export type PostSortOption = 'newest' | 'oldest' | 'views' | 'title';

export interface AuthUser {
  id: number;
  email: string;
  fullName: string;
  bio: string;
  role: UserRole;
  createdAt?: string;
}

export interface Article {
  id: number;
  author_id: number;
  title: string;
  slug: string;
  excerpt: string;
  content: string;
  category: string;
  tags: string[];
  published: boolean;
  views_count: number;
  metadata?: Record<string, unknown>;
  created_at: string;
  updated_at: string;
  author_name?: string;
  author_email?: string;
  bookmarked?: boolean;
}

export interface ArticlePayload {
  id?: number;
  title: string;
  category: string;
  tags: string[];
  excerpt: string;
  content: string;
  published: boolean;
  metadata?: Record<string, unknown>;
}

export interface ArticleListQuery {
  q?: string;
  category?: string;
  tag?: string;
  sort?: PostSortOption;
  page?: number;
  limit?: number;
  includeDrafts?: boolean;
}

export interface ArticleListResponse {
  ok: boolean;
  posts: Article[];
  categories: string[];
  tags: string[];
  pagination: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
  };
}

export interface HealthResponse {
  ok: boolean;
  service: string;
  version: string;
  database: {
    connected: boolean;
    postCount: number;
    publishedPostCount?: number;
    error?: string;
  };
  activeWsClients: number;
  timestamp: string;
}

export interface AuthResponse {
  ok: boolean;
  token: string;
  user: AuthUser;
}

export interface AnalyticsOverview {
  totalPosts: number;
  publishedPosts: number;
  draftPosts: number;
  totalViews: number;
  totalBookmarks: number;
  totalUsers: number;
  activeReadersOnline: number;
  categories: Array<{ category: string; count: number; views: number }>;
  topPosts: Array<{
    id: number;
    title: string;
    slug: string;
    category: string;
    views_count: number;
  }>;
}

export interface RealtimeMessage {
  type: 'POST_PUBLISHED' | 'POST_UPDATED' | 'POST_DELETED' | 'PRESENCE_UPDATED' | 'PONG';
  post?: Article;
  postId?: number;
  published?: boolean;
  activeClients?: number;
  timestamp?: string;
}

export interface TriageSubmissionResponse {
  ok: boolean;
  action: 'SUMMARIZED_CLEAN' | 'DELETED_POST';
  summary?: string;
  deletedPostId?: number;
  deletedTitle?: string;
  executedBy: string;
  note: string;
}

export interface ToastItem {
  id: string;
  tone: 'success' | 'info' | 'error';
  message: string;
}
