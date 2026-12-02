/**
 * StandardDispatch Editorial Transport Adapter — 100% HyperII v3.0 Post-Quantum Binary Tunnel.
 *
 * Replaces all legacy REST `fetch()` calls behind the exact `EditorialTransport` contract
 * so every UI page, modal, search filter, bookmark, analytics rollup, AI editorial triage
 * submission, and 50 MiB bulk export operates natively over `hyperii-wasm` (`X-Wing` +
 * `ChaCha20-Poly1305` + `HES-Aligned v3` + `CPCP` + `FLIP` + `HCapTokenV3` + `Tainted<T>`).
 */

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
import type { EditorialTransport } from './transport';
import {
  hyperiiTunnel,
  type HCapBundle,
  OP_AI_PROCESS_SUBMISSION,
  OP_AUTH_LOGIN,
  OP_AUTH_ME,
  OP_AUTH_PASSWORD,
  OP_AUTH_PROFILE,
  OP_AUTH_REGISTER,
  OP_BOOKMARKS_ADD,
  OP_BOOKMARKS_LIST,
  OP_BOOKMARKS_REMOVE,
  OP_HEALTH_GET,
  OP_POSTS_CREATE,
  OP_POSTS_EXPORT_CSV,
  OP_POSTS_GET,
  OP_POSTS_LIST,
  OP_POSTS_UPDATE,
  OP_STATS_OVERVIEW,
} from './hyperiiTunnel';

/** Generate a fresh non-zero 64-bit `FLIP` idempotency key for state-changing story publishes. */
function generateFlipKey(): bigint {
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  const dv = new DataView(bytes.buffer);
  const val = dv.getBigUint64(0, true);
  return val === 0n ? 1n : val;
}

function triggerBrowserDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

export const apiClient: EditorialTransport = {
  getHealth(): Promise<HealthResponse> {
    return hyperiiTunnel.invoke<HealthResponse>(OP_HEALTH_GET, { trafficClass: 0 });
  },

  async login(email: string, password: string): Promise<AuthResponse> {
    const res = await hyperiiTunnel.invoke<AuthResponse & { hcap?: HCapBundle }>(OP_AUTH_LOGIN, {
      trafficClass: 1,
      body: { email, password },
    });
    if (res.hcap) {
      hyperiiTunnel.setHCapBundle(res.hcap);
    }
    if (res.user?.role === 'admin' && res.token) {
      // Register browser-isolated Human Enclave public key (private key never leaves WASM/browser)
      await hyperiiTunnel.ensureAdminEnclaveRegistered(res.token).catch(() => undefined);
    }
    return { ok: res.ok, token: res.token, user: res.user };
  },

  async register(email: string, password: string, fullName: string): Promise<AuthResponse> {
    const res = await hyperiiTunnel.invoke<AuthResponse & { hcap?: HCapBundle }>(
      OP_AUTH_REGISTER,
      {
        trafficClass: 1,
        body: { email, password, fullName },
      },
    );
    if (res.hcap) {
      hyperiiTunnel.setHCapBundle(res.hcap);
    }
    return { ok: res.ok, token: res.token, user: res.user };
  },

  async getMe(token: string): Promise<AuthUser> {
    const res = await hyperiiTunnel.invoke<{ ok: boolean; user: AuthUser }>(OP_AUTH_ME, {
      trafficClass: 1,
      token,
    });
    return res.user;
  },

  updateProfile(token: string, fullName: string, bio: string): Promise<AuthResponse> {
    return hyperiiTunnel.invoke<AuthResponse>(OP_AUTH_PROFILE, {
      trafficClass: 1,
      token,
      body: { fullName, bio },
    });
  },

  async changePassword(
    token: string,
    currentPassword: string,
    newPassword: string,
  ): Promise<void> {
    await hyperiiTunnel.invoke(OP_AUTH_PASSWORD, {
      trafficClass: 1,
      token,
      body: { currentPassword, newPassword },
    });
  },

  listArticles(query: ArticleListQuery, token?: string | null): Promise<ArticleListResponse> {
    return hyperiiTunnel.invoke<ArticleListResponse>(OP_POSTS_LIST, {
      trafficClass: 2,
      token,
      body: {
        q: query.q ?? '',
        category: query.category ?? 'ALL',
        tag: query.tag ?? '',
        sort: query.sort ?? 'newest',
        page: query.page ?? 1,
        limit: query.limit ?? 9,
        includeDrafts: Boolean(query.includeDrafts),
      },
    });
  },

  async getArticle(slugOrId: string | number, token?: string | null): Promise<Article> {
    const res = await hyperiiTunnel.invoke<{ ok: boolean; post: Article }>(OP_POSTS_GET, {
      trafficClass: 1,
      token,
      body: { slugOrId: String(slugOrId) },
    });
    return res.post;
  },

  async createArticle(payload: ArticlePayload, token: string): Promise<Article> {
    const res = await hyperiiTunnel.invoke<{ ok: boolean; post: Article }>(OP_POSTS_CREATE, {
      trafficClass: 1,
      token,
      includeHcap: true,
      flipKey: generateFlipKey(),
      body: payload,
    });
    return res.post;
  },

  async updateArticle(id: number, payload: ArticlePayload, token: string): Promise<Article> {
    const res = await hyperiiTunnel.invoke<{ ok: boolean; post: Article }>(OP_POSTS_UPDATE, {
      trafficClass: 1,
      token,
      includeHcap: true,
      body: { ...payload, id },
    });
    return res.post;
  },

  async deleteArticle(id: number, token: string): Promise<void> {
    await hyperiiTunnel.approveAndDeletePost(id, token);
  },

  async listBookmarks(token: string): Promise<Article[]> {
    const res = await hyperiiTunnel.invoke<{ ok: boolean; posts: Article[] }>(OP_BOOKMARKS_LIST, {
      trafficClass: 1,
      token,
    });
    return res.posts;
  },

  async addBookmark(postId: number, token: string): Promise<void> {
    await hyperiiTunnel.invoke(OP_BOOKMARKS_ADD, {
      trafficClass: 1,
      token,
      body: { postId },
    });
  },

  async removeBookmark(postId: number, token: string): Promise<void> {
    await hyperiiTunnel.invoke(OP_BOOKMARKS_REMOVE, {
      trafficClass: 1,
      token,
      body: { postId },
    });
  },

  async getAnalytics(): Promise<AnalyticsOverview> {
    const res = await hyperiiTunnel.invoke<{ ok: boolean; stats: AnalyticsOverview }>(
      OP_STATS_OVERVIEW,
      { trafficClass: 2 },
    );
    return res.stats;
  },

  submitEditorialTriage(
    submission: string,
    token: string,
    targetPostId?: number,
    sanitizePolicy: 'clean_summary' | 'none' = 'clean_summary',
  ): Promise<TriageSubmissionResponse> {
    return hyperiiTunnel.invoke<TriageSubmissionResponse>(OP_AI_PROCESS_SUBMISSION, {
      trafficClass: 1,
      token,
      body: {
        submission,
        sanitizePolicy,
        ...(targetPostId ? { targetPostId } : {}),
      },
    });
  },

  async downloadExport(
    format: 'json' | 'csv',
    token?: string | null,
  ): Promise<{ filename: string; bytes: number }> {
    if (format === 'csv') {
      const res = await hyperiiTunnel.invoke<{
        ok: boolean;
        filename: string;
        csv: string;
        bytes: number;
      }>(OP_POSTS_EXPORT_CSV, {
        trafficClass: 2,
        token,
      });
      const blob = new Blob([res.csv], { type: 'text/csv;charset=utf-8' });
      triggerBrowserDownload(blob, res.filename || 'standarddispatch-stories.csv');
      return { filename: res.filename || 'standarddispatch-stories.csv', bytes: blob.size };
    }

    const streamed = await hyperiiTunnel.streamJsonExport(token);
    triggerBrowserDownload(streamed.blob, streamed.filename);
    return { filename: streamed.filename, bytes: streamed.bytes };
  },

  clearSession(): void {
    hyperiiTunnel.clearAuthSession();
  },
};
