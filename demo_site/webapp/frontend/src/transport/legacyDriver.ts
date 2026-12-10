import type {
  AuthResponse,
  AuthUser,
  BackendHealth,
  BlogPost,
  BlogWsMessage,
  BulkExportStats,
  PostPayload,
  PostsQuery,
  PostsResponse,
} from '../types';
import type { ApiTransport } from './interface';

function resolveHost(): string {
  if (typeof window !== 'undefined' && window.location.hostname) {
    return window.location.hostname;
  }
  return 'localhost';
}

function resolveUseTls(): boolean {
  const raw = (import.meta.env.VITE_TLS_ENABLED as string | undefined)?.trim().toLowerCase();
  if (raw === 'false' || raw === '0') return false;
  if (raw === 'true' || raw === '1') return true;
  // Default to TLS enabled to match Docker `legacy-api` (`TLS_ENABLED: "true"`).
  return true;
}

function resolveUseProxy(): boolean {
  const raw = (import.meta.env.VITE_USE_PROXY as string | undefined)?.trim().toLowerCase();
  return raw === 'true' || raw === '1';
}

const HOST = resolveHost();
const USE_PROXY = resolveUseProxy();
export const LEGACY_TLS_ENABLED = resolveUseTls();
const HTTP_SCHEME = LEGACY_TLS_ENABLED ? 'https' : 'http';
const WS_SCHEME = LEGACY_TLS_ENABLED ? 'wss' : 'ws';

const PAGE_WS_SCHEME =
  typeof window !== 'undefined' && window.location.protocol === 'https:' ? 'wss' : 'ws';
const PAGE_HOST = typeof window !== 'undefined' ? window.location.host : 'localhost:5175';

export const API_BASE_URL =
  (import.meta.env.VITE_API_BASE_URL as string | undefined) ||
  (USE_PROXY ? '' : `${HTTP_SCHEME}://${HOST}:3001`);
export const WS_URL =
  (import.meta.env.VITE_WS_URL as string | undefined) ||
  (USE_PROXY ? `${PAGE_WS_SCHEME}://${PAGE_HOST}/ws` : `${WS_SCHEME}://${HOST}:3002/ws`);

async function restRequest<T>(
  path: string,
  options: {
    method?: 'GET' | 'POST' | 'PUT' | 'DELETE';
    body?: unknown;
    token?: string | null;
    idempotencyKey?: string;
  } = {},
): Promise<T> {
  const headers: Record<string, string> = {};
  if (options.body !== undefined) headers['Content-Type'] = 'application/json';
  if (options.token) headers['Authorization'] = `Bearer ${options.token}`;
  if (options.idempotencyKey) headers['X-Idempotency-Key'] = options.idempotencyKey;

  const res = await fetch(`${API_BASE_URL}${path}`, {
    method: options.method ?? 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    cache: 'no-store',
  });

  const rawText = await res.text();
  let parsed: (T & { error?: string }) | null = null;
  if (rawText) {
    try {
      parsed = JSON.parse(rawText) as T & { error?: string };
    } catch {
      parsed = null;
    }
  }

  if (!res.ok) {
    const detail = parsed?.error || rawText.slice(0, 200) || `Request failed (${res.status})`;
    throw new Error(detail);
  }

  if (parsed === null) {
    throw new Error(`Invalid JSON response (${res.status})`);
  }

  return parsed;
}

export const legacyDriver: ApiTransport = {
  getHealth() {
    return restRequest<BackendHealth>('/api/health');
  },

  login(email, password) {
    return restRequest<AuthResponse>('/api/auth/login', {
      method: 'POST',
      body: { email, password },
    });
  },

  register(email, password, fullName) {
    return restRequest<AuthResponse>('/api/auth/register', {
      method: 'POST',
      body: { email, password, fullName },
    });
  },

  async getMe(token) {
    const res = await restRequest<{ ok: boolean; user: AuthUser }>('/api/auth/me', { token });
    return res.user;
  },

  listPosts(query: PostsQuery, token?: string | null) {
    const params = new URLSearchParams({
      q: query.q ?? '',
      category: query.category ?? 'ALL',
      page: String(query.page ?? 1),
      limit: String(query.limit ?? 9),
    });
    if (query.includeDrafts) {
      params.set('includeDrafts', 'true');
    }
    return restRequest<PostsResponse>(`/api/posts?${params.toString()}`, { token });
  },

  async createPost(payload: PostPayload, token: string, options?: { idempotencyKey?: string }) {
    const res = await restRequest<{ ok: boolean; post: BlogPost }>('/api/posts', {
      method: 'POST',
      token,
      body: payload,
      idempotencyKey: options?.idempotencyKey,
    });
    return res.post;
  },

  async updatePost(id: number, payload: PostPayload, token: string) {
    const res = await restRequest<{ ok: boolean; post: BlogPost }>(`/api/posts/${id}`, {
      method: 'PUT',
      token,
      body: payload,
    });
    return res.post;
  },

  async deletePost(id: number, token: string) {
    await restRequest(`/api/posts/${id}`, {
      method: 'DELETE',
      token,
    });
  },

  async bulkExport(onProgress?: (bytesReceived: number) => void): Promise<BulkExportStats> {
    const startedAt = performance.now();
    const res = await fetch(`${API_BASE_URL}/api/posts/export`, {
      method: 'GET',
      cache: 'no-store',
    });

    if (!res.ok) {
      const errText = await res.text();
      throw new Error(errText || `Bulk export failed (${res.status})`);
    }

    let bytesReceived = 0;
    if (res.body) {
      const reader = res.body.getReader();
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value) {
            bytesReceived += value.byteLength;
            onProgress?.(bytesReceived);
          }
        }
      } finally {
        reader.releaseLock();
      }
    } else {
      const buf = await res.arrayBuffer();
      bytesReceived = buf.byteLength;
      onProgress?.(bytesReceived);
    }

    const durationMs = Math.max(1, performance.now() - startedAt);
    const mb = bytesReceived / (1024 * 1024);
    const mbPerSec = mb / (durationMs / 1000);
    return { bytesReceived, durationMs, mbPerSec };
  },

  subscribeEvents({ onStatusChange, onMessage }) {
    let disposed = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    let ws: WebSocket | null = null;
    let backoffMs = 2500;

    const connect = () => {
      if (disposed) return;
      ws = new WebSocket(WS_URL);
      ws.onopen = () => {
        backoffMs = 2500;
        onStatusChange(true);
      };
      ws.onclose = () => {
        onStatusChange(false);
        if (!disposed) {
          timer = setTimeout(connect, backoffMs);
          backoffMs = Math.min(15_000, backoffMs * 2);
        }
      };
      ws.onerror = () => onStatusChange(false);
      ws.onmessage = (event) => {
        if (typeof event.data !== 'string') return;
        try {
          onMessage(JSON.parse(event.data) as BlogWsMessage);
        } catch {
          // ignore malformed frames
        }
      };
    };

    connect();

    return () => {
      disposed = true;
      if (timer) clearTimeout(timer);
      ws?.close();
    };
  },
};
