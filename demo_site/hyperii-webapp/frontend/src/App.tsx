import { AlertCircle, Bookmark, PenSquare } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { AccountSettingsView } from './components/AccountSettingsView';
import { AdminDashboardView } from './components/AdminDashboardView';
import { AnalyticsView } from './components/AnalyticsView';
import { ArticleCard } from './components/ArticleCard';
import { ArticleReader } from './components/ArticleReader';
import { ArticleSkeletonGrid } from './components/ArticleSkeleton';
import { AuthModal } from './components/AuthModal';
import { ConfirmDialog } from './components/ConfirmDialog';
import { PostEditorModal } from './components/PostEditorModal';
import { SessionCapabilityPanel } from './components/SessionCapabilityPanel';
import { StoriesHeader } from './components/StoriesHeader';
import { ToastContainer } from './components/ToastContainer';
import { TopNavBar } from './components/TopNavBar';
import { apiClient } from './services/apiClient';
import { subscribeRealtime } from './services/realtimeClient';
import type {
  AnalyticsOverview,
  AppView,
  Article,
  ArticlePayload,
  AuthUser,
  HealthResponse,
  PostSortOption,
  ToastItem,
} from './types/models';

const TOKEN_KEY = 'sd_auth_token';
const USER_KEY = 'sd_auth_user';

export function App() {
  const [token, setToken] = useState<string | null>(() => localStorage.getItem(TOKEN_KEY));
  const [user, setUser] = useState<AuthUser | null>(() => {
    const raw = localStorage.getItem(USER_KEY);
    if (!raw) return null;
    try {
      return JSON.parse(raw) as AuthUser;
    } catch {
      return null;
    }
  });

  const isAdmin = user?.role === 'admin';

  const [activeView, setActiveView] = useState<AppView>('stories');
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [wsConnected, setWsConnected] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  // Stories feed state
  const [articles, setArticles] = useState<Article[]>([]);
  const [loadingArticles, setLoadingArticles] = useState(true);
  const [categories, setCategories] = useState<string[]>([]);
  const [tags, setTags] = useState<string[]>([]);
  const [searchInput, setSearchInput] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [selectedCategory, setSelectedCategory] = useState('ALL');
  const [selectedTag, setSelectedTag] = useState('');
  const [sort, setSort] = useState<PostSortOption>('newest');
  const [includeDrafts, setIncludeDrafts] = useState(true);
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [totalPosts, setTotalPosts] = useState(0);

  // Saved bookmarks & Analytics state
  const [bookmarks, setBookmarks] = useState<Article[]>([]);
  const [loadingBookmarks, setLoadingBookmarks] = useState(false);
  const [analytics, setAnalytics] = useState<AnalyticsOverview | null>(null);
  const [loadingAnalytics, setLoadingAnalytics] = useState(false);

  // Modals & active reader
  const [selectedArticle, setSelectedArticle] = useState<Article | null>(null);
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [editorOpen, setEditorOpen] = useState(false);
  const [editingArticle, setEditingArticle] = useState<Article | null>(null);
  const [deletingTarget, setDeletingTarget] = useState<Article | null>(null);
  const [deletingBusy, setDeletingBusy] = useState(false);

  const listSeqRef = useRef(0);
  const isAdminRef = useRef(isAdmin);
  isAdminRef.current = isAdmin;

  const pushToast = useCallback((tone: ToastItem['tone'], message: string) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    setToasts((prev) => [...prev.slice(-3), { id, tone, message }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4500);
  }, []);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  useEffect(() => {
    const timer = setTimeout(() => {
      setDebouncedSearch(searchInput);
    }, 200);
    return () => clearTimeout(timer);
  }, [searchInput]);

  const saveSession = useCallback((nextToken: string, nextUser: AuthUser) => {
    localStorage.setItem(TOKEN_KEY, nextToken);
    localStorage.setItem(USER_KEY, JSON.stringify(nextUser));
    setToken(nextToken);
    setUser(nextUser);
    setErrorMsg(null);
  }, []);

  const logout = useCallback(() => {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
    apiClient.clearSession?.();
    setToken(null);
    setUser(null);
    setBookmarks([]);
    setErrorMsg(null);
    setSelectedArticle((prev) => (prev && !prev.published ? null : prev));
    setActiveView((prev) =>
      prev === 'saved' || prev === 'account' || prev === 'admin' ? 'stories' : prev,
    );
    pushToast('info', 'Signed out successfully.');
  }, [pushToast]);

  const fetchHealth = useCallback(async () => {
    try {
      setHealth(await apiClient.getHealth());
    } catch {
      // handled by stories fetch error
    }
  }, []);

  const fetchArticles = useCallback(async () => {
    const seq = ++listSeqRef.current;
    try {
      const data = await apiClient.listArticles(
        {
          q: debouncedSearch,
          category: selectedCategory,
          tag: selectedTag || undefined,
          sort,
          page,
          limit: 9,
          includeDrafts: isAdmin && includeDrafts,
        },
        token,
      );
      if (seq !== listSeqRef.current) return;
      setArticles(data.posts);
      setCategories(data.categories);
      setTags(data.tags);
      setTotalPages(data.pagination.totalPages);
      setTotalPosts(data.pagination.total);
      if (data.posts.length === 0 && page > 1) {
        setPage((p) => Math.max(1, p - 1));
      }
      setErrorMsg(null);
    } catch (err) {
      if (seq !== listSeqRef.current) return;
      setErrorMsg(err instanceof Error ? err.message : 'Unable to load stories.');
    } finally {
      if (seq === listSeqRef.current) {
        setLoadingArticles(false);
      }
    }
  }, [debouncedSearch, selectedCategory, selectedTag, sort, page, isAdmin, includeDrafts, token]);

  const fetchBookmarks = useCallback(async () => {
    if (!token) {
      setBookmarks([]);
      return;
    }
    setLoadingBookmarks(true);
    try {
      setBookmarks(await apiClient.listBookmarks(token));
    } catch {
      // ignore if token expired
    } finally {
      setLoadingBookmarks(false);
    }
  }, [token]);

  const fetchAnalytics = useCallback(async () => {
    setLoadingAnalytics(true);
    try {
      setAnalytics(await apiClient.getAnalytics());
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to load analytics.');
    } finally {
      setLoadingAnalytics(false);
    }
  }, []);

  const fetchArticlesRef = useRef(fetchArticles);
  fetchArticlesRef.current = fetchArticles;
  const fetchBookmarksRef = useRef(fetchBookmarks);
  fetchBookmarksRef.current = fetchBookmarks;
  const fetchHealthRef = useRef(fetchHealth);
  fetchHealthRef.current = fetchHealth;
  const fetchAnalyticsRef = useRef(fetchAnalytics);
  fetchAnalyticsRef.current = fetchAnalytics;
  const activeViewRef = useRef(activeView);
  activeViewRef.current = activeView;

  useEffect(() => {
    void fetchHealth();
  }, [fetchHealth]);

  useEffect(() => {
    if (!token) return;
    let cancelled = false;
    apiClient
      .getMe(token)
      .then((freshUser) => {
        if (cancelled) return;
        localStorage.setItem(USER_KEY, JSON.stringify(freshUser));
        setUser(freshUser);
      })
      .catch(() => {
        if (!cancelled) logout();
      });
    return () => {
      cancelled = true;
    };
  }, [token, logout]);

  useEffect(() => {
    void fetchArticles();
  }, [fetchArticles]);

  useEffect(() => {
    void fetchBookmarks();
  }, [fetchBookmarks]);

  useEffect(() => {
    if (activeView === 'analytics' || activeView === 'admin') {
      void fetchAnalytics();
    }
  }, [activeView, fetchAnalytics]);

  useEffect(() => {
    return subscribeRealtime({
      onStatusChange: setWsConnected,
      onMessage: (msg) => {
        const refreshMetrics =
          activeViewRef.current === 'analytics' || activeViewRef.current === 'admin';
        if (msg.type === 'POST_PUBLISHED' && msg.post) {
          pushToast('info', `New story published: "${msg.post.title}"`);
          void fetchArticlesRef.current();
          void fetchHealthRef.current();
          if (refreshMetrics) void fetchAnalyticsRef.current();
        } else if (msg.type === 'POST_UPDATED') {
          if (msg.post) {
            const updated = msg.post;
            setSelectedArticle((prev) =>
              prev?.id === updated.id ? { ...prev, ...updated, bookmarked: prev.bookmarked } : prev,
            );
            setBookmarks((prev) =>
              prev.map((b) => (b.id === updated.id ? { ...b, ...updated, bookmarked: true } : b)),
            );
            void fetchBookmarksRef.current();
          } else if (msg.postId && msg.published === false && !isAdminRef.current) {
            setSelectedArticle((prev) => (prev?.id === msg.postId ? null : prev));
            setArticles((prev) => prev.filter((a) => a.id !== msg.postId));
            setBookmarks((prev) => prev.filter((b) => b.id !== msg.postId));
          }
          void fetchArticlesRef.current();
          void fetchHealthRef.current();
          if (refreshMetrics) void fetchAnalyticsRef.current();
        } else if (msg.type === 'POST_DELETED' && msg.postId) {
          setSelectedArticle((prev) => (prev?.id === msg.postId ? null : prev));
          setArticles((prev) => prev.filter((a) => a.id !== msg.postId));
          setBookmarks((prev) => prev.filter((b) => b.id !== msg.postId));
          void fetchArticlesRef.current();
          void fetchHealthRef.current();
          if (refreshMetrics) void fetchAnalyticsRef.current();
        } else if (msg.type === 'PRESENCE_UPDATED' && typeof msg.activeClients === 'number') {
          setAnalytics((prev) =>
            prev ? { ...prev, activeReadersOnline: msg.activeClients! } : prev,
          );
        }
      },
    });
  }, [pushToast]);

  const handleOpenArticle = async (article: Article) => {
    setSelectedArticle(article);
    setActiveView('stories');
    try {
      const fresh = await apiClient.getArticle(article.slug, token);
      setSelectedArticle(fresh);
      setArticles((prev) =>
        prev.map((a) => (a.id === fresh.id ? { ...a, views_count: fresh.views_count } : a)),
      );
      setBookmarks((prev) =>
        prev.map((b) => (b.id === fresh.id ? { ...b, views_count: fresh.views_count } : b)),
      );
    } catch {
      // keep currently loaded copy if transient
    }
  };

  const handleOpenBySlug = async (slug: string) => {
    try {
      const fresh = await apiClient.getArticle(slug, token);
      setSelectedArticle(fresh);
      setArticles((prev) =>
        prev.map((a) => (a.id === fresh.id ? { ...a, views_count: fresh.views_count } : a)),
      );
      setBookmarks((prev) =>
        prev.map((b) => (b.id === fresh.id ? { ...b, views_count: fresh.views_count } : b)),
      );
      setActiveView('stories');
    } catch (err) {
      pushToast('error', err instanceof Error ? err.message : 'Unable to open article.');
    }
  };

  const handleLogin = async (email: string, password: string) => {
    const res = await apiClient.login(email, password);
    saveSession(res.token, res.user);
    pushToast('success', `Welcome back, ${res.user.fullName}.`);
  };

  const handleRegister = async (email: string, password: string, fullName: string) => {
    const res = await apiClient.register(email, password, fullName);
    saveSession(res.token, res.user);
    pushToast('success', `Account created. Welcome, ${res.user.fullName}!`);
  };

  const handleSaveArticle = async (payload: ArticlePayload) => {
    if (!token) throw new Error('Please sign in as an Administrator first.');
    if (payload.id) {
      const updated = await apiClient.updateArticle(payload.id, payload, token);
      setSelectedArticle((prev) => (prev?.id === updated.id ? { ...prev, ...updated } : prev));
      pushToast('success', 'Story updated successfully.');
    } else {
      const created = await apiClient.createArticle(payload, token);
      pushToast('success', created.published ? 'Story published!' : 'Draft saved.');
    }
    await Promise.all([fetchArticles(), fetchHealth()]);
    if (activeView === 'analytics' || activeView === 'admin') await fetchAnalytics();
  };

  const handleTogglePublish = async (article: Article) => {
    if (!token) return;
    const nextPublished = !article.published;
    const updated = await apiClient.updateArticle(
      article.id,
      {
        id: article.id,
        title: article.title,
        category: article.category,
        tags: article.tags,
        excerpt: article.excerpt,
        content: article.content,
        published: nextPublished,
        metadata: article.metadata ?? {},
      },
      token,
    );
    setSelectedArticle((prev) => (prev?.id === updated.id ? { ...prev, ...updated } : prev));
    pushToast('success', nextPublished ? 'Story published live.' : 'Story moved to drafts.');
    await Promise.all([fetchArticles(), fetchHealth(), fetchAnalytics()]);
  };

  const handleConfirmDelete = async () => {
    if (!deletingTarget || !token) return;
    setDeletingBusy(true);
    try {
      const targetId = deletingTarget.id;
      await apiClient.deleteArticle(targetId, token);
      setArticles((prev) => prev.filter((a) => a.id !== targetId));
      setBookmarks((prev) => prev.filter((b) => b.id !== targetId));
      if (selectedArticle?.id === targetId) setSelectedArticle(null);
      setDeletingTarget(null);
      pushToast('info', 'Story deleted.');
      await Promise.all([fetchArticles(), fetchHealth()]);
      if (activeView === 'analytics' || activeView === 'admin') await fetchAnalytics();
    } catch (err) {
      pushToast('error', err instanceof Error ? err.message : 'Failed to delete story.');
    } finally {
      setDeletingBusy(false);
    }
  };

  const handleToggleBookmark = async (article: Article) => {
    if (!token) {
      setAuthModalOpen(true);
      return;
    }
    const nextBookmarked = !article.bookmarked;
    try {
      if (nextBookmarked) {
        await apiClient.addBookmark(article.id, token);
        pushToast('success', 'Saved to your reading list.');
      } else {
        await apiClient.removeBookmark(article.id, token);
        pushToast('info', 'Removed from your reading list.');
      }
      setArticles((prev) =>
        prev.map((a) => (a.id === article.id ? { ...a, bookmarked: nextBookmarked } : a)),
      );
      setSelectedArticle((prev) =>
        prev?.id === article.id ? { ...prev, bookmarked: nextBookmarked } : prev,
      );
      await fetchBookmarks();
    } catch (err) {
      pushToast('error', err instanceof Error ? err.message : 'Unable to update bookmark.');
    }
  };

  const handleUpdateProfile = async (fullName: string, bio: string) => {
    if (!token) return;
    const res = await apiClient.updateProfile(token, fullName, bio);
    saveSession(res.token, res.user);
    pushToast('success', 'Profile updated.');
  };

  const handleChangePassword = async (currentPassword: string, newPassword: string) => {
    if (!token) return;
    await apiClient.changePassword(token, currentPassword, newPassword);
    pushToast('success', 'Password changed successfully.');
  };

  const handleExport = async (format: 'json' | 'csv') => {
    try {
      const { filename, bytes } = await apiClient.downloadExport(format, token);
      const mb = (bytes / (1024 * 1024)).toFixed(1);
      pushToast('success', `Downloaded ${filename} (${mb} MB)`);
    } catch (err) {
      pushToast('error', err instanceof Error ? err.message : 'Export failed.');
    }
  };

  const handleSubmitTriage = async (
    submission: string,
    targetPostId?: number,
    sanitizePolicy?: 'clean_summary' | 'none',
  ) => {
    if (!token) throw new Error('Please sign in first.');
    const res = await apiClient.submitEditorialTriage(
      submission,
      token,
      targetPostId,
      sanitizePolicy,
    );
    pushToast('info', res.note);
    await Promise.all([fetchArticles(), fetchHealth(), fetchAnalytics()]);
    return res;
  };

  const handleSelectTag = (nextTag: string) => {
    setSelectedArticle(null);
    setActiveView('stories');
    setSelectedTag(nextTag);
    setPage(1);
  };

  const openNewEditor = () => {
    setEditingArticle(null);
    setEditorOpen(true);
  };

  const openEditEditor = (article: Article) => {
    setEditingArticle(article);
    setEditorOpen(true);
  };

  const showFeaturedSpotlight =
    page === 1 &&
    !debouncedSearch &&
    selectedCategory === 'ALL' &&
    !selectedTag &&
    sort === 'newest' &&
    articles.length > 0;

  const featuredArticle = showFeaturedSpotlight ? articles[0] : null;
  const gridArticles = showFeaturedSpotlight ? articles.slice(1) : articles;

  return (
    <div className="flex min-h-screen flex-col bg-slate-50 text-slate-900">
      <TopNavBar
        activeView={activeView}
        onSelectView={(view) => {
          setSelectedArticle(null);
          setActiveView(view);
        }}
        wsConnected={wsConnected}
        user={user}
        isAdmin={isAdmin}
        savedCount={bookmarks.length}
        onWriteStory={openNewEditor}
        onOpenAuth={() => setAuthModalOpen(true)}
        onLogout={logout}
      />

      <main className="mx-auto w-full max-w-7xl flex-1 space-y-6 px-4 py-7 sm:px-6 lg:px-8">
        {errorMsg && (
          <div className="flex items-start gap-2.5 rounded-xl border border-rose-200 bg-rose-50 p-3.5 text-xs text-rose-800">
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
            <div>{errorMsg}</div>
          </div>
        )}

        {selectedArticle ? (
          <ArticleReader
            article={selectedArticle}
            isAdmin={isAdmin}
            canBookmark={Boolean(user)}
            onBack={() => setSelectedArticle(null)}
            onEdit={openEditEditor}
            onDelete={setDeletingTarget}
            onToggleBookmark={(a) => void handleToggleBookmark(a)}
            onSelectTag={handleSelectTag}
          />
        ) : activeView === 'admin' && isAdmin && token ? (
          <AdminDashboardView
            token={token}
            stats={analytics}
            loadingStats={loadingAnalytics}
            onRefreshAll={() => {
              void fetchAnalytics();
              void fetchArticles();
              void fetchHealth();
            }}
            onNewStory={openNewEditor}
            onReadArticle={(a) => void handleOpenArticle(a)}
            onOpenArticleBySlug={(slug) => void handleOpenBySlug(slug)}
            onEditArticle={openEditEditor}
            onDeleteArticle={setDeletingTarget}
            onTogglePublish={handleTogglePublish}
            onExport={handleExport}
            onSubmitTriage={handleSubmitTriage}
            securitySlot={<SessionCapabilityPanel token={token} onToast={pushToast} />}
          />
        ) : activeView === 'analytics' ? (
          <AnalyticsView
            stats={analytics}
            loading={loadingAnalytics}
            isAuthenticated={Boolean(user)}
            isAdmin={isAdmin}
            onExport={handleExport}
            onSubmitTriage={handleSubmitTriage}
            onOpenArticleBySlug={(slug) => void handleOpenBySlug(slug)}
          />
        ) : activeView === 'account' && user ? (
          <AccountSettingsView
            user={user}
            onUpdateProfile={handleUpdateProfile}
            onChangePassword={handleChangePassword}
          />
        ) : activeView === 'saved' && user ? (
          <section className="space-y-5 animate-slide-up">
            <div className="rounded-2xl border border-slate-200/90 bg-white p-6 shadow-xs">
              <div className="flex items-center gap-3">
                <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-indigo-50 text-indigo-600">
                  <Bookmark className="h-5 w-5" />
                </div>
                <div>
                  <h1 className="text-lg font-bold text-slate-900">Saved Reading List</h1>
                  <p className="text-xs text-slate-500 tabular-nums">
                    {bookmarks.length} bookmarked {bookmarks.length === 1 ? 'story' : 'stories'}
                  </p>
                </div>
              </div>
            </div>

            {loadingBookmarks ? (
              <ArticleSkeletonGrid count={3} />
            ) : bookmarks.length === 0 ? (
              <div className="rounded-2xl border border-dashed border-slate-300 bg-white p-12 text-center">
                <p className="text-sm font-semibold text-slate-700">Your reading list is empty</p>
                <p className="mt-1 text-xs text-slate-500">
                  Click the bookmark icon on any article to save it for later reading.
                </p>
                <button
                  type="button"
                  onClick={() => setActiveView('stories')}
                  className="mt-4 rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-600"
                >
                  Browse Stories
                </button>
              </div>
            ) : (
              <div className="grid grid-cols-1 gap-5 md:grid-cols-2 lg:grid-cols-3">
                {bookmarks.map((article) => (
                  <ArticleCard
                    key={article.id}
                    article={article}
                    isAdmin={isAdmin}
                    canBookmark={true}
                    onRead={(a) => void handleOpenArticle(a)}
                    onEdit={openEditEditor}
                    onDelete={setDeletingTarget}
                    onToggleBookmark={(a) => void handleToggleBookmark(a)}
                    onSelectTag={handleSelectTag}
                  />
                ))}
              </div>
            )}
          </section>
        ) : (
          <>
            <StoriesHeader
              publishedCount={
                health?.database.publishedPostCount ?? health?.database.postCount ?? totalPosts
              }
              isAdmin={isAdmin}
              categories={categories}
              tags={tags}
              selectedCategory={selectedCategory}
              selectedTag={selectedTag}
              sort={sort}
              includeDrafts={includeDrafts}
              search={searchInput}
              onNewStory={openNewEditor}
              onOpenDashboard={isAdmin ? () => setActiveView('admin') : undefined}
              onSelectCategory={(cat) => {
                setSelectedCategory(cat);
                setPage(1);
              }}
              onSelectTag={(nextTag) => {
                setSelectedTag(nextTag);
                setPage(1);
              }}
              onSortChange={(nextSort) => {
                setSort(nextSort);
                setPage(1);
              }}
              onToggleDrafts={(inc) => {
                setIncludeDrafts(inc);
                setPage(1);
              }}
              onSearchChange={(q) => {
                setSearchInput(q);
                setPage(1);
              }}
            />

            {loadingArticles ? (
              <ArticleSkeletonGrid count={6} />
            ) : articles.length === 0 ? (
              <div className="rounded-2xl border border-dashed border-slate-300 bg-white p-12 text-center">
                <p className="text-sm font-semibold text-slate-700">No stories matched your filters</p>
                <p className="mt-1 text-xs text-slate-500">
                  Try clearing your search query, topic tag, or category filter.
                </p>
                <div className="mt-4 flex items-center justify-center gap-2">
                  {(searchInput || selectedCategory !== 'ALL' || selectedTag) && (
                    <button
                      type="button"
                      onClick={() => {
                        setSearchInput('');
                        setSelectedCategory('ALL');
                        setSelectedTag('');
                        setPage(1);
                      }}
                      className="rounded-lg border border-slate-200 px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
                    >
                      Reset Filters
                    </button>
                  )}
                  {isAdmin && (
                    <button
                      type="button"
                      onClick={openNewEditor}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-500"
                    >
                      <PenSquare className="h-3.5 w-3.5" />
                      <span>Write a Story</span>
                    </button>
                  )}
                </div>
              </div>
            ) : (
              <div className="space-y-5">
                {featuredArticle && (
                  <ArticleCard
                    key={featuredArticle.id}
                    article={featuredArticle}
                    featured={true}
                    isAdmin={isAdmin}
                    canBookmark={Boolean(user)}
                    onRead={(a) => void handleOpenArticle(a)}
                    onEdit={openEditEditor}
                    onDelete={setDeletingTarget}
                    onToggleBookmark={(a) => void handleToggleBookmark(a)}
                    onSelectTag={handleSelectTag}
                  />
                )}

                {gridArticles.length > 0 && (
                  <div className="grid grid-cols-1 gap-5 md:grid-cols-2 lg:grid-cols-3">
                    {gridArticles.map((article) => (
                      <ArticleCard
                        key={article.id}
                        article={article}
                        isAdmin={isAdmin}
                        canBookmark={Boolean(user)}
                        onRead={(a) => void handleOpenArticle(a)}
                        onEdit={openEditEditor}
                        onDelete={setDeletingTarget}
                        onToggleBookmark={(a) => void handleToggleBookmark(a)}
                        onSelectTag={handleSelectTag}
                      />
                    ))}
                  </div>
                )}
              </div>
            )}

            {totalPages > 1 && (
              <div className="flex items-center justify-between rounded-2xl border border-slate-200/90 bg-white px-5 py-3.5 text-xs text-slate-600 shadow-xs">
                <button
                  type="button"
                  disabled={page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  className="rounded-lg border border-slate-200 bg-white px-3.5 py-1.5 font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-40"
                >
                  Previous
                </button>
                <span className="font-mono text-slate-500 tabular-nums">
                  Page {page} of {totalPages}
                </span>
                <button
                  type="button"
                  disabled={page >= totalPages}
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  className="rounded-lg border border-slate-200 bg-white px-3.5 py-1.5 font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-40"
                >
                  Next
                </button>
              </div>
            )}
          </>
        )}
      </main>

      <footer className="mt-12 border-t border-slate-200/80 bg-white">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-2 px-4 py-5 text-xs text-slate-500 sm:px-6 lg:px-8">
          <span>
            <strong className="font-semibold text-slate-800">StandardDispatch</strong> — Enterprise
            Editorial &amp; Research Publishing
          </span>
          <span>© 2026 StandardDispatch Media • Independent Journalism &amp; Technical Briefings</span>
        </div>
      </footer>

      {authModalOpen && (
        <AuthModal
          onClose={() => setAuthModalOpen(false)}
          onLoginSubmit={handleLogin}
          onRegisterSubmit={handleRegister}
        />
      )}

      {editorOpen && isAdmin && (
        <PostEditorModal
          initialArticle={editingArticle}
          onClose={() => {
            setEditorOpen(false);
            setEditingArticle(null);
          }}
          onSave={handleSaveArticle}
        />
      )}

      {deletingTarget && (
        <ConfirmDialog
          title="Delete story?"
          description={`"${deletingTarget.title}" will be permanently removed from StandardDispatch. This action cannot be undone.`}
          confirmLabel="Delete Story"
          busy={deletingBusy}
          onConfirm={() => void handleConfirmDelete()}
          onCancel={() => setDeletingTarget(null)}
        />
      )}

      <ToastContainer toasts={toasts} onDismiss={dismissToast} />
    </div>
  );
}

export default App;
