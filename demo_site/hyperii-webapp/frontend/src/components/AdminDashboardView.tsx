import {
  ArrowUpDown,
  Bookmark,
  CheckCircle2,
  Clock,
  Download,
  Edit3,
  Eye,
  FileText,
  Globe,
  PenSquare,
  Radio,
  RefreshCw,
  Search,
  Sparkles,
  Trash2,
  Users,
  X,
} from 'lucide-react';
import { useCallback, useEffect, useState, type FormEvent, type ReactNode } from 'react';
import { apiClient } from '../services/apiClient';
import type {
  AnalyticsOverview,
  Article,
  PostSortOption,
  TriageSubmissionResponse,
} from '../types/models';

interface AdminDashboardViewProps {
  token: string;
  stats: AnalyticsOverview | null;
  loadingStats: boolean;
  onRefreshAll: () => void;
  onNewStory: () => void;
  onReadArticle: (article: Article) => void;
  onOpenArticleBySlug: (slug: string) => void;
  onEditArticle: (article: Article) => void;
  onDeleteArticle: (article: Article) => void;
  onTogglePublish: (article: Article) => Promise<void>;
  onExport: (format: 'json' | 'csv') => Promise<void>;
  onSubmitTriage: (
    submission: string,
    targetPostId?: number,
    sanitizePolicy?: 'clean_summary' | 'none',
  ) => Promise<TriageSubmissionResponse>;
  securitySlot?: ReactNode;
}

type StatusTab = 'all' | 'published' | 'drafts';

function formatShortDate(iso: string): string {
  return new Date(iso).toLocaleDateString(undefined, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  });
}

export function AdminDashboardView({
  token,
  stats,
  loadingStats,
  onRefreshAll,
  onNewStory,
  onReadArticle,
  onOpenArticleBySlug,
  onEditArticle,
  onDeleteArticle,
  onTogglePublish,
  onExport,
  onSubmitTriage,
  securitySlot,
}: AdminDashboardViewProps) {
  const [rows, setRows] = useState<Article[]>([]);
  const [loadingRows, setLoadingRows] = useState(true);
  const [statusTab, setStatusTab] = useState<StatusTab>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [debouncedQuery, setDebouncedQuery] = useState('');
  const [sort, setSort] = useState<PostSortOption>('newest');
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [totalCount, setTotalCount] = useState(0);
  const [togglingId, setTogglingId] = useState<number | null>(null);
  const [exporting, setExporting] = useState<'json' | 'csv' | null>(null);

  const [triageInput, setTriageInput] = useState('');
  const [triagePolicy, setTriagePolicy] = useState<'clean_summary' | 'none'>('clean_summary');
  const [triageBusy, setTriageBusy] = useState(false);
  const [triageResult, setTriageResult] = useState<string | null>(null);

  useEffect(() => {
    const t = setTimeout(() => setDebouncedQuery(searchQuery), 200);
    return () => clearTimeout(t);
  }, [searchQuery]);

  const loadCatalog = useCallback(async () => {
    setLoadingRows(true);
    try {
      const res = await apiClient.listArticles(
        {
          q: debouncedQuery,
          category: 'ALL',
          sort,
          page,
          limit: 10,
          includeDrafts: statusTab !== 'published',
        },
        token,
      );
      const filtered =
        statusTab === 'drafts' ? res.posts.filter((p) => !p.published) : res.posts;
      setRows(filtered);
      setTotalPages(statusTab === 'drafts' ? 1 : res.pagination.totalPages);
      setTotalCount(statusTab === 'drafts' ? filtered.length : res.pagination.total);
    } finally {
      setLoadingRows(false);
    }
  }, [debouncedQuery, sort, page, statusTab, token]);

  useEffect(() => {
    void loadCatalog();
  }, [loadCatalog, stats?.totalPosts, stats?.draftPosts]);

  const handleToggleStatus = async (article: Article) => {
    setTogglingId(article.id);
    try {
      await onTogglePublish(article);
      await loadCatalog();
    } finally {
      setTogglingId(null);
    }
  };

  const handleExportClick = async (format: 'json' | 'csv') => {
    setExporting(format);
    try {
      await onExport(format);
    } finally {
      setExporting(null);
    }
  };

  const handleTriage = async (e: FormEvent) => {
    e.preventDefault();
    if (!triageInput.trim()) return;
    setTriageBusy(true);
    setTriageResult(null);
    try {
      const res = await onSubmitTriage(triageInput.trim(), undefined, triagePolicy);
      setTriageResult(res.summary ?? res.note);
      setTriageInput('');
    } catch (err) {
      setTriageResult(err instanceof Error ? err.message : 'Unable to process editorial note');
    } finally {
      setTriageBusy(false);
    }
  };

  const kpis = [
    {
      label: 'Total Catalog',
      value: stats ? stats.totalPosts.toLocaleString() : '—',
      sub: stats ? `${stats.publishedPosts.toLocaleString()} live` : '',
      icon: FileText,
      tone: 'bg-indigo-50 text-indigo-600',
    },
    {
      label: 'Draft Queue',
      value: stats ? stats.draftPosts.toLocaleString() : '—',
      sub: 'Awaiting publish',
      icon: Clock,
      tone: 'bg-amber-50 text-amber-600',
    },
    {
      label: 'Total Readership',
      value: stats ? stats.totalViews.toLocaleString() : '—',
      sub: 'Cumulative views',
      icon: Eye,
      tone: 'bg-sky-50 text-sky-600',
    },
    {
      label: 'Saved Bookmarks',
      value: stats ? stats.totalBookmarks.toLocaleString() : '—',
      sub: 'Reader lists',
      icon: Bookmark,
      tone: 'bg-emerald-50 text-emerald-600',
    },
    {
      label: 'Registered Accounts',
      value: stats ? stats.totalUsers.toLocaleString() : '—',
      sub: 'Editors & readers',
      icon: Users,
      tone: 'bg-violet-50 text-violet-600',
    },
    {
      label: 'Active Readers',
      value: stats ? stats.activeReadersOnline.toLocaleString() : '—',
      sub: 'Live right now',
      icon: Radio,
      tone: 'bg-rose-50 text-rose-600',
    },
  ];

  const maxCatCount = Math.max(1, ...(stats?.categories.map((c) => c.count) ?? [1]));

  return (
    <div className="space-y-6 animate-slide-up">
      {/* Executive Admin Command Banner */}
      <div className="relative overflow-hidden rounded-2xl border border-slate-800 bg-gradient-to-br from-slate-900 via-slate-900 to-indigo-950 p-6 text-white shadow-sm sm:p-7">
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -right-12 -top-12 h-56 w-56 rounded-full bg-indigo-500/20 blur-3xl"
        />
        <div className="relative flex flex-col justify-between gap-4 lg:flex-row lg:items-center">
          <div>
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-400/30 bg-emerald-500/15 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-200">
              <CheckCircle2 className="h-3 w-3" />
              Newsroom Operations Active
            </span>
            <h1 className="mt-2.5 text-2xl font-bold tracking-tight text-white">
              Editorial Admin Dashboard
            </h1>
            <p className="mt-1 text-xs text-slate-300">
              Manage publications, moderate drafts, inspect live readership performance, and export
              complete editorial catalogs.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => {
                onRefreshAll();
                void loadCatalog();
              }}
              className="inline-flex items-center gap-1.5 rounded-xl border border-white/15 bg-white/10 px-3.5 py-2 text-xs font-semibold text-white hover:bg-white/20"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loadingStats || loadingRows ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </button>
            <button
              type="button"
              disabled={exporting !== null}
              onClick={() => void handleExportClick('csv')}
              className="inline-flex items-center gap-1.5 rounded-xl border border-white/15 bg-white/10 px-3.5 py-2 text-xs font-semibold text-white hover:bg-white/20 disabled:opacity-50"
            >
              <Download className="h-3.5 w-3.5" />
              <span>{exporting === 'csv' ? 'Exporting...' : 'Export CSV'}</span>
            </button>
            <button
              type="button"
              disabled={exporting !== null}
              onClick={() => void handleExportClick('json')}
              className="inline-flex items-center gap-1.5 rounded-xl border border-white/15 bg-white/10 px-3.5 py-2 text-xs font-semibold text-white hover:bg-white/20 disabled:opacity-50"
            >
              <Download className="h-3.5 w-3.5" />
              <span>{exporting === 'json' ? 'Exporting 50 MiB...' : 'Export 50 MiB Archive'}</span>
            </button>
            <button
              type="button"
              onClick={onNewStory}
              className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-500 px-4 py-2 text-xs font-semibold text-white shadow-sm hover:bg-indigo-400"
            >
              <PenSquare className="h-3.5 w-3.5" />
              <span>Compose Story</span>
            </button>
          </div>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 gap-4 md:grid-cols-3 lg:grid-cols-6">
        {kpis.map((kpi) => {
          const Icon = kpi.icon;
          return (
            <div
              key={kpi.label}
              className="rounded-2xl border border-slate-200/90 bg-white p-4 shadow-xs transition hover:border-slate-300"
            >
              <div className={`inline-flex h-8 w-8 items-center justify-center rounded-xl ${kpi.tone}`}>
                <Icon className="h-4 w-4" />
              </div>
              <p className="mt-3 text-2xl font-bold tracking-tight text-slate-900 tabular-nums">
                {kpi.value}
              </p>
              <p className="text-xs font-semibold text-slate-700">{kpi.label}</p>
              {kpi.sub && <p className="mt-0.5 text-[11px] text-slate-400">{kpi.sub}</p>}
            </div>
          );
        })}
      </div>

      {/* Content Management Table */}
      <div className="overflow-hidden rounded-2xl border border-slate-200/90 bg-white shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 px-6 py-4">
          <div className="flex flex-wrap items-center gap-3">
            <div>
              <h2 className="text-sm font-bold text-slate-900">Editorial Content Manager</h2>
              <p className="text-[11px] text-slate-500 tabular-nums">
                Showing {rows.length} of {totalCount.toLocaleString()} records
              </p>
            </div>
            <div className="flex items-center rounded-xl bg-slate-100 p-1 text-xs font-semibold">
              {(['all', 'published', 'drafts'] as StatusTab[]).map((tab) => (
                <button
                  key={tab}
                  type="button"
                  onClick={() => {
                    setStatusTab(tab);
                    setPage(1);
                  }}
                  className={`rounded-lg px-3 py-1 capitalize transition ${
                    statusTab === tab
                      ? 'bg-white text-slate-900 shadow-2xs'
                      : 'text-slate-500 hover:text-slate-800'
                  }`}
                >
                  {tab}
                </button>
              ))}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <label className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs text-slate-600">
              <ArrowUpDown className="h-3.5 w-3.5 text-slate-400" />
              <select
                value={sort}
                onChange={(e) => {
                  setSort(e.target.value as PostSortOption);
                  setPage(1);
                }}
                className="cursor-pointer bg-transparent font-medium text-slate-700 outline-none"
              >
                <option value="newest">Newest</option>
                <option value="views">Most Viewed</option>
                <option value="oldest">Oldest</option>
                <option value="title">Title (A–Z)</option>
              </select>
            </label>

            <div className="relative min-w-[210px]">
              <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-400" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => {
                  setSearchQuery(e.target.value);
                  setPage(1);
                }}
                placeholder="Filter stories by title..."
                className="w-full rounded-lg border border-slate-200 bg-slate-50 py-1.5 pl-8 pr-7 text-xs outline-none focus:border-indigo-500 focus:bg-white"
              />
              {searchQuery && (
                <button
                  type="button"
                  onClick={() => setSearchQuery('')}
                  aria-label="Clear table filter"
                  className="absolute right-2 top-2 rounded p-0.5 text-slate-400 hover:text-slate-700"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-100 bg-slate-50/80 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
              <tr>
                <th className="px-6 py-3">Story</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Author</th>
                <th className="px-4 py-3 text-right">Views</th>
                <th className="px-4 py-3">Date</th>
                <th className="px-6 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {loadingRows ? (
                Array.from({ length: 5 }).map((_, i) => (
                  <tr key={i}>
                    <td colSpan={6} className="px-6 py-3.5">
                      <div className="h-5 animate-pulse rounded bg-slate-100" />
                    </td>
                  </tr>
                ))
              ) : rows.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-6 py-10 text-center text-slate-500">
                    No editorial stories matched this filter.
                  </td>
                </tr>
              ) : (
                rows.map((article) => (
                  <tr key={article.id} className="transition hover:bg-slate-50/80">
                    <td className="max-w-md px-6 py-3.5">
                      <button
                        type="button"
                        onClick={() => onReadArticle(article)}
                        className="block truncate text-left font-semibold text-slate-900 hover:text-indigo-600"
                      >
                        {article.title}
                      </button>
                      <div className="mt-1 flex items-center gap-1.5 text-[11px] text-slate-400">
                        <span className="rounded bg-slate-100 px-1.5 py-0.5 font-medium text-slate-600">
                          {article.category}
                        </span>
                        {article.tags.slice(0, 2).map((t) => (
                          <span key={t}>#{t}</span>
                        ))}
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3.5">
                      <span
                        className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
                          article.published
                            ? 'bg-emerald-50 text-emerald-700'
                            : 'bg-amber-50 text-amber-800'
                        }`}
                      >
                        <span
                          className={`h-1.5 w-1.5 rounded-full ${
                            article.published ? 'bg-emerald-500' : 'bg-amber-500'
                          }`}
                        />
                        {article.published ? 'Published' : 'Draft'}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3.5 text-slate-600">
                      {article.author_name || 'Editorial Team'}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3.5 text-right font-medium text-slate-700 tabular-nums">
                      {article.views_count.toLocaleString()}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3.5 text-slate-500">
                      {formatShortDate(article.created_at)}
                    </td>
                    <td className="whitespace-nowrap px-6 py-3.5 text-right">
                      <div className="inline-flex items-center gap-1">
                        <button
                          type="button"
                          disabled={togglingId === article.id}
                          onClick={() => void handleToggleStatus(article)}
                          title={article.published ? 'Move to Draft' : 'Publish Live'}
                          className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-semibold text-slate-700 hover:border-indigo-300 hover:text-indigo-700 disabled:opacity-50"
                        >
                          <Globe className="h-3 w-3" />
                          <span>{article.published ? 'Unpublish' : 'Publish'}</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => onEditArticle(article)}
                          title="Edit story"
                          aria-label={`Edit ${article.title}`}
                          className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-800"
                        >
                          <Edit3 className="h-3.5 w-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => onDeleteArticle(article)}
                          title="Delete story"
                          aria-label={`Delete ${article.title}`}
                          className="rounded-lg p-1.5 text-slate-400 hover:bg-rose-50 hover:text-rose-600"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {totalPages > 1 && (
          <div className="flex items-center justify-between border-t border-slate-100 bg-slate-50/50 px-6 py-3 text-xs">
            <span className="text-slate-500 tabular-nums">
              Page {page} of {totalPages}
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="rounded-lg border border-slate-200 bg-white px-3 py-1 font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-40"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={page >= totalPages}
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                className="rounded-lg border border-slate-200 bg-white px-3 py-1 font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Category & Top Stories Split */}
      {stats && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <div className="rounded-2xl border border-slate-200/90 bg-white p-6 shadow-xs">
            <h2 className="text-sm font-bold text-slate-900">Coverage by Category</h2>
            <div className="mt-4 space-y-3.5">
              {stats.categories.map((cat) => (
                <div key={cat.category}>
                  <div className="mb-1 flex items-center justify-between text-xs">
                    <span className="font-semibold text-slate-700">{cat.category}</span>
                    <span className="text-slate-500 tabular-nums">
                      {cat.count.toLocaleString()} stories • {cat.views.toLocaleString()} views
                    </span>
                  </div>
                  <div className="h-2 overflow-hidden rounded-full bg-slate-100">
                    <div
                      className="h-full rounded-full bg-gradient-to-r from-indigo-600 to-indigo-400"
                      style={{ width: `${Math.max(8, Math.round((cat.count / maxCatCount) * 100))}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-2xl border border-slate-200/90 bg-white p-6 shadow-xs">
            <h2 className="text-sm font-bold text-slate-900">Top Performing Stories</h2>
            <div className="mt-4 divide-y divide-slate-100">
              {stats.topPosts.map((post, idx) => (
                <button
                  key={post.id}
                  type="button"
                  onClick={() => onOpenArticleBySlug(post.slug)}
                  className="flex w-full items-center justify-between gap-3 py-2.5 text-left transition hover:text-indigo-600"
                >
                  <div className="flex min-w-0 items-center gap-3">
                    <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-lg bg-slate-100 font-mono text-xs font-bold text-slate-600">
                      {idx + 1}
                    </span>
                    <div className="min-w-0">
                      <p className="truncate text-xs font-semibold text-slate-900">{post.title}</p>
                      <p className="text-[11px] text-slate-500">{post.category}</p>
                    </div>
                  </div>
                  <span className="inline-flex shrink-0 items-center gap-1 rounded-full bg-slate-100 px-2.5 py-0.5 text-[11px] font-semibold text-slate-700 tabular-nums">
                    <Eye className="h-3 w-3 text-slate-400" />
                    {post.views_count.toLocaleString()}
                  </span>
                </button>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Editorial Review Desk */}
      <form
        onSubmit={handleTriage}
        className="space-y-3 rounded-2xl border border-slate-200/90 bg-white p-6 shadow-xs"
      >
        <div className="flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-indigo-50 text-indigo-600">
            <Sparkles className="h-4 w-4" />
          </div>
          <div>
            <h2 className="text-sm font-bold text-slate-900">Editorial Desk Review</h2>
            <p className="text-xs text-slate-500">
              Summarize incoming reader submissions or editorial tips before scheduling.
            </p>
          </div>
        </div>

        <textarea
          rows={2}
          required
          value={triageInput}
          onChange={(e) => setTriageInput(e.target.value)}
          placeholder="Paste a reader note or editorial draft summary request..."
          className="w-full rounded-xl border border-slate-200 px-3.5 py-2 text-sm outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/15"
        />

        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs text-slate-500">
            {triageResult ?? 'Ready to review and summarize editorial notes.'}
          </span>
          <div className="flex flex-wrap items-center gap-2">
            <label className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs text-slate-600">
              <span className="font-medium text-slate-500">Policy:</span>
              <select
                aria-label="Editorial desk review policy"
                value={triagePolicy}
                onChange={(e) => setTriagePolicy(e.target.value as 'clean_summary' | 'none')}
                className="cursor-pointer bg-transparent font-semibold text-slate-700 outline-none"
              >
                <option value="clean_summary">Sanitized Read-Only Summary</option>
                <option value="none">Direct Passthrough (Unsanitized)</option>
              </select>
            </label>
            <button
              type="submit"
              disabled={triageBusy}
              className="rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-600 disabled:opacity-50"
            >
              {triageBusy ? 'Processing...' : 'Summarize Note'}
            </button>
          </div>
        </div>
      </form>

      {securitySlot}
    </div>
  );
}
