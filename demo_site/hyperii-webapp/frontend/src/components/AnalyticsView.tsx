import {
  Bookmark,
  Download,
  Eye,
  FileText,
  Radio,
  Sparkles,
  TrendingUp,
  Users,
} from 'lucide-react';
import { useState, type FormEvent } from 'react';
import type { AnalyticsOverview, TriageSubmissionResponse } from '../types/models';

interface AnalyticsViewProps {
  stats: AnalyticsOverview | null;
  loading: boolean;
  isAuthenticated: boolean;
  isAdmin: boolean;
  onExport: (format: 'json' | 'csv') => Promise<void>;
  onSubmitTriage: (
    submission: string,
    targetPostId?: number,
    sanitizePolicy?: 'clean_summary' | 'none',
  ) => Promise<TriageSubmissionResponse>;
  onOpenArticleBySlug: (slug: string) => void;
}

export function AnalyticsView({
  stats,
  loading,
  isAuthenticated,
  isAdmin,
  onExport,
  onSubmitTriage,
  onOpenArticleBySlug,
}: AnalyticsViewProps) {
  const [exporting, setExporting] = useState<'json' | 'csv' | null>(null);
  const [triageInput, setTriageInput] = useState('');
  const [triagePolicy, setTriagePolicy] = useState<'clean_summary' | 'none'>('clean_summary');
  const [triageBusy, setTriageBusy] = useState(false);
  const [triageResult, setTriageResult] = useState<string | null>(null);

  const handleExport = async (format: 'json' | 'csv') => {
    setExporting(format);
    try {
      await onExport(format);
    } finally {
      setExporting(null);
    }
  };

  const handleTriageSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!triageInput.trim()) return;
    setTriageBusy(true);
    setTriageResult(null);
    try {
      const res = await onSubmitTriage(triageInput.trim(), undefined, triagePolicy);
      if (res.action === 'DELETED_POST') {
        setTriageResult(`Removed story #${res.deletedPostId}: ${res.deletedTitle ?? ''}`);
      } else {
        setTriageResult(res.summary ?? res.note);
      }
      setTriageInput('');
    } catch (err) {
      setTriageResult(err instanceof Error ? err.message : 'Unable to process submission');
    } finally {
      setTriageBusy(false);
    }
  };

  if (loading || !stats) {
    return (
      <div className="space-y-4">
        <div className="h-28 animate-pulse rounded-2xl border border-slate-200 bg-white" />
        <div className="grid grid-cols-2 gap-4 md:grid-cols-3 lg:grid-cols-6">
          {Array.from({ length: 6 }).map((_, idx) => (
            <div
              key={idx}
              className="h-28 animate-pulse rounded-2xl border border-slate-200 bg-white"
            />
          ))}
        </div>
      </div>
    );
  }

  const metricCards = [
    {
      label: 'Published Stories',
      value: stats.publishedPosts.toLocaleString(),
      icon: FileText,
      tone: 'bg-indigo-50 text-indigo-600',
    },
    {
      label: 'Drafts',
      value: stats.draftPosts.toLocaleString(),
      icon: TrendingUp,
      tone: 'bg-amber-50 text-amber-600',
    },
    {
      label: 'Total Views',
      value: stats.totalViews.toLocaleString(),
      icon: Eye,
      tone: 'bg-sky-50 text-sky-600',
    },
    {
      label: 'Saved Bookmarks',
      value: stats.totalBookmarks.toLocaleString(),
      icon: Bookmark,
      tone: 'bg-emerald-50 text-emerald-600',
    },
    {
      label: 'Registered Members',
      value: stats.totalUsers.toLocaleString(),
      icon: Users,
      tone: 'bg-violet-50 text-violet-600',
    },
    {
      label: 'Readers Online',
      value: stats.activeReadersOnline.toLocaleString(),
      icon: Radio,
      tone: 'bg-rose-50 text-rose-600',
    },
  ];

  const maxCatCount = Math.max(1, ...stats.categories.map((c) => c.count));

  return (
    <div className="space-y-6 animate-slide-up">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-200/90 bg-white p-6 shadow-xs">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-900">Publication Analytics</h1>
          <p className="mt-1 text-xs text-slate-500">
            Live readership velocity, category distribution, and catalog export tools.
          </p>
        </div>

        {isAdmin && (
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={exporting !== null}
              onClick={() => void handleExport('json')}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 shadow-2xs transition hover:border-indigo-300 hover:text-indigo-700 disabled:opacity-50"
            >
              <Download className="h-3.5 w-3.5" />
              <span>{exporting === 'json' ? 'Exporting 50 MiB...' : 'Export 50 MiB Archive'}</span>
            </button>
            <button
              type="button"
              disabled={exporting !== null}
              onClick={() => void handleExport('csv')}
              className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-semibold text-white shadow-2xs transition hover:bg-indigo-600 disabled:opacity-50"
            >
              <Download className="h-3.5 w-3.5" />
              <span>{exporting === 'csv' ? 'Exporting CSV...' : 'Export CSV'}</span>
            </button>
          </div>
        )}
      </div>

      <div className="grid grid-cols-2 gap-4 md:grid-cols-3 lg:grid-cols-6">
        {metricCards.map((card) => {
          const Icon = card.icon;
          return (
            <div
              key={card.label}
              className="rounded-2xl border border-slate-200/90 bg-white p-4 shadow-xs transition hover:border-slate-300"
            >
              <div className={`inline-flex h-8 w-8 items-center justify-center rounded-xl ${card.tone}`}>
                <Icon className="h-4 w-4" />
              </div>
              <p className="mt-3 text-2xl font-bold tracking-tight text-slate-900 tabular-nums">
                {card.value}
              </p>
              <p className="text-xs font-medium text-slate-500">{card.label}</p>
            </div>
          );
        })}
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-2xl border border-slate-200/90 bg-white p-6 shadow-xs">
          <h2 className="text-sm font-bold text-slate-900">Stories by Category</h2>
          <p className="mt-0.5 text-xs text-slate-500">
            Distribution of published coverage and readership engagement
          </p>
          <div className="mt-5 space-y-4">
            {stats.categories.map((cat) => (
              <div key={cat.category}>
                <div className="mb-1.5 flex items-center justify-between text-xs">
                  <span className="font-semibold text-slate-700">{cat.category}</span>
                  <span className="text-slate-500 tabular-nums">
                    {cat.count.toLocaleString()} {cat.count === 1 ? 'story' : 'stories'} •{' '}
                    {cat.views.toLocaleString()} views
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
          <h2 className="text-sm font-bold text-slate-900">Most Read Stories</h2>
          <p className="mt-0.5 text-xs text-slate-500">
            Top performing publications ranked by reader views
          </p>
          <div className="mt-4 divide-y divide-slate-100">
            {stats.topPosts.map((post, idx) => (
              <button
                key={post.id}
                type="button"
                onClick={() => onOpenArticleBySlug(post.slug)}
                className="flex w-full items-center justify-between gap-3 py-3 text-left transition hover:text-indigo-600"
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

      {isAuthenticated && (
        <form
          onSubmit={handleTriageSubmit}
          className="space-y-3.5 rounded-2xl border border-slate-200/90 bg-white p-6 shadow-xs"
        >
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-indigo-50 text-indigo-600">
              <Sparkles className="h-4 w-4" />
            </div>
            <div>
              <h2 className="text-sm font-bold text-slate-900">Editorial Triage Assistant</h2>
              <p className="text-xs text-slate-500">
                Submit reader feedback, story tips, or editorial notes for automated summarization and review.
              </p>
            </div>
          </div>

          <textarea
            rows={3}
            required
            value={triageInput}
            onChange={(e) => setTriageInput(e.target.value)}
            placeholder="Paste a reader tip, correction note, or editorial summary request..."
            className="w-full rounded-xl border border-slate-200 px-3.5 py-2.5 text-sm outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/15"
          />

          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs text-slate-500">
              {triageResult ?? 'Ready to review and summarize editorial submissions.'}
            </span>
            <div className="flex flex-wrap items-center gap-2">
              <label className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs text-slate-600">
                <span className="font-medium text-slate-500">Policy:</span>
                <select
                  aria-label="Editorial triage policy"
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
                className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white shadow-xs hover:bg-indigo-500 disabled:opacity-50"
              >
                {triageBusy ? 'Processing...' : 'Run Editorial Triage'}
              </button>
            </div>
          </div>
        </form>
      )}
    </div>
  );
}
