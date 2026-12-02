import { ArrowRight, Bookmark, Clock, Edit3, Eye, Trash2 } from 'lucide-react';
import type { Article } from '../types/models';

interface ArticleCardProps {
  article: Article;
  isAdmin: boolean;
  canBookmark: boolean;
  featured?: boolean;
  onRead: (article: Article) => void;
  onEdit: (article: Article) => void;
  onDelete: (article: Article) => void;
  onToggleBookmark: (article: Article) => void;
  onSelectTag?: (tag: string) => void;
}

function estimateReadingMinutes(text: string): number {
  const words = text.trim().split(/\s+/).filter(Boolean).length;
  return Math.max(1, Math.ceil(words / 200));
}

function formatDate(iso: string): string {
  return new Date(iso).toLocaleDateString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  });
}

function getInitials(name?: string): string {
  const parts = (name || 'Editorial Team').trim().split(/\s+/).filter(Boolean);
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}

function categoryBadgeStyle(category: string): string {
  switch (category.toLowerCase()) {
    case 'engineering':
      return 'bg-indigo-50 text-indigo-700 ring-indigo-600/15';
    case 'architecture':
      return 'bg-violet-50 text-violet-700 ring-violet-600/15';
    case 'security':
      return 'bg-emerald-50 text-emerald-700 ring-emerald-600/15';
    case 'operations':
      return 'bg-sky-50 text-sky-700 ring-sky-600/15';
    case 'design':
      return 'bg-rose-50 text-rose-700 ring-rose-600/15';
    case 'database':
      return 'bg-amber-50 text-amber-800 ring-amber-600/15';
    default:
      return 'bg-slate-100 text-slate-700 ring-slate-600/10';
  }
}

export function ArticleCard({
  article,
  isAdmin,
  canBookmark,
  featured = false,
  onRead,
  onEdit,
  onDelete,
  onToggleBookmark,
  onSelectTag,
}: ArticleCardProps) {
  const readMins = estimateReadingMinutes(article.content);

  if (featured) {
    return (
      <article className="group relative overflow-hidden rounded-2xl border border-slate-200/90 bg-white shadow-xs transition-all duration-200 hover:-translate-y-0.5 hover:border-indigo-200 hover:shadow-md animate-slide-up">
        <div className="grid grid-cols-1 lg:grid-cols-12">
          <div className="flex flex-col justify-between p-6 sm:p-8 lg:col-span-8">
            <div>
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="rounded-full bg-slate-900 px-2.5 py-0.5 text-[10px] font-bold uppercase tracking-wider text-white">
                  Featured
                </span>
                <span
                  className={`rounded-full px-2.5 py-0.5 font-semibold ring-1 ring-inset ${categoryBadgeStyle(
                    article.category,
                  )}`}
                >
                  {article.category}
                </span>
                {!article.published && (
                  <span className="rounded-full bg-amber-100 px-2.5 py-0.5 font-semibold text-amber-800">
                    Draft
                  </span>
                )}
                <span className="inline-flex items-center gap-1 text-slate-400">
                  <Clock className="h-3 w-3" />
                  {readMins} min read
                </span>
                {article.published && (
                  <span className="inline-flex items-center gap-1 text-slate-400 tabular-nums">
                    <Eye className="h-3 w-3" />
                    {article.views_count} views
                  </span>
                )}
              </div>

              <h3
                onClick={() => onRead(article)}
                className="mt-3.5 cursor-pointer text-xl font-bold tracking-tight text-slate-900 transition group-hover:text-indigo-600 sm:text-2xl"
              >
                {article.title}
              </h3>

              <p className="mt-2.5 line-clamp-3 text-sm leading-relaxed text-slate-600">
                {article.excerpt}
              </p>

              {article.tags && article.tags.length > 0 && (
                <div className="mt-4 flex flex-wrap gap-1.5">
                  {article.tags.slice(0, 5).map((tag) => (
                    <button
                      key={tag}
                      type="button"
                      onClick={() => onSelectTag?.(tag)}
                      className="rounded-md bg-slate-100 px-2.5 py-1 text-[11px] font-medium text-slate-600 hover:bg-indigo-50 hover:text-indigo-700"
                    >
                      #{tag}
                    </button>
                  ))}
                </div>
              )}
            </div>

            <div className="mt-6 flex flex-wrap items-center justify-between gap-3 border-t border-slate-100 pt-4">
              <div className="flex items-center gap-2.5">
                <span className="flex h-8 w-8 items-center justify-center rounded-full bg-slate-900 text-[11px] font-bold text-white">
                  {getInitials(article.author_name)}
                </span>
                <div className="text-xs">
                  <p className="font-semibold text-slate-800">
                    {article.author_name || 'Editorial Team'}
                  </p>
                  <p className="text-slate-400">{formatDate(article.created_at)}</p>
                </div>
              </div>

              <div className="flex items-center gap-2">
                {canBookmark && article.published && (
                  <button
                    type="button"
                    onClick={() => onToggleBookmark(article)}
                    title={article.bookmarked ? 'Remove bookmark' : 'Save to reading list'}
                    aria-label={article.bookmarked ? 'Remove bookmark' : 'Save to reading list'}
                    className={`rounded-lg border p-2 transition ${
                      article.bookmarked
                        ? 'border-indigo-200 bg-indigo-50 text-indigo-600'
                        : 'border-slate-200 text-slate-500 hover:border-indigo-200 hover:bg-indigo-50/50 hover:text-indigo-600'
                    }`}
                  >
                    <Bookmark className={`h-3.5 w-3.5 ${article.bookmarked ? 'fill-current' : ''}`} />
                  </button>
                )}
                {isAdmin && (
                  <>
                    <button
                      type="button"
                      onClick={() => onEdit(article)}
                      title="Edit story"
                      aria-label="Edit story"
                      className="rounded-lg border border-slate-200 p-2 text-slate-500 hover:border-slate-300 hover:bg-slate-50 hover:text-slate-900"
                    >
                      <Edit3 className="h-3.5 w-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => onDelete(article)}
                      title="Delete story"
                      aria-label="Delete story"
                      className="rounded-lg border border-slate-200 p-2 text-slate-500 hover:border-rose-200 hover:bg-rose-50 hover:text-rose-600"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </>
                )}
                <button
                  type="button"
                  onClick={() => onRead(article)}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-indigo-600"
                >
                  <span>Read Story</span>
                  <ArrowRight className="h-3.5 w-3.5 transition group-hover:translate-x-0.5" />
                </button>
              </div>
            </div>
          </div>

          {/* Clean Editorial Spotlight Panel */}
          <div className="hidden flex-col justify-between border-l border-slate-100 bg-gradient-to-br from-slate-50 via-indigo-50/40 to-slate-100/80 p-7 lg:col-span-4 lg:flex">
            <div>
              <p className="text-[11px] font-bold uppercase tracking-wider text-indigo-600">
                Editor&apos;s Spotlight
              </p>
              <p className="mt-2 text-xs leading-relaxed text-slate-600">
                Highlighted from the latest StandardDispatch publication feed for depth, clarity,
                and practical insight.
              </p>
            </div>
            <div className="grid grid-cols-2 gap-3 pt-6">
              <div className="rounded-xl border border-white/80 bg-white/80 p-3 shadow-2xs">
                <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  Read Time
                </p>
                <p className="mt-1 text-lg font-bold text-slate-900 tabular-nums">
                  {readMins} min
                </p>
              </div>
              <div className="rounded-xl border border-white/80 bg-white/80 p-3 shadow-2xs">
                <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  Readers
                </p>
                <p className="mt-1 text-lg font-bold text-slate-900 tabular-nums">
                  {article.views_count.toLocaleString()}
                </p>
              </div>
            </div>
          </div>
        </div>
      </article>
    );
  }

  return (
    <article className="group flex flex-col justify-between rounded-2xl border border-slate-200/90 bg-white p-5 shadow-xs transition-all duration-200 hover:-translate-y-0.5 hover:border-indigo-200 hover:shadow-md">
      <div>
        <div className="flex items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-1.5">
            <span
              className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ring-1 ring-inset ${categoryBadgeStyle(
                article.category,
              )}`}
            >
              {article.category}
            </span>
            {!article.published && (
              <span className="rounded-full bg-amber-100 px-2.5 py-0.5 text-[11px] font-semibold text-amber-800">
                Draft
              </span>
            )}
          </div>

          <div className="flex items-center gap-2 text-[11px] text-slate-400 tabular-nums">
            {article.published && (
              <span className="inline-flex items-center gap-1">
                <Eye className="h-3 w-3" />
                {article.views_count}
              </span>
            )}
            <span>•</span>
            <span>{readMins} min</span>
          </div>
        </div>

        <h3
          onClick={() => onRead(article)}
          className="mt-3.5 cursor-pointer text-[16px] font-bold leading-snug text-slate-900 transition group-hover:text-indigo-600"
        >
          {article.title}
        </h3>

        <p className="mt-2 line-clamp-3 text-xs leading-relaxed text-slate-600">
          {article.excerpt}
        </p>

        {article.tags && article.tags.length > 0 && (
          <div className="mt-3.5 flex flex-wrap gap-1.5">
            {article.tags.slice(0, 4).map((tag) => (
              <button
                key={tag}
                type="button"
                onClick={() => onSelectTag?.(tag)}
                className="rounded-md bg-slate-100/90 px-2 py-0.5 text-[10px] font-medium text-slate-600 hover:bg-indigo-50 hover:text-indigo-700"
              >
                #{tag}
              </button>
            ))}
          </div>
        )}
      </div>

      <div className="mt-5 flex items-center justify-between border-t border-slate-100 pt-3.5 text-xs">
        <div className="flex min-w-0 items-center gap-2">
          <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-slate-100 text-[10px] font-bold text-slate-700">
            {getInitials(article.author_name)}
          </span>
          <div className="truncate text-[11px] text-slate-500">
            <span className="font-semibold text-slate-700">
              {article.author_name || 'Editorial Team'}
            </span>{' '}
            · {formatDate(article.created_at)}
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-1">
          {canBookmark && article.published && (
            <button
              type="button"
              onClick={() => onToggleBookmark(article)}
              title={article.bookmarked ? 'Remove bookmark' : 'Save to reading list'}
              aria-label={article.bookmarked ? 'Remove bookmark' : 'Save to reading list'}
              className={`rounded-lg p-1.5 transition ${
                article.bookmarked
                  ? 'bg-indigo-50 text-indigo-600 hover:bg-indigo-100'
                  : 'text-slate-400 hover:bg-slate-100 hover:text-indigo-600'
              }`}
            >
              <Bookmark className={`h-3.5 w-3.5 ${article.bookmarked ? 'fill-current' : ''}`} />
            </button>
          )}
          {isAdmin && (
            <>
              <button
                type="button"
                onClick={() => onEdit(article)}
                title="Edit story"
                aria-label="Edit story"
                className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-800"
              >
                <Edit3 className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                onClick={() => onDelete(article)}
                title="Delete story"
                aria-label="Delete story"
                className="rounded-lg p-1.5 text-slate-400 hover:bg-rose-50 hover:text-rose-600"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </>
          )}
        </div>
      </div>
    </article>
  );
}
