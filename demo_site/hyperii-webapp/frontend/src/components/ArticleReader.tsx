import { ArrowLeft, Bookmark, Calendar, Clock, Edit3, Eye, Trash2 } from 'lucide-react';
import { useEffect, useState } from 'react';
import type { Article } from '../types/models';

interface ArticleReaderProps {
  article: Article;
  isAdmin: boolean;
  canBookmark: boolean;
  onBack: () => void;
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
    month: 'long',
    day: 'numeric',
  });
}

function getInitials(name?: string): string {
  const parts = (name || 'Editorial Team').trim().split(/\s+/).filter(Boolean);
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}

export function ArticleReader({
  article,
  isAdmin,
  canBookmark,
  onBack,
  onEdit,
  onDelete,
  onToggleBookmark,
  onSelectTag,
}: ArticleReaderProps) {
  const [scrollProgress, setScrollProgress] = useState(0);

  useEffect(() => {
    const updateProgress = () => {
      const doc = document.documentElement;
      const scrollTop = window.scrollY || doc.scrollTop;
      const maxScroll = Math.max(1, doc.scrollHeight - window.innerHeight);
      setScrollProgress(Math.min(100, Math.round((scrollTop / maxScroll) * 100)));
    };
    updateProgress();
    window.addEventListener('scroll', updateProgress, { passive: true });
    return () => window.removeEventListener('scroll', updateProgress);
  }, [article.id]);

  return (
    <div className="mx-auto max-w-3xl animate-slide-up">
      {/* Live Reading Progress Bar */}
      <div className="fixed left-0 top-0 z-50 h-0.5 w-full bg-transparent">
        <div
          className="h-full bg-indigo-600 transition-[width] duration-150"
          style={{ width: `${scrollProgress}%` }}
        />
      </div>

      <article className="overflow-hidden rounded-2xl border border-slate-200/90 bg-white shadow-xs">
        {/* Top Action Bar */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 bg-slate-50/70 px-6 py-4 sm:px-10">
          <button
            type="button"
            onClick={onBack}
            className="inline-flex items-center gap-1.5 rounded-lg px-2 py-1 text-xs font-semibold text-slate-600 hover:bg-white hover:text-indigo-600"
          >
            <ArrowLeft className="h-4 w-4" />
            <span>Back to stories</span>
          </button>

          <div className="flex items-center gap-2">
            {canBookmark && article.published && (
              <button
                type="button"
                onClick={() => onToggleBookmark(article)}
                className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-semibold transition ${
                  article.bookmarked
                    ? 'border-indigo-200 bg-indigo-50 text-indigo-700'
                    : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
                }`}
              >
                <Bookmark className={`h-3.5 w-3.5 ${article.bookmarked ? 'fill-current' : ''}`} />
                <span>{article.bookmarked ? 'Saved' : 'Save'}</span>
              </button>
            )}

            {isAdmin && (
              <>
                <button
                  type="button"
                  onClick={() => onEdit(article)}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50"
                >
                  <Edit3 className="h-3.5 w-3.5" />
                  <span>Edit</span>
                </button>
                <button
                  type="button"
                  onClick={() => onDelete(article)}
                  className="inline-flex items-center gap-1 rounded-lg border border-rose-200 bg-rose-50 px-3 py-1.5 text-xs font-semibold text-rose-700 hover:bg-rose-100"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  <span>Delete</span>
                </button>
              </>
            )}
          </div>
        </div>

        {/* Main Editorial Content */}
        <div className="p-6 sm:p-10">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="rounded-full bg-indigo-50 px-3 py-0.5 font-semibold text-indigo-700">
              {article.category}
            </span>
            {!article.published && (
              <span className="rounded-full bg-amber-100 px-3 py-0.5 font-semibold text-amber-800">
                Draft
              </span>
            )}
            <span className="text-slate-300">•</span>
            <span className="inline-flex items-center gap-1 text-slate-500">
              <Calendar className="h-3.5 w-3.5" />
              {formatDate(article.created_at)}
            </span>
            <span className="text-slate-300">•</span>
            <span className="inline-flex items-center gap-1 text-slate-500">
              <Clock className="h-3.5 w-3.5" />
              {estimateReadingMinutes(article.content)} min read
            </span>
            {article.published && (
              <>
                <span className="text-slate-300">•</span>
                <span className="inline-flex items-center gap-1 text-slate-500 tabular-nums">
                  <Eye className="h-3.5 w-3.5" />
                  {article.views_count} views
                </span>
              </>
            )}
          </div>

          <h1 className="mt-4 text-2xl font-bold tracking-tight text-slate-900 sm:text-3xl sm:leading-tight">
            {article.title}
          </h1>

          {article.excerpt && (
            <p className="mt-3 text-base leading-relaxed text-slate-500">{article.excerpt}</p>
          )}

          {/* Author Strip */}
          <div className="mt-6 flex items-center gap-3 border-y border-slate-100 py-4">
            <span className="flex h-10 w-10 items-center justify-center rounded-full bg-slate-900 text-xs font-bold text-white">
              {getInitials(article.author_name)}
            </span>
            <div>
              <p className="text-sm font-semibold text-slate-900">
                {article.author_name || 'Editorial Team'}
              </p>
              <p className="text-xs text-slate-500">StandardDispatch Contributor</p>
            </div>
          </div>

          {article.tags && article.tags.length > 0 && (
            <div className="mt-5 flex flex-wrap gap-1.5">
              {article.tags.map((tag) => (
                <button
                  key={tag}
                  type="button"
                  onClick={() => onSelectTag?.(tag)}
                  className="rounded-md bg-slate-100 px-2.5 py-1 text-xs font-medium text-slate-600 hover:bg-indigo-50 hover:text-indigo-700"
                >
                  #{tag}
                </button>
              ))}
            </div>
          )}

          <div className="mt-7 space-y-5 text-[15.5px] leading-[1.85] text-slate-700">
            {article.content.split(/\n\s*\n/).map((para, idx) => (
              <p key={idx} className="whitespace-pre-line">
                {para}
              </p>
            ))}
          </div>

          {article.metadata && Object.keys(article.metadata).length > 0 && (
            <div className="mt-9 rounded-xl border border-slate-200/80 bg-slate-50/70 p-4">
              <p className="mb-2.5 text-[11px] font-bold uppercase tracking-wider text-slate-400">
                Article Attributes
              </p>
              <div className="flex flex-wrap gap-2">
                {Object.entries(article.metadata).map(([key, value]) => (
                  <span
                    key={key}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 font-mono text-xs text-slate-700 shadow-2xs"
                  >
                    <span className="text-slate-400">{key}:</span>
                    <span className="font-medium">
                      {typeof value === 'string' ? value : JSON.stringify(value)}
                    </span>
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>
      </article>
    </div>
  );
}
