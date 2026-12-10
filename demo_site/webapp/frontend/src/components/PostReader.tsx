import { ArrowLeft, Calendar, Edit3, Trash2 } from 'lucide-react';
import type { BlogPost } from '../types';

interface PostReaderProps {
  post: BlogPost;
  isAdmin: boolean;
  onBack: () => void;
  onEdit: (post: BlogPost) => void;
  onDelete: (post: BlogPost) => void;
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

export function PostReader({
  post,
  isAdmin,
  onBack,
  onEdit,
  onDelete,
}: PostReaderProps) {
  return (
    <article className="mx-auto max-w-3xl rounded-2xl border border-slate-200 bg-white p-6 shadow-xs sm:p-10">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 pb-4">
        <button
          type="button"
          onClick={onBack}
          className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-600 hover:text-indigo-600"
        >
          <ArrowLeft className="h-4 w-4" />
          <span>Back to all posts</span>
        </button>

        {isAdmin && (
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => onEdit(post)}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50"
            >
              <Edit3 className="h-3.5 w-3.5" />
              <span>Edit</span>
            </button>
            <button
              type="button"
              onClick={() => onDelete(post)}
              className="inline-flex items-center gap-1 rounded-lg border border-rose-200 bg-rose-50 px-3 py-1.5 text-xs font-semibold text-rose-700 hover:bg-rose-100"
            >
              <Trash2 className="h-3.5 w-3.5" />
              <span>Delete</span>
            </button>
          </div>
        )}
      </div>

      <div className="mt-6 flex flex-wrap items-center gap-2 text-xs">
        <span className="rounded-full bg-indigo-50 px-2.5 py-0.5 font-semibold text-indigo-700">
          {post.category}
        </span>
        {!post.published && (
          <span className="rounded-full bg-amber-100 px-2.5 py-0.5 font-semibold text-amber-800">
            Draft
          </span>
        )}
        <span className="text-slate-400">•</span>
        <span className="inline-flex items-center gap-1 text-slate-500">
          <Calendar className="h-3.5 w-3.5" />
          {formatDate(post.created_at)}
        </span>
        <span className="text-slate-400">•</span>
        <span className="text-slate-500">
          {estimateReadingMinutes(post.content)} min read
        </span>
      </div>

      <h2 className="mt-3 text-2xl font-bold tracking-tight text-slate-900 sm:text-3xl">
        {post.title}
      </h2>
      <p className="mt-2 text-xs font-medium text-slate-500">
        By {post.author_name || 'Admin Editor'}
      </p>

      <div className="mt-6 space-y-4 border-t border-slate-100 pt-6 text-[15px] leading-7 text-slate-700">
        {post.content.split(/\n\s*\n/).map((para, idx) => (
          <p key={idx} className="whitespace-pre-line">
            {para}
          </p>
        ))}
      </div>

      {post.extra_fields && Object.keys(post.extra_fields).length > 0 && (
        <div className="mt-6 border-t border-slate-100 pt-4">
          <p className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            Extended Metadata
          </p>
          <div className="flex flex-wrap gap-2">
            {Object.entries(post.extra_fields).map(([key, value]) => (
              <span
                key={key}
                className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1 font-mono text-xs text-slate-700"
              >
                <span className="text-slate-400">{key}:</span>
                <span>{typeof value === 'string' ? value : JSON.stringify(value)}</span>
              </span>
            ))}
          </div>
        </div>
      )}
    </article>
  );
}
