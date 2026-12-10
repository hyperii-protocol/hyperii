import { Edit3, Trash2 } from 'lucide-react';
import type { BlogPost } from '../types';

interface PostCardProps {
  post: BlogPost;
  isAdmin: boolean;
  onRead: (post: BlogPost) => void;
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

export function PostCard({
  post,
  isAdmin,
  onRead,
  onEdit,
  onDelete,
}: PostCardProps) {
  return (
    <article className="flex flex-col justify-between rounded-2xl border border-slate-200 bg-white p-5 shadow-xs transition hover:border-indigo-200 hover:shadow-md">
      <div>
        <div className="flex items-center justify-between gap-2">
          <span className="rounded-full bg-indigo-50 px-2.5 py-0.5 text-[11px] font-semibold text-indigo-700">
            {post.category}
          </span>
          {!post.published ? (
            <span className="rounded-full bg-amber-100 px-2 py-0.5 text-[10px] font-semibold text-amber-800">
              Draft
            </span>
          ) : (
            <span className="text-[11px] text-slate-400">
              {estimateReadingMinutes(post.content)} min read
            </span>
          )}
        </div>

        <h3
          onClick={() => onRead(post)}
          className="mt-3 cursor-pointer text-lg font-bold leading-snug text-slate-900 hover:text-indigo-600"
        >
          {post.title}
        </h3>

        <p className="mt-2 line-clamp-3 text-xs leading-relaxed text-slate-600">
          {post.excerpt}
        </p>
      </div>

      <div className="mt-5 flex items-center justify-between border-t border-slate-100 pt-3.5 text-xs">
        <div className="text-slate-500">
          <span className="font-medium text-slate-700">
            {post.author_name || 'Admin'}
          </span>{' '}
          • {formatDate(post.created_at)}
        </div>

        <div className="flex items-center gap-1.5">
          {isAdmin && (
            <>
              <button
                type="button"
                onClick={() => onEdit(post)}
                title="Edit post"
                className="rounded p-1 text-slate-400 hover:bg-slate-100 hover:text-indigo-600"
              >
                <Edit3 className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                onClick={() => onDelete(post)}
                title="Delete post"
                className="rounded p-1 text-slate-400 hover:bg-rose-50 hover:text-rose-600"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </>
          )}
          <button
            type="button"
            onClick={() => onRead(post)}
            className="font-semibold text-indigo-600 hover:text-indigo-500"
          >
            Read →
          </button>
        </div>
      </div>
    </article>
  );
}
