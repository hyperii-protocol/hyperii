import { PenSquare, X } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import type { BlogPost } from '../types';

interface PostEditorModalProps {
  initialPost?: BlogPost | null;
  onClose: () => void;
  onSave: (payload: {
    id?: number;
    title: string;
    category: string;
    excerpt: string;
    content: string;
    published: boolean;
    extra_fields?: Record<string, unknown>;
  }) => Promise<void>;
}

const SUGGESTED_CATEGORIES = [
  'Announcements',
  'Engineering',
  'Architecture',
  'Product',
  'Guides',
];

export function PostEditorModal({
  initialPost,
  onClose,
  onSave,
}: PostEditorModalProps) {
  const [title, setTitle] = useState(initialPost?.title ?? '');
  const [category, setCategory] = useState(initialPost?.category ?? 'Engineering');
  const [excerpt, setExcerpt] = useState(initialPost?.excerpt ?? '');
  const [content, setContent] = useState(initialPost?.content ?? '');
  const [published, setPublished] = useState(initialPost?.published ?? true);
  const [extraFieldsText, setExtraFieldsText] = useState(() => {
    if (initialPost?.extra_fields && Object.keys(initialPost.extra_fields).length > 0) {
      return JSON.stringify(initialPost.extra_fields, null, 2);
    }
    return '';
  });
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    let parsedExtraFields: Record<string, unknown> = {};
    const trimmedMeta = extraFieldsText.trim();
    if (trimmedMeta) {
      try {
        const parsed = JSON.parse(trimmedMeta) as unknown;
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          setError('Extended Metadata must be a valid JSON object (e.g. {"source": "editorial"}).');
          return;
        }
        parsedExtraFields = parsed as Record<string, unknown>;
      } catch {
        setError('Extended Metadata contains invalid JSON syntax.');
        return;
      }
    }
    setSaving(true);
    try {
      await onSave({
        id: initialPost?.id,
        title,
        category,
        excerpt,
        content,
        published,
        extra_fields: parsedExtraFields,
      });
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save post');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4 backdrop-blur-xs">
      <div className="flex max-h-[92vh] w-full max-w-2xl flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-xl">
        <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-indigo-50 text-indigo-600">
              <PenSquare className="h-4 w-4" />
            </div>
            <div>
              <h2 className="text-base font-bold text-slate-900">
                {initialPost ? 'Edit Blog Post' : 'Write New Blog Post'}
              </h2>
              <p className="text-xs text-slate-500">
                Published posts appear immediately on the blog feed
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="flex-1 space-y-4 overflow-y-auto p-6">
          <label className="block">
            <span className="mb-1 block text-xs font-semibold text-slate-700">Post Title</span>
            <input
              type="text"
              required
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g., Launching Our New Release"
              className="w-full rounded-lg border border-slate-200 px-3 py-2 text-sm outline-none focus:border-indigo-500"
            />
          </label>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <label className="block">
              <span className="mb-1 block text-xs font-semibold text-slate-700">Category</span>
              <input
                type="text"
                list="blog-categories"
                value={category}
                onChange={(e) => setCategory(e.target.value)}
                placeholder="Engineering"
                className="w-full rounded-lg border border-slate-200 px-3 py-2 text-sm outline-none focus:border-indigo-500"
              />
              <datalist id="blog-categories">
                {SUGGESTED_CATEGORIES.map((c) => (
                  <option key={c} value={c} />
                ))}
              </datalist>
            </label>

            <div className="flex items-end pb-1">
              <label className="flex cursor-pointer items-center gap-2.5 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs font-medium text-slate-700">
                <input
                  type="checkbox"
                  checked={published}
                  onChange={(e) => setPublished(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-300 text-indigo-600 focus:ring-indigo-500"
                />
                <span>{published ? 'Publish immediately' : 'Save as draft'}</span>
              </label>
            </div>
          </div>

          <label className="block">
            <span className="mb-1 block text-xs font-semibold text-slate-700">
              Short Summary / Excerpt <span className="font-normal text-slate-400">(optional)</span>
            </span>
            <input
              type="text"
              value={excerpt}
              onChange={(e) => setExcerpt(e.target.value)}
              placeholder="Leave blank to auto-generate from article content..."
              className="w-full rounded-lg border border-slate-200 px-3 py-2 text-sm outline-none focus:border-indigo-500"
            />
          </label>

          <label className="block">
            <span className="mb-1 block text-xs font-semibold text-slate-700">Article Content</span>
            <textarea
              required
              rows={7}
              value={content}
              onChange={(e) => setContent(e.target.value)}
              placeholder="Write your article here... Use blank lines between paragraphs."
              className="w-full rounded-lg border border-slate-200 px-3 py-2.5 text-sm leading-relaxed outline-none focus:border-indigo-500"
            />
          </label>

          <label className="block">
            <span className="mb-1 block text-xs font-semibold text-slate-700">
              Extended Metadata JSON <span className="font-normal text-slate-400">(optional, stored in JSONB extra_fields)</span>
            </span>
            <textarea
              rows={3}
              value={extraFieldsText}
              onChange={(e) => setExtraFieldsText(e.target.value)}
              placeholder='{"viva_audit_stamp": "2026-DEMO", "priority": 1}'
              className="w-full rounded-lg border border-slate-200 px-3 py-2 font-mono text-xs leading-relaxed outline-none focus:border-indigo-500"
            />
          </label>

          {error && (
            <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700">
              {error}
            </div>
          )}

          <div className="flex items-center justify-end gap-2 border-t border-slate-100 pt-4">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-slate-200 px-4 py-2 text-xs font-semibold text-slate-600 hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving}
              className="rounded-lg bg-indigo-600 px-5 py-2 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
            >
              {saving
                ? 'Saving...'
                : initialPost
                  ? 'Save Changes'
                  : published
                    ? 'Publish Post'
                    : 'Save Draft'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
