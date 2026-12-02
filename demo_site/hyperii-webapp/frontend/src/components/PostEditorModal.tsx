import { PenSquare, X } from 'lucide-react';
import { useEffect, useState, type FormEvent } from 'react';
import type { Article, ArticlePayload } from '../types/models';

interface PostEditorModalProps {
  initialArticle: Article | null;
  onClose: () => void;
  onSave: (payload: ArticlePayload) => Promise<void>;
}

const SUGGESTED_CATEGORIES = [
  'Engineering',
  'Architecture',
  'Security',
  'Operations',
  'Database',
  'Design',
  'Editorial',
  'General',
];

export function PostEditorModal({ initialArticle, onClose, onSave }: PostEditorModalProps) {
  const [title, setTitle] = useState(initialArticle?.title ?? '');
  const [category, setCategory] = useState(initialArticle?.category ?? 'Engineering');
  const [tagsText, setTagsText] = useState((initialArticle?.tags ?? []).join(', '));
  const [excerpt, setExcerpt] = useState(initialArticle?.excerpt ?? '');
  const [content, setContent] = useState(initialArticle?.content ?? '');
  const [published, setPublished] = useState(initialArticle?.published ?? true);
  const [metadataText, setMetadataText] = useState(
    initialArticle?.metadata && Object.keys(initialArticle.metadata).length > 0
      ? JSON.stringify(initialArticle.metadata, null, 2)
      : '',
  );
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !saving) onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [saving, onClose]);

  const wordCount = content.trim() ? content.trim().split(/\s+/).length : 0;
  const readMinutes = Math.max(1, Math.ceil(wordCount / 200));

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    let parsedMetadata: Record<string, unknown> = {};
    if (metadataText.trim()) {
      try {
        const candidate: unknown = JSON.parse(metadataText);
        if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) {
          setError('Article attributes must be a valid JSON object (e.g., {"series": "Architecture"}).');
          return;
        }
        parsedMetadata = candidate as Record<string, unknown>;
      } catch {
        setError('Article attributes contain invalid JSON syntax.');
        return;
      }
    }

    const tags = tagsText
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean);

    setSaving(true);
    try {
      await onSave({
        id: initialArticle?.id,
        title,
        category,
        tags,
        excerpt,
        content,
        published,
        metadata: parsedMetadata,
      });
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save story');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/55 p-4 backdrop-blur-xs animate-fade-in"
      role="dialog"
      aria-modal="true"
      aria-labelledby="editor-modal-title"
    >
      <div className="flex max-h-[92vh] w-full max-w-2xl flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl animate-modal-in">
        <div className="flex items-center justify-between border-b border-slate-200 bg-slate-50/70 px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-indigo-600 text-white shadow-xs">
              <PenSquare className="h-4 w-4" />
            </div>
            <div>
              <h2 id="editor-modal-title" className="text-base font-bold text-slate-900">
                {initialArticle ? 'Edit Story' : 'Compose New Story'}
              </h2>
              <p className="text-xs text-slate-500 tabular-nums">
                {wordCount} {wordCount === 1 ? 'word' : 'words'} • ~{readMinutes} min read
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close editor"
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-200/70 hover:text-slate-700"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="flex-1 space-y-4 overflow-y-auto p-6">
          <label className="block">
            <span className="mb-1 block text-xs font-semibold text-slate-700">Title</span>
            <input
              type="text"
              required
              maxLength={300}
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g., Designing Resilient Multi-Region Publishing Platforms"
              className="w-full rounded-xl border border-slate-200 px-3.5 py-2 text-sm outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/15"
            />
          </label>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <label className="block">
              <span className="mb-1 block text-xs font-semibold text-slate-700">Category</span>
              <input
                type="text"
                list="story-categories"
                value={category}
                onChange={(e) => setCategory(e.target.value)}
                placeholder="Engineering"
                className="w-full rounded-xl border border-slate-200 px-3.5 py-2 text-sm outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/15"
              />
              <datalist id="story-categories">
                {SUGGESTED_CATEGORIES.map((c) => (
                  <option key={c} value={c} />
                ))}
              </datalist>
            </label>

            <label className="block">
              <span className="mb-1 block text-xs font-semibold text-slate-700">
                Tags <span className="font-normal text-slate-400">(comma separated)</span>
              </span>
              <input
                type="text"
                value={tagsText}
                onChange={(e) => setTagsText(e.target.value)}
                placeholder="strategy, architecture, reliability"
                className="w-full rounded-xl border border-slate-200 px-3.5 py-2 text-sm outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/15"
              />
            </label>
          </div>

          <div className="flex items-center justify-between rounded-xl border border-slate-200 bg-slate-50 px-4 py-3">
            <div>
              <span className="block text-xs font-semibold text-slate-700">Publication Status</span>
              <span className="text-[11px] text-slate-500">
                {published
                  ? 'Visible immediately to all readers in real time'
                  : 'Saved privately as a draft for editorial administrators'}
              </span>
            </div>
            <label className="flex cursor-pointer items-center gap-2 text-xs font-semibold text-slate-700">
              <input
                type="checkbox"
                checked={published}
                onChange={(e) => setPublished(e.target.checked)}
                className="h-4 w-4 rounded border-slate-300 text-indigo-600 focus:ring-indigo-500"
              />
              <span>{published ? 'Published' : 'Draft'}</span>
            </label>
          </div>

          <label className="block">
            <span className="mb-1 block text-xs font-semibold text-slate-700">
              Excerpt <span className="font-normal text-slate-400">(optional summary)</span>
            </span>
            <input
              type="text"
              maxLength={1000}
              value={excerpt}
              onChange={(e) => setExcerpt(e.target.value)}
              placeholder="Leave blank to auto-generate from story content..."
              className="w-full rounded-xl border border-slate-200 px-3.5 py-2 text-sm outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/15"
            />
          </label>

          <label className="block">
            <span className="mb-1 block text-xs font-semibold text-slate-700">Body</span>
            <textarea
              required
              rows={8}
              value={content}
              onChange={(e) => setContent(e.target.value)}
              placeholder="Write your article here. Separate paragraphs with a blank line."
              className="w-full rounded-xl border border-slate-200 px-3.5 py-2.5 text-sm leading-relaxed outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/15"
            />
          </label>

          <label className="block">
            <span className="mb-1 block text-xs font-semibold text-slate-700">
              Article Attributes JSON{' '}
              <span className="font-normal text-slate-400">(optional structured metadata)</span>
            </span>
            <textarea
              rows={3}
              value={metadataText}
              onChange={(e) => setMetadataText(e.target.value)}
              placeholder='{"series": "Editorial Notes", "edition": "2026"}'
              className="w-full rounded-xl border border-slate-200 px-3.5 py-2 font-mono text-xs leading-relaxed outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/15"
            />
          </label>

          {error && (
            <div className="rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-xs text-rose-700">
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
              className="rounded-lg bg-indigo-600 px-5 py-2 text-xs font-semibold text-white shadow-xs hover:bg-indigo-500 disabled:opacity-50"
            >
              {saving
                ? 'Saving...'
                : initialArticle
                  ? 'Save Changes'
                  : published
                    ? 'Publish Story'
                    : 'Save Draft'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
