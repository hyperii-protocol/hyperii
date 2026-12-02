import { ArrowUpDown, LayoutDashboard, PenSquare, Search, Sparkles, Tag, X } from 'lucide-react';
import type { PostSortOption } from '../types/models';

interface StoriesHeaderProps {
  publishedCount: number;
  isAdmin: boolean;
  categories: string[];
  tags: string[];
  selectedCategory: string;
  selectedTag: string;
  sort: PostSortOption;
  includeDrafts: boolean;
  search: string;
  onNewStory: () => void;
  onOpenDashboard?: () => void;
  onSelectCategory: (category: string) => void;
  onSelectTag: (tag: string) => void;
  onSortChange: (sort: PostSortOption) => void;
  onToggleDrafts: (include: boolean) => void;
  onSearchChange: (q: string) => void;
}

export function StoriesHeader({
  publishedCount,
  isAdmin,
  categories,
  tags,
  selectedCategory,
  selectedTag,
  sort,
  includeDrafts,
  search,
  onNewStory,
  onOpenDashboard,
  onSelectCategory,
  onSelectTag,
  onSortChange,
  onToggleDrafts,
  onSearchChange,
}: StoriesHeaderProps) {
  return (
    <section className="overflow-hidden rounded-2xl border border-slate-200/90 bg-white shadow-xs animate-slide-up">
      {/* Executive Editorial Masthead Banner */}
      <div className="relative overflow-hidden bg-gradient-to-br from-slate-900 via-slate-900 to-indigo-950 px-6 py-7 text-white sm:px-8 sm:py-8">
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -right-16 -top-16 h-64 w-64 rounded-full bg-indigo-500/20 blur-3xl"
        />
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -bottom-20 left-1/3 h-48 w-48 rounded-full bg-sky-500/10 blur-3xl"
        />

        <div className="relative flex flex-col justify-between gap-5 md:flex-row md:items-end">
          <div className="max-w-2xl">
            <span className="inline-flex items-center gap-1.5 rounded-full border border-indigo-400/30 bg-indigo-500/15 px-3 py-1 text-xs font-semibold text-indigo-200 tabular-nums">
              <Sparkles className="h-3.5 w-3.5 text-indigo-300" />
              {publishedCount} Published {publishedCount === 1 ? 'Story' : 'Stories'}
            </span>
            <h1 className="mt-3 text-2xl font-bold tracking-tight text-white sm:text-3xl">
              Stories, Engineering Notes &amp; Research Dispatches
            </h1>
            <p className="mt-2 text-sm leading-relaxed text-slate-300">
              In-depth technical essays, architecture briefings, and editorial perspectives
              delivered live to readers and editorial teams.
            </p>
          </div>

          {isAdmin && (
            <div className="flex shrink-0 flex-wrap items-center gap-2.5">
              {onOpenDashboard && (
                <button
                  type="button"
                  onClick={onOpenDashboard}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-white/15 bg-white/10 px-4 py-2.5 text-xs font-semibold text-white backdrop-blur-xs transition hover:bg-white/20"
                >
                  <LayoutDashboard className="h-4 w-4" />
                  <span>Admin Studio</span>
                </button>
              )}
              <button
                type="button"
                onClick={onNewStory}
                className="inline-flex items-center gap-2 rounded-xl bg-indigo-500 px-4 py-2.5 text-xs font-semibold text-white shadow-sm transition hover:bg-indigo-400 active:scale-[0.98]"
              >
                <PenSquare className="h-4 w-4" />
                <span>New Story</span>
              </button>
            </div>
          )}
        </div>
      </div>

      {/* Filter, Sort & Search Control Bar */}
      <div className="space-y-3.5 px-6 py-4 sm:px-8">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Categories">
            <button
              type="button"
              onClick={() => onSelectCategory('ALL')}
              className={`rounded-full px-3.5 py-1.5 text-xs font-semibold transition ${
                selectedCategory === 'ALL'
                  ? 'bg-slate-900 text-white shadow-2xs'
                  : 'bg-slate-100 text-slate-600 hover:bg-slate-200/80 hover:text-slate-900'
              }`}
            >
              All
            </button>
            {categories.map((cat) => (
              <button
                key={cat}
                type="button"
                onClick={() => onSelectCategory(cat)}
                className={`rounded-full px-3.5 py-1.5 text-xs font-semibold transition ${
                  selectedCategory === cat
                    ? 'bg-slate-900 text-white shadow-2xs'
                    : 'bg-slate-100 text-slate-600 hover:bg-slate-200/80 hover:text-slate-900'
                }`}
              >
                {cat}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            {isAdmin && (
              <label className="flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-700 hover:border-slate-300">
                <input
                  type="checkbox"
                  checked={includeDrafts}
                  onChange={(e) => onToggleDrafts(e.target.checked)}
                  className="rounded border-slate-300 text-indigo-600 focus:ring-indigo-500"
                />
                <span>Show drafts</span>
              </label>
            )}

            <label className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs text-slate-600 hover:border-slate-300">
              <ArrowUpDown className="h-3.5 w-3.5 text-slate-400" />
              <span className="sr-only">Sort stories</span>
              <select
                value={sort}
                onChange={(e) => onSortChange(e.target.value as PostSortOption)}
                className="cursor-pointer bg-transparent font-medium text-slate-700 outline-none"
              >
                <option value="newest">Newest first</option>
                <option value="oldest">Oldest first</option>
                <option value="views">Most viewed</option>
                <option value="title">Title (A–Z)</option>
              </select>
            </label>

            <div className="relative min-w-[230px]">
              <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-400" />
              <input
                type="text"
                value={search}
                onChange={(e) => onSearchChange(e.target.value)}
                placeholder="Search stories or tags..."
                className="w-full rounded-lg border border-slate-200 bg-slate-50 py-1.5 pl-8 pr-8 text-xs outline-none focus:border-indigo-500 focus:bg-white focus:ring-2 focus:ring-indigo-500/15"
              />
              {search && (
                <button
                  type="button"
                  onClick={() => onSearchChange('')}
                  aria-label="Clear search"
                  className="absolute right-2 top-2 rounded p-0.5 text-slate-400 hover:bg-slate-200 hover:text-slate-700"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
          </div>
        </div>

        {tags.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 border-t border-slate-100 pt-3">
            <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-slate-400">
              <Tag className="h-3 w-3" />
              Topics:
            </span>
            {tags.slice(0, 12).map((t) => {
              const active = selectedTag === t;
              return (
                <button
                  key={t}
                  type="button"
                  onClick={() => onSelectTag(active ? '' : t)}
                  className={`rounded-md px-2 py-0.5 text-[11px] font-medium transition ${
                    active
                      ? 'bg-indigo-600 text-white shadow-2xs'
                      : 'bg-slate-100 text-slate-600 hover:bg-indigo-50 hover:text-indigo-700'
                  }`}
                >
                  #{t}
                </button>
              );
            })}
            {selectedTag && (
              <button
                type="button"
                onClick={() => onSelectTag('')}
                className="ml-1 inline-flex items-center gap-0.5 text-[11px] font-semibold text-indigo-600 hover:underline"
              >
                <X className="h-3 w-3" />
                Clear topic
              </button>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
