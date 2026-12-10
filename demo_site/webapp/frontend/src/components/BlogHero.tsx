import { PenSquare, Search } from 'lucide-react';

interface BlogHeroProps {
  publishedCount: number;
  isAdmin: boolean;
  categories: string[];
  selectedCategory: string;
  includeDrafts: boolean;
  search: string;
  onNewPost: () => void;
  onSelectCategory: (category: string) => void;
  onToggleDrafts: (include: boolean) => void;
  onSearchChange: (q: string) => void;
}

export function BlogHero({
  publishedCount,
  isAdmin,
  categories,
  selectedCategory,
  includeDrafts,
  search,
  onNewPost,
  onSelectCategory,
  onToggleDrafts,
  onSearchChange,
}: BlogHeroProps) {
  return (
    <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-xs sm:p-8">
      <div className="flex flex-col justify-between gap-4 md:flex-row md:items-center">
        <div>
          <span className="inline-flex items-center gap-1.5 rounded-full bg-indigo-50 px-3 py-1 text-xs font-semibold text-indigo-700">
            {publishedCount} Published Stories
          </span>
          <h2 className="mt-3 text-2xl font-bold tracking-tight text-slate-900 sm:text-3xl">
            Stories, Notes &amp; Updates
          </h2>
          <p className="mt-1 max-w-2xl text-sm text-slate-600">
            Read the latest articles from our team. Administrators can sign in to publish, edit,
            and manage posts in real time.
          </p>
        </div>

        {isAdmin && (
          <button
            type="button"
            onClick={onNewPost}
            className="inline-flex shrink-0 items-center gap-2 rounded-xl bg-indigo-600 px-4 py-2.5 text-sm font-semibold text-white shadow-xs hover:bg-indigo-500"
          >
            <PenSquare className="h-4 w-4" />
            <span>New Blog Post</span>
          </button>
        )}
      </div>

      <div className="mt-6 flex flex-wrap items-center justify-between gap-3 border-t border-slate-100 pt-5">
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={() => onSelectCategory('ALL')}
            className={`rounded-full px-3 py-1 text-xs font-semibold transition ${
              selectedCategory === 'ALL'
                ? 'bg-slate-900 text-white'
                : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
            }`}
          >
            All
          </button>
          {categories.map((cat) => (
            <button
              key={cat}
              type="button"
              onClick={() => onSelectCategory(cat)}
              className={`rounded-full px-3 py-1 text-xs font-semibold transition ${
                selectedCategory === cat
                  ? 'bg-slate-900 text-white'
                  : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
              }`}
            >
              {cat}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {isAdmin && (
            <label className="flex cursor-pointer items-center gap-1.5 text-xs font-medium text-slate-600">
              <input
                type="checkbox"
                checked={includeDrafts}
                onChange={(e) => onToggleDrafts(e.target.checked)}
                className="rounded border-slate-300 text-indigo-600"
              />
              <span>Show drafts</span>
            </label>
          )}

          <div className="relative min-w-[220px]">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-400" />
            <input
              type="text"
              value={search}
              onChange={(e) => onSearchChange(e.target.value)}
              placeholder="Search articles..."
              className="w-full rounded-lg border border-slate-200 bg-slate-50 py-2 pl-8 pr-3 text-xs outline-none focus:border-indigo-400 focus:bg-white"
            />
          </div>
        </div>
      </div>
    </section>
  );
}
