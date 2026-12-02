export function ArticleSkeletonGrid({ count = 6 }: { count?: number }) {
  return (
    <div className="grid grid-cols-1 gap-5 md:grid-cols-2 lg:grid-cols-3" aria-busy="true">
      {Array.from({ length: count }).map((_, idx) => (
        <div
          key={idx}
          className="flex flex-col justify-between rounded-2xl border border-slate-200 bg-white p-5 shadow-xs"
        >
          <div className="animate-pulse space-y-3">
            <div className="flex items-center justify-between">
              <div className="h-5 w-24 rounded-full bg-slate-200" />
              <div className="h-4 w-16 rounded bg-slate-100" />
            </div>
            <div className="h-6 w-5/6 rounded bg-slate-200" />
            <div className="space-y-2 pt-1">
              <div className="h-3.5 w-full rounded bg-slate-100" />
              <div className="h-3.5 w-11/12 rounded bg-slate-100" />
              <div className="h-3.5 w-2/3 rounded bg-slate-100" />
            </div>
          </div>
          <div className="mt-6 flex items-center justify-between border-t border-slate-100 pt-3.5">
            <div className="h-3.5 w-28 animate-pulse rounded bg-slate-100" />
            <div className="h-3.5 w-14 animate-pulse rounded bg-slate-200" />
          </div>
        </div>
      ))}
    </div>
  );
}
