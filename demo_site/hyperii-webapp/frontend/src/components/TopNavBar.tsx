import {
  BarChart3,
  Bookmark,
  BookOpen,
  LayoutDashboard,
  LogIn,
  LogOut,
  PenSquare,
  Radio,
  Settings,
} from 'lucide-react';
import type { AppView, AuthUser } from '../types/models';

interface TopNavBarProps {
  activeView: AppView;
  onSelectView: (view: AppView) => void;
  wsConnected: boolean;
  user: AuthUser | null;
  isAdmin: boolean;
  savedCount: number;
  onWriteStory: () => void;
  onOpenAuth: () => void;
  onLogout: () => void;
}

function getInitials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return 'SD';
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}

export function TopNavBar({
  activeView,
  onSelectView,
  wsConnected,
  user,
  isAdmin,
  savedCount,
  onWriteStory,
  onOpenAuth,
  onLogout,
}: TopNavBarProps) {
  const navBtnClass = (view: AppView) =>
    `inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
      activeView === view
        ? 'bg-slate-900 text-white shadow-xs'
        : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
    }`;

  return (
    <header className="sticky top-0 z-30 border-b border-slate-200/80 bg-white/90 backdrop-blur-lg">
      <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6 lg:px-8">
        <div className="flex items-center gap-6">
          <button
            type="button"
            onClick={() => onSelectView('stories')}
            className="group flex items-center gap-2.5 text-left"
          >
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-indigo-600 to-slate-900 text-white shadow-sm transition group-hover:scale-[1.03]">
              <BookOpen className="h-4.5 w-4.5" />
            </div>
            <div>
              <span className="block text-[15px] font-bold tracking-tight text-slate-900">
                StandardDispatch
              </span>
              <span className="block text-[10px] font-medium uppercase tracking-wider text-slate-400">
                Editorial Network
              </span>
            </div>
          </button>

          <nav className="flex flex-wrap items-center gap-1" aria-label="Primary Navigation">
            <button
              type="button"
              onClick={() => onSelectView('stories')}
              className={navBtnClass('stories')}
            >
              <span>Stories</span>
            </button>

            {user && (
              <button
                type="button"
                onClick={() => onSelectView('saved')}
                className={navBtnClass('saved')}
              >
                <Bookmark className="h-3.5 w-3.5" />
                <span>Saved</span>
                {savedCount > 0 && (
                  <span
                    className={`rounded-full px-1.5 py-0.5 text-[10px] font-bold tabular-nums ${
                      activeView === 'saved'
                        ? 'bg-white/20 text-white'
                        : 'bg-indigo-100 text-indigo-700'
                    }`}
                  >
                    {savedCount}
                  </span>
                )}
              </button>
            )}

            <button
              type="button"
              onClick={() => onSelectView('analytics')}
              className={navBtnClass('analytics')}
            >
              <BarChart3 className="h-3.5 w-3.5" />
              <span>Analytics</span>
            </button>

            {isAdmin && (
              <button
                type="button"
                onClick={() => onSelectView('admin')}
                className={navBtnClass('admin')}
              >
                <LayoutDashboard className="h-3.5 w-3.5" />
                <span>Dashboard</span>
              </button>
            )}
          </nav>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <span
            title={wsConnected ? 'Live newsroom feed connected' : 'Reconnecting live updates'}
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-semibold ${
              wsConnected
                ? 'border-emerald-200/80 bg-emerald-50 text-emerald-700'
                : 'border-slate-200 bg-slate-100 text-slate-500'
            }`}
          >
            <Radio className={`h-3 w-3 ${wsConnected ? 'animate-pulse' : ''}`} />
            <span>{wsConnected ? 'Live' : 'Offline'}</span>
          </span>

          {isAdmin && (
            <button
              type="button"
              onClick={onWriteStory}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-1.5 text-xs font-semibold text-white shadow-xs transition hover:bg-indigo-500 active:scale-[0.98]"
            >
              <PenSquare className="h-3.5 w-3.5" />
              <span>Write Story</span>
            </button>
          )}

          {user ? (
            <div className="flex items-center gap-1 rounded-xl border border-slate-200 bg-slate-50/80 p-1 text-xs shadow-2xs">
              <button
                type="button"
                onClick={() => onSelectView('account')}
                className="flex items-center gap-2 rounded-lg px-2 py-1 hover:bg-white"
                title="Account Settings"
              >
                <span
                  className={`flex h-6 w-6 items-center justify-center rounded-full text-[10px] font-bold text-white ${
                    isAdmin ? 'bg-indigo-600' : 'bg-slate-700'
                  }`}
                >
                  {getInitials(user.fullName)}
                </span>
                <span className="max-w-[115px] truncate font-semibold text-slate-800">
                  {user.fullName}
                </span>
                <span
                  className={`rounded-md px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-wide ${
                    isAdmin ? 'bg-indigo-100 text-indigo-700' : 'bg-slate-200/80 text-slate-600'
                  }`}
                >
                  {user.role}
                </span>
                <Settings className="h-3 w-3 text-slate-400" />
              </button>
              <button
                type="button"
                onClick={onLogout}
                title="Sign out"
                aria-label="Sign out"
                className="rounded-lg p-1.5 text-slate-400 hover:bg-rose-50 hover:text-rose-600"
              >
                <LogOut className="h-3.5 w-3.5" />
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={onOpenAuth}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3.5 py-1.5 text-xs font-semibold text-slate-700 shadow-2xs transition hover:border-slate-300 hover:bg-slate-50 hover:text-slate-900"
            >
              <LogIn className="h-3.5 w-3.5" />
              <span>Sign In</span>
            </button>
          )}
        </div>
      </div>
    </header>
  );
}
