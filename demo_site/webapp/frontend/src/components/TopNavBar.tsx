import {
  BookOpen,
  Database,
  LogIn,
  LogOut,
  PenSquare,
  Radio,
  ShieldCheck,
  User as UserIcon,
} from 'lucide-react';
import type { AuthUser, BackendHealth, TransportMode } from '../types';

interface TopNavBarProps {
  mode: TransportMode;
  onModeChange: (mode: TransportMode) => void;
  health: BackendHealth | null;
  wsConnected: boolean;
  user: AuthUser | null;
  isAdmin: boolean;
  onGoHome: () => void;
  onWritePost: () => void;
  onOpenAuth: () => void;
  onLogout: () => void;
}

export function TopNavBar({
  mode,
  onModeChange,
  health,
  wsConnected,
  user,
  isAdmin,
  onGoHome,
  onWritePost,
  onOpenAuth,
  onLogout,
}: TopNavBarProps) {
  return (
    <header className="sticky top-0 z-30 border-b border-slate-200 bg-white/95 backdrop-blur-md">
      <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 py-3.5 sm:px-6">
        <button
          type="button"
          onClick={onGoHome}
          className="flex items-center gap-3 text-left"
        >
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-indigo-600 text-white shadow-xs">
            <BookOpen className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-base font-bold tracking-tight text-slate-900 sm:text-lg">
              StandardDispatch
            </h1>
            <p className="text-xs text-slate-500">Engineering &amp; Product Blog</p>
          </div>
        </button>

        <div className="flex flex-wrap items-center gap-2.5">
          <div
            className="inline-flex items-center rounded-lg border border-slate-200 bg-slate-100 p-0.5 text-xs font-semibold"
            role="group"
            aria-label="Transport Protocol Selector"
          >
            <button
              type="button"
              onClick={() => onModeChange('legacy')}
              className={`rounded-md px-2.5 py-1 transition ${
                mode === 'legacy'
                  ? 'bg-amber-600 text-white shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Legacy REST/WS
            </button>
            <button
              type="button"
              onClick={() => onModeChange('hyperii')}
              className={`rounded-md px-2.5 py-1 transition ${
                mode === 'hyperii'
                  ? 'bg-emerald-600 text-white shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              HyperII v3.0 PQ
            </button>
          </div>

          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium ${
              health?.postgres.connected
                ? 'border-emerald-200 bg-emerald-50 text-emerald-700'
                : 'border-amber-200 bg-amber-50 text-amber-700'
            }`}
          >
            <Database className="h-3 w-3" />
            <span>{health?.postgres.connected ? 'DB Connected' : 'DB Checking'}</span>
          </span>

          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium ${
              wsConnected
                ? 'border-emerald-200 bg-emerald-50 text-emerald-700'
                : 'border-slate-200 bg-slate-100 text-slate-500'
            }`}
          >
            <Radio className={`h-3 w-3 ${wsConnected ? 'animate-pulse' : ''}`} />
            <span>{wsConnected ? 'Live' : 'Offline'}</span>
          </span>

          {isAdmin && (
            <button
              type="button"
              onClick={onWritePost}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-1.5 text-xs font-semibold text-white shadow-xs hover:bg-indigo-500"
            >
              <PenSquare className="h-3.5 w-3.5" />
              <span>Write Post</span>
            </button>
          )}

          {user ? (
            <div className="flex items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1 text-xs">
              {isAdmin ? (
                <ShieldCheck className="h-3.5 w-3.5 text-indigo-600" />
              ) : (
                <UserIcon className="h-3.5 w-3.5 text-slate-500" />
              )}
              <span className="max-w-[140px] truncate font-medium text-slate-700">
                {user.fullName || user.email}
              </span>
              <span
                className={`rounded px-1.5 py-0.5 text-[10px] font-bold uppercase ${
                  isAdmin ? 'bg-indigo-100 text-indigo-700' : 'bg-slate-200 text-slate-600'
                }`}
              >
                {user.role}
              </span>
              <button
                type="button"
                onClick={onLogout}
                title="Sign out"
                className="rounded p-0.5 text-slate-400 hover:bg-slate-200 hover:text-rose-600"
              >
                <LogOut className="h-3.5 w-3.5" />
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={onOpenAuth}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:border-indigo-300 hover:text-indigo-700"
            >
              <LogIn className="h-3.5 w-3.5" />
              <span>Admin Sign In</span>
            </button>
          )}
        </div>
      </div>
    </header>
  );
}
