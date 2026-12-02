import { Ban, CheckCircle2, Copy, KeyRound, ShieldCheck } from 'lucide-react';
import { useState } from 'react';
import { hyperiiTunnel, type DelegatedChildBundle } from '../services/hyperiiTunnel';
import type { ToastItem } from '../types/models';

interface SessionCapabilityPanelProps {
  token: string;
  onToast: (tone: ToastItem['tone'], message: string) => void;
}

export function SessionCapabilityPanel({ token, onToast }: SessionCapabilityPanelProps) {
  const [childBundle, setChildBundle] = useState<DelegatedChildBundle | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const rootBundle = hyperiiTunnel.getHCapBundle();
  const sessionHgei = hyperiiTunnel.getClientHgei() || rootBundle?.audienceHgei || 'Pending handshake';

  const handleCopyBundle = async () => {
    if (!rootBundle) {
      onToast('error', 'No active session capability bundle found. Sign in again to mint one.');
      return;
    }
    const payload = JSON.stringify(
      {
        jwtToken: token,
        sessionHgei,
        hcap: rootBundle,
      },
      null,
      2,
    );
    try {
      await navigator.clipboard.writeText(payload);
      setStatusMessage(`Copied session capability bundle (${rootBundle.tokenIdHex}) to clipboard.`);
      onToast('success', 'Session capability bundle copied to clipboard.');
    } catch {
      setStatusMessage(`Token ID: ${rootBundle.tokenIdHex} (clipboard blocked by browser context).`);
      onToast('info', `Active Token ID: ${rootBundle.tokenIdHex}`);
    }
  };

  const handleMintChild = async () => {
    setBusy(true);
    try {
      const child = await hyperiiTunnel.mintOfflineReadOnlyChild();
      setChildBundle(child);
      setStatusMessage(
        `Minted read-only child ${child.childTokenIdHex} offline in WASM (ops=[8,9], budget=${child.maxCostBudget}).`,
      );
      onToast('success', 'Read-only delegated child token minted strictly offline in WASM.');
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to mint offline child capability.';
      setStatusMessage(msg);
      onToast('error', msg);
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyChild = async () => {
    if (!childBundle) return;
    setBusy(true);
    try {
      const res = await hyperiiTunnel.verifyChildReadAccess(childBundle, token);
      const msg = `2-hop HCap chain verified (OP_POSTS_LIST=8 allowed, ${res.total.toLocaleString()} records accessible).`;
      setStatusMessage(msg);
      onToast('success', msg);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Delegated child verification failed.';
      setStatusMessage(msg);
      onToast('error', msg);
    } finally {
      setBusy(false);
    }
  };

  const handleRevokeToken = async (tokenIdHex: string, label: string) => {
    setBusy(true);
    try {
      const res = await hyperiiTunnel.revokeHCapToken(tokenIdHex, token);
      const msg = `Instant CCBF O(1) revocation recorded for ${label} (${res.revokedTokenIdHex}).`;
      setStatusMessage(msg);
      onToast('info', msg);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'CCBF revocation failed.';
      setStatusMessage(msg);
      onToast('error', msg);
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="space-y-4 rounded-2xl border border-slate-200/90 bg-white p-6 shadow-xs">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-slate-100 text-slate-700">
            <ShieldCheck className="h-4 w-4" />
          </div>
          <div>
            <h2 className="text-sm font-bold text-slate-900">
              Session Security &amp; Capability Controls
            </h2>
            <p className="text-xs text-slate-500">
              Inspect holder-bound HCapTokenV3 grants, mint offline read-only delegations in WASM,
              and trigger instant O(1) CCBF token revocation.
            </p>
          </div>
        </div>

        <button
          type="button"
          onClick={() => void handleCopyBundle()}
          disabled={!rootBundle}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-50"
        >
          <Copy className="h-3.5 w-3.5" />
          <span>Copy Capability Bundle</span>
        </button>
      </div>

      <div className="grid grid-cols-1 gap-3 rounded-xl border border-slate-200/80 bg-slate-50/70 p-4 text-xs sm:grid-cols-3">
        <div>
          <span className="block text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            Verified Session HGEI
          </span>
          <span className="mt-0.5 block truncate font-mono text-slate-800">{sessionHgei}</span>
        </div>
        <div>
          <span className="block text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            Root Token ID
          </span>
          <span className="mt-0.5 block truncate font-mono text-slate-800">
            {rootBundle?.tokenIdHex ?? 'Not minted'}
          </span>
        </div>
        <div>
          <span className="block text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            Granted Ops / Budget
          </span>
          <span className="mt-0.5 block font-mono text-slate-800">
            {rootBundle
              ? `${rootBundle.allowedOps.length} ops • budget ${rootBundle.maxCostBudget}`
              : '—'}
          </span>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          disabled={busy || !rootBundle}
          onClick={() => void handleMintChild()}
          className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-semibold text-white hover:bg-indigo-600 disabled:opacity-50"
        >
          <KeyRound className="h-3.5 w-3.5" />
          <span>Mint Read-Only Child (Offline WASM)</span>
        </button>

        {childBundle && (
          <>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleVerifyChild()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:border-indigo-300 hover:text-indigo-700 disabled:opacity-50"
            >
              <CheckCircle2 className="h-3.5 w-3.5" />
              <span>Verify Child Read (OP_POSTS_LIST)</span>
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() =>
                void handleRevokeToken(childBundle.childTokenIdHex, 'delegated child token')
              }
              className="inline-flex items-center gap-1.5 rounded-lg border border-rose-200 bg-rose-50 px-3.5 py-2 text-xs font-semibold text-rose-700 hover:bg-rose-100 disabled:opacity-50"
            >
              <Ban className="h-3.5 w-3.5" />
              <span>Revoke Child (CCBF)</span>
            </button>
          </>
        )}

        {rootBundle && (
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleRevokeToken(rootBundle.tokenIdHex, 'active root token')}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:border-rose-300 hover:text-rose-700 disabled:opacity-50"
          >
            <Ban className="h-3.5 w-3.5" />
            <span>Revoke Session Root (CCBF)</span>
          </button>
        )}
      </div>

      {statusMessage && (
        <div className="rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2 font-mono text-[11px] text-slate-700">
          {statusMessage}
        </div>
      )}
    </section>
  );
}
