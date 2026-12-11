import { useLiveQuery } from 'dexie-react-hooks';
import {
  Cpu,
  Database,
  Globe,
  RefreshCw,
  Sparkles,
  Terminal,
} from 'lucide-react';
import type { ReactNode } from 'react';
import { useAgent } from '../context/AgentContext';
import { db } from '../db/database';
import type { ModuleDefinition } from '../db/types';

interface ToolShellProps {
  module: ModuleDefinition;
  onLoadSample: () => void;
  sampleLabel?: string;
  extraActions?: ReactNode;
  inputPanel?: ReactNode;
  resultsPanel?: ReactNode;
  children?: ReactNode;
  lastSavedAt?: string | null;
}

export function ToolShell({
  module,
  onLoadSample,
  sampleLabel = 'Load Sample Data',
  extraActions,
  inputPanel,
  resultsPanel,
  children,
  lastSavedAt,
}: ToolShellProps) {
  const { online, checking, checkNow } = useAgent();

  const latestRun = useLiveQuery(
    () =>
      db.scan_runs
        .where('toolId')
        .equals(module.id)
        .reverse()
        .first(),
    [module.id]
  );

  const persistedTimestamp = lastSavedAt ?? latestRun?.timestamp ?? null;

  return (
    <div className="space-y-5 animate-fadeIn">
      {/* Unified Header */}
      <div className="sd-card rounded-xl p-5 flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
        <div className="space-y-1.5 min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center px-2.5 py-0.5 rounded-md font-mono text-xs font-semibold bg-sky-500/10 text-sky-700 dark:text-sky-300 border border-sky-500/25">
              {module.number}
            </span>
            <span className="text-xs font-medium text-txtsecondary uppercase tracking-wider">
              {module.pillarLabel}
            </span>
            <span
              className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-medium border ${
                module.mode === 'browser'
                  ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border-emerald-500/25'
                  : online
                    ? 'bg-sky-500/10 text-sky-700 dark:text-sky-300 border-sky-500/25'
                    : 'bg-amber-500/10 text-amber-700 dark:text-amber-300 border-amber-500/25'
              }`}
            >
              {module.mode === 'browser' ? (
                <>
                  <Globe className="w-3 h-3" />
                  Browser Native
                </>
              ) : (
                <>
                  <Cpu className="w-3 h-3" />
                  {online ? 'Python Agent · Live' : 'Python Agent (Offline Fallback)'}
                </>
              )}
            </span>
          </div>
          <h2 className="text-xl font-semibold tracking-tight text-txtprimary">
            {module.title}
          </h2>
          <p className="text-sm text-txtsecondary leading-relaxed">{module.purpose}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          {persistedTimestamp ? (
            <span
              title={`IndexedDB synced at ${persistedTimestamp}`}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-mono bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border border-emerald-500/20"
            >
              <Database className="w-3.5 h-3.5 shrink-0" />
              <span>
                Persisted to IndexedDB · {new Date(persistedTimestamp).toLocaleTimeString()}
              </span>
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-mono bg-elevated text-txtsecondary border border-borderc">
              <Database className="w-3.5 h-3.5 shrink-0" />
              <span>IndexedDB Ready</span>
            </span>
          )}

          {extraActions}

          <button
            type="button"
            onClick={onLoadSample}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 dark:bg-sky-500 dark:hover:bg-sky-400 text-white shadow-sm transition-colors cursor-pointer"
          >
            <Sparkles className="w-3.5 h-3.5" />
            {sampleLabel}
          </button>
        </div>
      </div>

      {/* Python Agent Graceful Offline Banner */}
      {module.mode === 'agent' && !online && (
        <div className="rounded-xl border border-amber-500/30 bg-amber-50/70 dark:bg-amber-500/10 px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-start gap-3">
            <Terminal className="w-4 h-4 text-amber-600 dark:text-amber-400 mt-0.5 shrink-0" />
            <div className="text-xs text-slate-700 dark:text-slate-300 space-y-1">
              <p className="font-medium text-slate-900 dark:text-slate-100">
                Local Python Agent is offline — Offline CLI Fallback Active
              </p>
              <p>
                Run{' '}
                <code className="px-1.5 py-0.5 rounded bg-slate-200/80 dark:bg-slate-800 font-mono text-[11px] text-slate-900 dark:text-sky-300">
                  uvicorn agent.main:app --port 8000
                </code>{' '}
                for live OS/socket execution, or paste raw command output / load sample diagnostics below.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => void checkNow()}
            disabled={checking}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-amber-500/40 text-amber-800 dark:text-amber-200 hover:bg-amber-500/15 transition-colors shrink-0 self-start sm:self-center cursor-pointer disabled:opacity-60"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${checking ? 'animate-spin' : ''}`} />
            {checking ? 'Checking...' : 'Check Agent'}
          </button>
        </div>
      )}

      {/* Standardized Input Panel + Results/Visualization Panel */}
      {inputPanel && (
        <section aria-label="Input Panel" className="sd-card rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-borderc pb-2.5">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-txtsecondary">
              Input &amp; Configuration
            </h3>
          </div>
          {inputPanel}
        </section>
      )}

      {resultsPanel && (
        <section aria-label="Results Panel" className="sd-card rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-borderc pb-2.5">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-txtsecondary">
              Analysis &amp; Telemetry
            </h3>
          </div>
          {resultsPanel}
        </section>
      )}

      {children}
    </div>
  );
}
