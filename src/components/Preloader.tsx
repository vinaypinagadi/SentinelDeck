import { useEffect, useState } from 'react';

interface PreloaderProps {
  onComplete: () => void;
}

export function Preloader({ onComplete }: PreloaderProps) {
  const [progress, setProgress] = useState(0);
  const [fading, setFading] = useState(false);
  const [statusTick, setStatusTick] = useState('Mounting IndexedDB Vault...');

  useEffect(() => {
    const start = performance.now();
    let rafId = 0;
    let completed = false;

    const finish = () => {
      if (completed) return;
      completed = true;
      onComplete();
    };

    const tick = (now: number) => {
      const elapsed = now - start;
      const barRatio = Math.min(elapsed / 1350, 1);
      setProgress(Math.round(barRatio * 100));

      if (elapsed < 480) {
        setStatusTick('Mounting IndexedDB Vault...');
      } else if (elapsed < 1000) {
        setStatusTick('Indexing 30 Security Modules...');
      } else {
        setStatusTick('Workspace Ready');
      }

      if (elapsed >= 1350) {
        setFading(true);
      }

      if (elapsed < 1500) {
        rafId = window.requestAnimationFrame(tick);
      } else {
        finish();
      }
    };

    rafId = window.requestAnimationFrame(tick);
    const hardTimeout = window.setTimeout(finish, 1520);

    return () => {
      window.cancelAnimationFrame(rafId);
      window.clearTimeout(hardTimeout);
    };
  }, [onComplete]);

  return (
    <div
      data-testid="sentineldeck-preloader"
      className={`fixed inset-0 z-50 flex flex-col items-center justify-center bg-[#F8FAFC] dark:bg-[#0B1120] transition-opacity duration-150 ${
        fading ? 'opacity-0 pointer-events-none' : 'opacity-100'
      }`}
    >
      <div className="w-full max-w-sm px-6 flex flex-col items-center text-center">
        {/* Geometric Shield + Concentric Cryptographic Scan Ring */}
        <div className="relative w-24 h-24 flex items-center justify-center mb-6">
          <svg viewBox="0 0 120 120" className="w-24 h-24" aria-hidden="true">
            <circle
              cx="60"
              cy="60"
              r="52"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.25"
              strokeDasharray="10 6 4 6"
              className="text-sky-500/45 dark:text-sky-400/45 animate-sd-ring"
            />
            <circle
              cx="60"
              cy="60"
              r="42"
              fill="none"
              stroke="currentColor"
              strokeWidth="1"
              strokeDasharray="3 5"
              className="text-emerald-500/50 dark:text-emerald-400/50 animate-sd-ring-rev"
            />
            <path
              d="M60 22L32 33.5V56.5C32 74.2 43.9 90.4 60 96C76.1 90.4 88 74.2 88 56.5V33.5L60 22Z"
              className="fill-sky-500/10 stroke-sky-600 dark:stroke-sky-400"
              strokeWidth="2.2"
              strokeLinejoin="round"
            />
            <path
              d="M60 31.5L40 39.8V56C40 69.1 48.4 81.2 60 85.8C71.6 81.2 80 69.1 80 56V39.8L60 31.5Z"
              className="fill-slate-900/5 dark:fill-slate-950/60 stroke-slate-400/40 dark:stroke-slate-600/60"
              strokeWidth="1"
            />
            <path
              d="M52.5 59.5L57.5 64.5L68.5 53.5"
              fill="none"
              className="stroke-emerald-600 dark:stroke-emerald-400"
              strokeWidth="2.6"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          </svg>
        </div>

        {/* Wordmark */}
        <div className="flex items-center gap-2 mb-2">
          <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-50">
            SentinelDeck
          </h1>
          <span className="text-[11px] font-mono font-medium px-2 py-0.5 rounded-full bg-sky-500/10 text-sky-700 dark:text-sky-300 border border-sky-500/20">
            SOC v1.0
          </span>
        </div>

        {/* Monospace status tick */}
        <p className="font-mono text-xs text-slate-600 dark:text-slate-400 h-4 mb-5 tracking-tight">
          {statusTick}
        </p>

        {/* GPU-accelerated progress bar */}
        <div className="w-full h-1.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
          <div
            className="h-full w-full bg-gradient-to-r from-sky-600 via-sky-500 to-emerald-500 dark:from-sky-500 dark:via-sky-400 dark:to-emerald-400 origin-left will-change-transform"
            style={{ transform: `scaleX(${progress / 100})` }}
          />
        </div>
        <div className="w-full flex items-center justify-between mt-2 font-mono text-[11px] text-slate-500 dark:text-slate-400">
          <span>LOCAL-FIRST VAULT</span>
          <span>{progress}%</span>
        </div>
      </div>
    </div>
  );
}
