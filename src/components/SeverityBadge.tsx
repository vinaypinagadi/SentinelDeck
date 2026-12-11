import type { Severity } from '../db/types';

interface SeverityBadgeProps {
  severity: Severity | string;
  label?: string;
}

const STYLES: Record<string, string> = {
  critical:
    'bg-red-50 text-red-700 border-red-200 dark:bg-red-500/15 dark:text-red-300 dark:border-red-500/30',
  high:
    'bg-orange-50 text-orange-700 border-orange-200 dark:bg-orange-500/15 dark:text-orange-300 dark:border-orange-500/30',
  medium:
    'bg-amber-50 text-amber-800 border-amber-200 dark:bg-amber-500/15 dark:text-amber-300 dark:border-amber-500/30',
  low:
    'bg-blue-50 text-blue-700 border-blue-200 dark:bg-blue-500/15 dark:text-blue-300 dark:border-blue-500/30',
  info:
    'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-500/15 dark:text-emerald-300 dark:border-emerald-500/30',
};

const DOTS: Record<string, string> = {
  critical: 'bg-red-500',
  high: 'bg-orange-500',
  medium: 'bg-amber-500',
  low: 'bg-blue-500',
  info: 'bg-emerald-500',
};

export function SeverityBadge({ severity, label }: SeverityBadgeProps) {
  const key = (severity || 'info').toLowerCase();
  const cls = STYLES[key] ?? STYLES.info;
  const dot = DOTS[key] ?? DOTS.info;
  const text = label ?? (key === 'info' ? 'Clean / Info' : key.charAt(0).toUpperCase() + key.slice(1));

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md text-[11px] font-medium border whitespace-nowrap ${cls}`}
    >
      <span className={`w-1.5 h-1.5 rounded-full ${dot}`} />
      {text}
    </span>
  );
}
