import { CornerDownLeft, Search, X } from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { MODULES } from '../data/modules';

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  onSelectModule: (moduleId: string) => void;
}

export function CommandPalette({ open, onClose, onSelectModule }: CommandPaletteProps) {
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return MODULES;
    return MODULES.filter(
      (m) =>
        m.id.includes(q) ||
        m.number.toLowerCase().includes(q) ||
        m.title.toLowerCase().includes(q) ||
        m.purpose.toLowerCase().includes(q) ||
        m.pillarLabel.toLowerCase().includes(q) ||
        m.keywords.some((kw) => kw.includes(q))
    );
  }, [query]);

  useEffect(() => {
    if (open) {
      const timer = window.setTimeout(() => inputRef.current?.focus(), 20);
      return () => window.clearTimeout(timer);
    }
    return undefined;
  }, [open]);

  const safeActiveIndex = filtered.length > 0 ? Math.min(activeIndex, filtered.length - 1) : 0;

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      } else if (e.key === 'ArrowDown') {
        e.preventDefault();
        setActiveIndex((prev) => (filtered.length ? (prev + 1) % filtered.length : 0));
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        setActiveIndex((prev) =>
          filtered.length ? (prev - 1 + filtered.length) % filtered.length : 0
        );
      } else if (e.key === 'Enter' && filtered[safeActiveIndex]) {
        e.preventDefault();
        onSelectModule(filtered[safeActiveIndex].id);
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, filtered, safeActiveIndex, onClose, onSelectModule]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center pt-[12vh] px-4 bg-slate-950/60 backdrop-blur-sm"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Command Palette"
    >
      <div
        className="w-full max-w-2xl sd-card rounded-2xl overflow-hidden shadow-2xl border border-borderc"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-3 px-4 py-3.5 border-b border-borderc">
          <Search className="w-4 h-4 text-txtsecondary shrink-0" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActiveIndex(0);
            }}
            placeholder="Jump to any of 30 security modules (e.g. EXIF, TLS, PCAP, Secret, IOC)..."
            className="w-full bg-transparent text-sm text-txtprimary placeholder:text-txtsecondary focus:outline-none"
          />
          <button
            type="button"
            onClick={onClose}
            className="p-1 rounded-md text-txtsecondary hover:text-txtprimary hover:bg-elevated cursor-pointer"
            aria-label="Close command palette"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="max-h-[54vh] overflow-y-auto p-2 space-y-1">
          {filtered.length === 0 ? (
            <div className="py-10 text-center text-sm text-txtsecondary">
              No modules matching <span className="font-mono">{query}</span>
            </div>
          ) : (
            filtered.map((mod, idx) => {
              const selected = idx === safeActiveIndex;
              return (
                <button
                  key={mod.id}
                  type="button"
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={() => {
                    onSelectModule(mod.id);
                    onClose();
                  }}
                  className={`w-full text-left px-3 py-2.5 rounded-xl flex items-center justify-between gap-3 transition-colors cursor-pointer ${
                    selected ? 'bg-sky-500/12 border border-sky-500/30' : 'hover:bg-elevated border border-transparent'
                  }`}
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <span className="font-mono text-xs font-semibold px-2 py-0.5 rounded bg-elevated text-sky-600 dark:text-sky-400 shrink-0">
                      {mod.number}
                    </span>
                    <div className="min-w-0">
                      <div className="text-sm font-medium text-txtprimary truncate">
                        {mod.title}
                      </div>
                      <div className="text-xs text-txtsecondary truncate">{mod.purpose}</div>
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className="text-[11px] font-mono text-txtsecondary hidden sm:inline">
                      {mod.pillarLabel}
                    </span>
                    {selected && <CornerDownLeft className="w-3.5 h-3.5 text-sky-500" />}
                  </div>
                </button>
              );
            })
          )}
        </div>

        <div className="px-4 py-2 border-t border-borderc bg-elevated/50 flex items-center justify-between text-[11px] font-mono text-txtsecondary">
          <span>↑↓ Navigate · ↵ Open Module</span>
          <span>ESC Close</span>
        </div>
      </div>
    </div>
  );
}
