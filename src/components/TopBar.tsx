import {
  AlertTriangle,
  Cpu,
  Download,
  Globe,
  Menu,
  Moon,
  Search,
  Sun,
  Trash2,
  Upload,
} from 'lucide-react';
import { useRef, useState, type ChangeEvent } from 'react';
import { useAgent } from '../context/AgentContext';
import { useTheme } from '../context/ThemeContext';
import { clearVault, exportVaultToJson, importVaultFromJson } from '../db/vaultService';

interface TopBarProps {
  onOpenCommandPalette: () => void;
  onOpenMobileMenu: () => void;
  onToast: (message: string, tone?: 'info' | 'error') => void;
}

export function TopBar({ onOpenCommandPalette, onOpenMobileMenu, onToast }: TopBarProps) {
  const { theme, toggleTheme } = useTheme();
  const { online, checking, agentBaseUrl, checkNow } = useAgent();
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [confirmClearOpen, setConfirmClearOpen] = useState(false);
  const [reseedIocs, setReseedIocs] = useState(true);

  const handleExportVault = async () => {
    try {
      const json = await exportVaultToJson();
      const blob = new Blob([json], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `sentineldeck-vault-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      onToast('Exported IndexedDB vault to JSON.');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Vault export failed.', 'error');
    }
  };

  const handleImportFile = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const res = await importVaultFromJson(text);
      const total = Object.values(res.importedCounts).reduce((a, b) => a + b, 0);
      onToast(`Imported vault backup (${total} records restored).`);
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to import vault JSON.', 'error');
    } finally {
      e.target.value = '';
    }
  };

  const handleClearVault = async () => {
    try {
      await clearVault(reseedIocs);
      setConfirmClearOpen(false);
      onToast(
        reseedIocs
          ? 'IndexedDB vault cleared and 8 baseline IOCs restored.'
          : 'IndexedDB vault completely cleared.'
      );
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to clear vault.', 'error');
    }
  };

  return (
    <>
      <header className="sticky top-0 z-30 h-14 px-4 lg:px-6 bg-surface/95 backdrop-blur border-b border-borderc flex items-center justify-between gap-3">
        {/* Left: Mobile menu + Command Palette Trigger */}
        <div className="flex items-center gap-2.5 flex-1 min-w-0">
          <button
            type="button"
            onClick={onOpenMobileMenu}
            className="lg:hidden p-2 rounded-lg text-txtsecondary hover:text-txtprimary hover:bg-elevated cursor-pointer"
            aria-label="Open menu"
          >
            <Menu className="w-4 h-4" />
          </button>

          <button
            type="button"
            onClick={onOpenCommandPalette}
            className="flex items-center justify-between gap-3 w-full max-w-md px-3 py-1.5 rounded-lg bg-canvas border border-borderc text-xs text-txtsecondary hover:border-sky-500/40 transition-colors cursor-pointer"
          >
            <span className="flex items-center gap-2 truncate">
              <Search className="w-3.5 h-3.5 shrink-0" />
              <span className="truncate">Search 30 security modules...</span>
            </span>
            <kbd className="hidden sm:inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-mono bg-elevated text-txtsecondary border border-borderc">
              Ctrl K
            </kbd>
          </button>
        </div>

        {/* Right: Agent Pill + Vault Controls + Theme Toggle */}
        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => void checkNow()}
            title={`Click to probe Python FastAPI agent (${agentBaseUrl}/api/health)`}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-full text-xs font-medium border transition-colors cursor-pointer ${
              online
                ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border-emerald-500/30'
                : 'bg-elevated text-txtsecondary border-borderc hover:text-txtprimary'
            }`}
          >
            {online ? (
              <>
                <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse" />
                <Cpu className="w-3.5 h-3.5 hidden sm:inline" />
                <span>Python Agent Online</span>
              </>
            ) : (
              <>
                <Globe className="w-3.5 h-3.5 text-sky-600 dark:text-sky-400" />
                <span className="hidden sm:inline">
                  {checking ? 'Checking Agent...' : 'Browser Native'}
                </span>
                <span className="sm:hidden">Native</span>
              </>
            )}
          </button>

          <div className="hidden md:flex items-center gap-1 border-l border-borderc pl-2">
            <button
              type="button"
              onClick={() => void handleExportVault()}
              title="Export IndexedDB Vault (.json)"
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium text-txtsecondary hover:text-txtprimary hover:bg-elevated transition-colors cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              <span className="hidden xl:inline">Export Vault</span>
            </button>

            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              title="Import IndexedDB Vault (.json)"
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium text-txtsecondary hover:text-txtprimary hover:bg-elevated transition-colors cursor-pointer"
            >
              <Upload className="w-3.5 h-3.5" />
              <span className="hidden xl:inline">Import</span>
            </button>

            <button
              type="button"
              onClick={() => setConfirmClearOpen(true)}
              title="Clear IndexedDB Vault"
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium text-red-600 dark:text-red-400 hover:bg-red-500/10 transition-colors cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span className="hidden xl:inline">Clear</span>
            </button>
          </div>

          {/* Mobile compact vault buttons */}
          <div className="flex md:hidden items-center gap-1">
            <button
              type="button"
              onClick={() => void handleExportVault()}
              className="p-2 rounded-lg text-txtsecondary hover:bg-elevated cursor-pointer"
              aria-label="Export Vault"
            >
              <Download className="w-4 h-4" />
            </button>
            <button
              type="button"
              onClick={() => setConfirmClearOpen(true)}
              className="p-2 rounded-lg text-red-500 hover:bg-red-500/10 cursor-pointer"
              aria-label="Clear Vault"
            >
              <Trash2 className="w-4 h-4" />
            </button>
          </div>

          <input
            ref={fileInputRef}
            type="file"
            accept=".json,application/json"
            onChange={(e) => void handleImportFile(e)}
            className="hidden"
          />

          <button
            type="button"
            onClick={toggleTheme}
            title={`Switch to ${theme === 'dark' ? 'Light' : 'Dark'} Mode`}
            aria-label={`Switch to ${theme === 'dark' ? 'Light' : 'Dark'} Mode`}
            className="p-2 rounded-lg border border-borderc bg-canvas hover:bg-elevated text-txtprimary transition-colors cursor-pointer"
          >
            {theme === 'dark' ? (
              <Sun className="w-4 h-4 text-amber-400" />
            ) : (
              <Moon className="w-4 h-4 text-sky-600" />
            )}
          </button>
        </div>
      </header>

      {/* Clear Vault Confirmation Modal */}
      {confirmClearOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/65 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
          aria-label="Confirm Clear Vault"
        >
          <div className="w-full max-w-md sd-card rounded-2xl p-6 space-y-4 shadow-2xl">
            <div className="flex items-start gap-3">
              <div className="w-10 h-10 rounded-xl bg-red-500/15 text-red-600 dark:text-red-400 flex items-center justify-center shrink-0">
                <AlertTriangle className="w-5 h-5" />
              </div>
              <div className="space-y-1">
                <h3 className="text-base font-semibold text-txtprimary">
                  Clear Local IndexedDB Vault?
                </h3>
                <p className="text-xs text-txtsecondary leading-relaxed">
                  This permanently deletes all scan runs, FIM baselines, tracked assets,
                  timeline events, and alerts from <span className="font-mono">SentinelDeckDB</span>.
                </p>
              </div>
            </div>

            <label className="flex items-center gap-2.5 text-xs text-txtprimary cursor-pointer p-2.5 rounded-lg bg-elevated/60 border border-borderc">
              <input
                type="checkbox"
                checked={reseedIocs}
                onChange={(e) => setReseedIocs(e.target.checked)}
                className="rounded border-borderc text-sky-600"
              />
              <span>Keep / re-seed the 8 default threat intelligence IOCs</span>
            </label>

            <div className="flex items-center justify-end gap-2.5 pt-2">
              <button
                type="button"
                onClick={() => setConfirmClearOpen(false)}
                className="px-3.5 py-2 rounded-lg text-xs font-medium border border-borderc text-txtprimary hover:bg-elevated cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void handleClearVault()}
                className="px-3.5 py-2 rounded-lg text-xs font-medium bg-red-600 hover:bg-red-500 text-white cursor-pointer"
              >
                Clear Vault Data
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
