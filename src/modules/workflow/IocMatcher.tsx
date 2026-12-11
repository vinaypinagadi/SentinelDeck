import { useLiveQuery } from 'dexie-react-hooks';
import { Plus, RefreshCw, Search, Trash2, Upload } from 'lucide-react';
import { useState, type ChangeEvent } from 'react';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { MODULE_MAP } from '../../data/modules';
import { SAMPLE_IOC_SCAN_ARTIFACT } from '../../data/samples';
import { db, SEED_IOC_FEEDS } from '../../db/database';
import type { IocFeed, IocType, ScanFinding, Severity } from '../../db/types';
import { recordToolExecution } from '../../db/vaultService';

interface MatchRow {
  lineNo: number;
  lineText: string;
  matchedIoc: IocFeed;
}

export function IocMatcher() {
  const mod = MODULE_MAP['27'];
  const [newType, setNewType] = useState<IocType>('ip');
  const [newValue, setNewValue] = useState('');
  const [newSeverity, setNewSeverity] = useState<Severity>('high');
  const [newSource, setNewSource] = useState('Manual-Analyst-Entry');
  const [bulkMode, setBulkMode] = useState(false);
  const [bulkText, setBulkText] = useState('');
  const [scanText, setScanText] = useState('');
  const [matches, setMatches] = useState<MatchRow[] | null>(null);
  const [importMsg, setImportMsg] = useState<string | null>(null);

  const iocs = useLiveQuery(() => db.ioc_feeds.orderBy('id').reverse().toArray(), []) ?? [];

  const addSingleIoc = async () => {
    const val = newValue.trim().toLowerCase();
    if (!val) return;
    await db.ioc_feeds.add({
      type: newType,
      value: val,
      severity: newSeverity,
      source: newSource.trim() || 'Manual',
      createdAt: new Date().toISOString(),
    });
    setNewValue('');
  };

  const importBulkIocs = async () => {
    const raw = bulkText.trim();
    if (!raw) return;
    const toAdd: Omit<IocFeed, 'id'>[] = [];
    const now = new Date().toISOString();

    if (raw.startsWith('[')) {
      const arr = JSON.parse(raw) as Array<Partial<IocFeed>>;
      for (const item of arr) {
        if (!item.value) continue;
        toAdd.push({
          type: (item.type as IocType) || 'domain',
          value: String(item.value).trim().toLowerCase(),
          severity: (item.severity as Severity) || 'high',
          source: String(item.source || 'JSON-Import'),
          createdAt: now,
        });
      }
    } else {
      for (const line of raw.split(/\r?\n/)) {
        const clean = line.trim();
        if (!clean || clean.startsWith('type,')) continue;
        const [typeRaw, valueRaw, sevRaw, srcRaw] = clean.split(',').map((s) => s.trim());
        if (!valueRaw) continue;
        toAdd.push({
          type: (['ip', 'domain', 'url', 'sha256'].includes(typeRaw) ? typeRaw : 'domain') as IocType,
          value: valueRaw.toLowerCase(),
          severity: (['critical', 'high', 'medium', 'low', 'info'].includes(sevRaw)
            ? sevRaw
            : 'high') as Severity,
          source: srcRaw || 'CSV-Import',
          createdAt: now,
        });
      }
    }

    if (toAdd.length > 0) {
      await db.ioc_feeds.bulkAdd(toAdd);
      setImportMsg(`Imported ${toAdd.length} IOC entries into IndexedDB.`);
      setBulkText('');
      setBulkMode(false);
    }
  };

  const reseedSampleIocs = async () => {
    const existing = new Set(iocs.map((i) => i.value.toLowerCase()));
    const missing = SEED_IOC_FEEDS.filter((s) => !existing.has(s.value.toLowerCase()));
    if (missing.length > 0) {
      await db.ioc_feeds.bulkAdd(missing);
    }
  };

  const runMatcher = async (text: string) => {
    const lines = text.split(/\r?\n/);
    const currentFeeds = await db.ioc_feeds.toArray();
    const hits: MatchRow[] = [];

    lines.forEach((line, idx) => {
      const lower = line.toLowerCase();
      if (!lower.trim()) return;
      for (const ioc of currentFeeds) {
        if (lower.includes(ioc.value.toLowerCase())) {
          hits.push({ lineNo: idx + 1, lineText: line, matchedIoc: ioc });
        }
      }
    });

    setMatches(hits);

    const findings: ScanFinding[] = hits.map((h, i) => ({
      id: `ioc-match-${i}-L${h.lineNo}`,
      title: `IOC Watchlist Hit (${h.matchedIoc.type.toUpperCase()}): ${h.matchedIoc.value}`,
      severity: h.matchedIoc.severity,
      detail: `Line ${h.lineNo}: ${h.lineText.slice(0, 160)}`,
      indicator: h.matchedIoc.value,
      remediation: 'Isolate affected endpoint/session and block indicator at perimeter.',
    }));

    const topSev: Severity = hits.some((h) => h.matchedIoc.severity === 'critical')
      ? 'critical'
      : hits.some((h) => h.matchedIoc.severity === 'high')
        ? 'high'
        : hits.length > 0
          ? 'medium'
          : 'info';

    await recordToolExecution({
      toolId: mod.id,
      toolName: mod.title,
      category: mod.pillarLabel,
      severity: topSev,
      summary: `Scanned ${lines.length} artifact lines against ${currentFeeds.length} stored IOCs: ${hits.length} match(es) detected.`,
      metrics: {
        linesScanned: lines.length,
        watchlistSize: currentFeeds.length,
        matchesFound: hits.length,
      },
      findings,
      extractedIndicators: hits.map((h) => h.matchedIoc.value),
    });
  };

  const handleUploadArtifact = async (e: ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    if (!f) return;
    const text = await f.text();
    setScanText(text);
    await runMatcher(text);
    e.target.value = '';
  };

  return (
    <ToolShell
      module={mod}
      onLoadSample={() => {
        setScanText(SAMPLE_IOC_SCAN_ARTIFACT);
        void runMatcher(SAMPLE_IOC_SCAN_ARTIFACT);
      }}
      extraActions={
        <button
          type="button"
          onClick={() => void reseedSampleIocs()}
          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium border border-borderc bg-surface hover:bg-elevated text-txtprimary cursor-pointer"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Restore Default IOCs
        </button>
      }
      inputPanel={
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs text-txtsecondary">
              Paste telemetry logs, proxy hits, or upload any file to match against your local <code className="font-mono">ioc_feeds</code> watchlist ({iocs.length} indicators).
            </span>
            <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-borderc bg-surface hover:bg-elevated text-txtprimary cursor-pointer">
              <Upload className="w-3.5 h-3.5" />
              Upload Artifact
              <input type="file" className="hidden" onChange={(e) => void handleUploadArtifact(e)} />
            </label>
          </div>
          <textarea
            rows={5}
            value={scanText}
            onChange={(e) => setScanText(e.target.value)}
            placeholder="Paste logs, domains, URLs, or SHA-256 hashes to sweep against IOC feeds..."
            className="sd-input w-full rounded-xl p-3 font-mono text-xs"
          />
          <div className="flex justify-end">
            <button
              type="button"
              disabled={!scanText.trim()}
              onClick={() => void runMatcher(scanText)}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
            >
              <Search className="w-3.5 h-3.5" />
              Scan Against Watchlist
            </button>
          </div>
        </div>
      }
      resultsPanel={
        <div className="space-y-6">
          {matches && (
            <div className="space-y-2.5">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-txtsecondary">
                Live IOC Sweep Matches ({matches.length})
              </h4>
              {matches.length > 0 ? (
                <div className="space-y-2">
                  {matches.map((m, idx) => (
                    <div
                      key={`${idx}-${m.lineNo}-${m.matchedIoc.value}`}
                      className="p-3.5 rounded-xl border border-red-500/30 bg-red-500/5 space-y-1.5"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-xs px-2 py-0.5 rounded bg-elevated text-txtsecondary">
                            Line {m.lineNo}
                          </span>
                          <span className="font-mono text-xs font-semibold text-red-600 dark:text-red-400">
                            {m.matchedIoc.type.toUpperCase()}: {m.matchedIoc.value}
                          </span>
                        </div>
                        <SeverityBadge severity={m.matchedIoc.severity} />
                      </div>
                      <div className="font-mono text-xs text-txtprimary break-all">
                        {m.lineText}
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-emerald-600 dark:text-emerald-400 font-medium">
                  Zero matches against stored IOC feeds.
                </p>
              )}
            </div>
          )}

          {/* IOC Watchlist CRUD */}
          <div className="space-y-3 pt-3 border-t border-borderc">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-txtsecondary">
                IndexedDB IOC Watchlist ({iocs.length})
              </h4>
              <button
                type="button"
                onClick={() => setBulkMode((v) => !v)}
                className="text-xs font-medium text-sky-600 dark:text-sky-400 hover:underline cursor-pointer"
              >
                {bulkMode ? 'Close Bulk Import' : 'Bulk Import CSV / JSON'}
              </button>
            </div>

            {bulkMode && (
              <div className="p-3.5 rounded-xl border border-borderc bg-canvas/60 space-y-2">
                <textarea
                  rows={4}
                  value={bulkText}
                  onChange={(e) => setBulkText(e.target.value)}
                  placeholder="CSV (type,value,severity,source) e.g.&#10;ip,192.0.2.99,high,CustomFeed&#10;domain,evil.invalid,critical,OSINT"
                  className="sd-input w-full rounded-lg p-2.5 font-mono text-xs"
                />
                <div className="flex justify-end">
                  <button
                    type="button"
                    onClick={() => void importBulkIocs()}
                    className="px-3.5 py-1.5 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer"
                  >
                    Import Batch
                  </button>
                </div>
              </div>
            )}

            {importMsg && (
              <p className="text-xs font-mono text-emerald-600 dark:text-emerald-400">{importMsg}</p>
            )}

            {/* Add single IOC */}
            <div className="grid grid-cols-1 sm:grid-cols-6 gap-2">
              <select
                value={newType}
                onChange={(e) => setNewType(e.target.value as IocType)}
                className="sd-input rounded-lg px-2.5 py-2 font-mono text-xs"
              >
                <option value="ip">IP</option>
                <option value="domain">Domain</option>
                <option value="url">URL</option>
                <option value="sha256">SHA-256</option>
              </select>
              <input
                type="text"
                value={newValue}
                onChange={(e) => setNewValue(e.target.value)}
                placeholder="Indicator value..."
                className="sd-input sm:col-span-2 rounded-lg px-3 py-2 font-mono text-xs"
              />
              <input
                type="text"
                value={newSource}
                onChange={(e) => setNewSource(e.target.value)}
                placeholder="Source label"
                className="sd-input rounded-lg px-3 py-2 text-xs"
              />
              <select
                value={newSeverity}
                onChange={(e) => setNewSeverity(e.target.value as Severity)}
                className="sd-input rounded-lg px-2.5 py-2 font-mono text-xs"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
              <button
                type="button"
                disabled={!newValue.trim()}
                onClick={() => void addSingleIoc()}
                className="inline-flex items-center justify-center gap-1 px-3 py-2 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
              >
                <Plus className="w-3.5 h-3.5" />
                Add IOC
              </button>
            </div>

            <div className="overflow-x-auto rounded-xl border border-borderc max-h-72">
              <table className="w-full text-left text-xs">
                <thead className="bg-elevated/70 font-mono text-[10px] uppercase text-txtsecondary sticky top-0">
                  <tr>
                    <th className="px-3 py-2">Type</th>
                    <th className="px-3 py-2">Indicator</th>
                    <th className="px-3 py-2">Severity</th>
                    <th className="px-3 py-2">Source</th>
                    <th className="px-3 py-2 text-right">Delete</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-borderc">
                  {iocs.map((ioc) => (
                    <tr key={ioc.id}>
                      <td className="px-3 py-2 font-mono uppercase text-sky-600 dark:text-sky-400">
                        {ioc.type}
                      </td>
                      <td className="px-3 py-2 font-mono text-txtprimary break-all">{ioc.value}</td>
                      <td className="px-3 py-2">
                        <SeverityBadge severity={ioc.severity} />
                      </td>
                      <td className="px-3 py-2 text-txtsecondary">{ioc.source}</td>
                      <td className="px-3 py-2 text-right">
                        <button
                          type="button"
                          onClick={() => ioc.id && void db.ioc_feeds.delete(ioc.id)}
                          className="p-1 text-txtsecondary hover:text-red-500 cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      }
    />
  );
}
