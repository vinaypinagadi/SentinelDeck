import { Copy, Download, FolderOpen, Upload } from 'lucide-react';
import { useState, type ChangeEvent } from 'react';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { MODULE_MAP } from '../../data/modules';
import { recordToolExecution } from '../../db/vaultService';
import { formatBytes, sha256Hex } from '../../utils/crypto';

interface DuplicateGroup {
  sha256: string;
  size: number;
  wastedBytes: number;
  files: Array<{ name: string; path: string }>;
}

interface DedupSummary {
  totalFiles: number;
  uniqueHashes: number;
  duplicateGroups: DuplicateGroup[];
  totalWastedBytes: number;
}

export function DuplicateFileFinder() {
  const mod = MODULE_MAP['11'];
  const [summary, setSummary] = useState<DedupSummary | null>(null);
  const [scanning, setScanning] = useState(false);

  const scanFiles = async (fileList: File[]) => {
    if (fileList.length === 0) return;
    setScanning(true);
    try {
      const hashed = await Promise.all(
        fileList.map(async (f) => {
          const buf = await f.arrayBuffer();
          const sha256 = await sha256Hex(buf);
          const relPath = (f as File & { webkitRelativePath?: string }).webkitRelativePath || f.name;
          return { name: f.name, path: relPath, size: f.size, sha256 };
        })
      );

      const groups = new Map<string, DuplicateGroup>();
      for (const item of hashed) {
        const existing = groups.get(item.sha256);
        if (existing) {
          existing.files.push({ name: item.name, path: item.path });
          existing.wastedBytes = existing.size * (existing.files.length - 1);
        } else {
          groups.set(item.sha256, {
            sha256: item.sha256,
            size: item.size,
            wastedBytes: 0,
            files: [{ name: item.name, path: item.path }],
          });
        }
      }

      const duplicateGroups = Array.from(groups.values())
        .filter((g) => g.files.length > 1)
        .sort((a, b) => b.wastedBytes - a.wastedBytes);
      const totalWastedBytes = duplicateGroups.reduce((acc, g) => acc + g.wastedBytes, 0);

      await recordToolExecution({
        toolId: mod.id,
        toolName: mod.title,
        category: mod.pillarLabel,
        severity: duplicateGroups.length > 0 ? 'low' : 'info',
        summary: `Hashed ${hashed.length} file(s): found ${duplicateGroups.length} duplicate group(s) wasting ${formatBytes(totalWastedBytes)}.`,
        metrics: {
          totalFiles: hashed.length,
          uniqueHashes: groups.size,
          duplicateGroups: duplicateGroups.length,
          reclaimableBytes: totalWastedBytes,
        },
        findings: [],
      });

      setSummary({
        totalFiles: hashed.length,
        uniqueHashes: groups.size,
        duplicateGroups,
        totalWastedBytes,
      });
    } finally {
      setScanning(false);
    }
  };

  const handleLoadSample = () => {
    const payloadA = 'A'.repeat(4800) + '\n# shared static vendor bundle v2.4.1\n';
    const payloadB = JSON.stringify({ role: 'auditor', permissions: ['read', 'export'] }, null, 2);
    const sampleBatch = [
      new File([payloadA], 'vendor-bundle.min.js'),
      new File([payloadA], 'vendor-bundle-copy.min.js'),
      new File([payloadA], 'archive-vendor-2.4.js'),
      new File([payloadB], 'iam-role.json'),
      new File([payloadB], 'iam-role.backup.json'),
      new File(['unique runtime configuration\n'], 'app.config.toml'),
    ];
    void scanFiles(sampleBatch);
  };

  const exportReport = () => {
    if (!summary) return;
    const blob = new Blob([JSON.stringify(summary, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentineldeck-dedup-report.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const onFileInput = (e: ChangeEvent<HTMLInputElement>) => {
    const files = Array.from(e.target.files ?? []);
    void scanFiles(files);
    e.target.value = '';
  };

  return (
    <ToolShell
      module={mod}
      onLoadSample={handleLoadSample}
      extraActions={
        summary ? (
          <button
            type="button"
            onClick={exportReport}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium border border-borderc bg-surface hover:bg-elevated text-txtprimary cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Export Dedup Report
          </button>
        ) : undefined
      }
      inputPanel={
        <div className="flex flex-wrap items-center justify-center gap-4 rounded-xl border-2 border-dashed border-borderc bg-canvas/50 p-6">
          <label className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer">
            <Upload className="w-4 h-4" />
            {scanning ? 'Hashing Files...' : 'Select Multiple Files'}
            <input type="file" multiple className="hidden" onChange={onFileInput} />
          </label>
          <label className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg text-xs font-medium border border-borderc bg-surface hover:bg-elevated text-txtprimary cursor-pointer">
            <FolderOpen className="w-4 h-4" />
            Select Folder Tree
            <input
              type="file"
              multiple
              {...({ webkitdirectory: '' } as Record<string, string>)}
              className="hidden"
              onChange={onFileInput}
            />
          </label>
        </div>
      }
      resultsPanel={
        summary ? (
          <div className="space-y-4">
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
              <div className="p-4 rounded-xl border border-borderc bg-canvas/60">
                <div className="text-xs text-txtsecondary">Files Scanned</div>
                <div className="mt-1 font-mono text-xl font-semibold text-txtprimary">{summary.totalFiles}</div>
              </div>
              <div className="p-4 rounded-xl border border-borderc bg-canvas/60">
                <div className="text-xs text-txtsecondary">Unique SHA-256</div>
                <div className="mt-1 font-mono text-xl font-semibold text-txtprimary">{summary.uniqueHashes}</div>
              </div>
              <div className="p-4 rounded-xl border border-borderc bg-canvas/60">
                <div className="text-xs text-txtsecondary">Duplicate Sets</div>
                <div className="mt-1 font-mono text-xl font-semibold text-amber-500">
                  {summary.duplicateGroups.length}
                </div>
              </div>
              <div className="p-4 rounded-xl border border-borderc bg-canvas/60">
                <div className="text-xs text-txtsecondary">Reclaimable Space</div>
                <div className="mt-1 font-mono text-xl font-semibold text-emerald-500">
                  {formatBytes(summary.totalWastedBytes)}
                </div>
              </div>
            </div>

            {summary.duplicateGroups.length > 0 ? (
              <div className="space-y-3">
                {summary.duplicateGroups.map((grp, i) => (
                  <div key={grp.sha256} className="p-4 rounded-xl border border-borderc bg-canvas/60 space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <Copy className="w-4 h-4 text-amber-500" />
                        <span className="text-xs font-semibold text-txtprimary">
                          Duplicate Set #{i + 1} ({grp.files.length} copies · {formatBytes(grp.size)} each)
                        </span>
                      </div>
                      <SeverityBadge severity="medium" label={`Wastes ${formatBytes(grp.wastedBytes)}`} />
                    </div>
                    <div className="font-mono text-[11px] text-txtsecondary break-all">
                      SHA-256: {grp.sha256}
                    </div>
                    <ul className="space-y-1 pl-4 list-disc font-mono text-xs text-txtprimary">
                      {grp.files.map((f) => (
                        <li key={f.path}>{f.path}</li>
                      ))}
                    </ul>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-xs text-emerald-600 dark:text-emerald-400 font-medium">
                Zero duplicate files found across the scanned batch.
              </p>
            )}
          </div>
        ) : (
          <p className="text-sm text-txtsecondary">
            Select files or click <strong>Load Sample Data</strong> to detect exact SHA-256 duplicates in parallel.
          </p>
        )
      }
    />
  );
}
