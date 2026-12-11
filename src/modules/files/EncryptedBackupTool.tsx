import { strFromU8, strToU8, unzipSync, zipSync } from 'fflate';
import { Archive, CheckCircle2, Download, ShieldAlert, Upload } from 'lucide-react';
import { useState, type ChangeEvent } from 'react';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { MODULE_MAP } from '../../data/modules';
import { recordToolExecution } from '../../db/vaultService';
import { decryptBytesAesGcm, encryptBytesAesGcm, formatBytes, sha256Hex } from '../../utils/crypto';

interface ManifestFileEntry {
  name: string;
  size: number;
  sha256: string;
}

interface BackupManifest {
  createdAt: string;
  tool: 'SentinelDeck-Backup';
  files: ManifestFileEntry[];
}

interface RestoredEntry extends ManifestFileEntry {
  actualSha256: string;
  verified: boolean;
  downloadUrl: string;
}

export function EncryptedBackupTool() {
  const mod = MODULE_MAP['10'];
  const [mode, setMode] = useState<'backup' | 'restore'>('backup');
  const [files, setFiles] = useState<File[]>([]);
  const [restoreFile, setRestoreFile] = useState<File | null>(null);
  const [passphrase, setPassphrase] = useState('');
  const [backupBundle, setBackupBundle] = useState<{
    name: string;
    size: number;
    url: string;
    bytes: Uint8Array;
    manifest: BackupManifest;
  } | null>(null);
  const [restored, setRestored] = useState<RestoredEntry[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  const createBackup = async (selectedFiles: File[], pass: string) => {
    setError(null);
    if (selectedFiles.length === 0) {
      setError('Select at least one file to back up.');
      return;
    }
    if (pass.length < 6) {
      setError('Passphrase must be at least 6 characters.');
      return;
    }

    const zipEntries: Record<string, Uint8Array> = {};
    const manifestFiles: ManifestFileEntry[] = [];

    for (const f of selectedFiles) {
      const buf = new Uint8Array(await f.arrayBuffer());
      const hash = await sha256Hex(buf);
      const safeName = f.name.replace(/[/\\]/g, '_');
      zipEntries[`payload/${safeName}`] = buf;
      manifestFiles.push({ name: safeName, size: f.size, sha256: hash });
    }

    const manifest: BackupManifest = {
      createdAt: new Date().toISOString(),
      tool: 'SentinelDeck-Backup',
      files: manifestFiles,
    };
    zipEntries['manifest.json'] = strToU8(JSON.stringify(manifest, null, 2));

    const archive = zipSync(zipEntries);
    const enc = await encryptBytesAesGcm(archive, pass);
    const blob = new Blob([new Uint8Array(enc.blobBytes)], { type: 'application/octet-stream' });
    if (backupBundle?.url) URL.revokeObjectURL(backupBundle.url);
    const url = URL.createObjectURL(blob);
    const name = `sentineldeck-backup-${new Date().toISOString().slice(0, 10)}.sdeckb`;

    await recordToolExecution({
      toolId: mod.id,
      toolName: mod.title,
      category: mod.pillarLabel,
      severity: 'info',
      summary: `Created encrypted backup ${name} containing ${manifestFiles.length} file(s) (${formatBytes(enc.blobBytes.length)}).`,
      metrics: {
        filesBundled: manifestFiles.length,
        encryptedSize: enc.blobBytes.length,
      },
      findings: [],
    });

    setBackupBundle({ name, size: enc.blobBytes.length, url, bytes: enc.blobBytes, manifest });
    setRestored(null);
  };

  const restoreBackupBytes = async (encryptedBytes: Uint8Array, pass: string, sourceLabel: string) => {
    setError(null);
    try {
      const zipPlain = await decryptBytesAesGcm(encryptedBytes, pass);
      const entries = unzipSync(zipPlain);
      if (!entries['manifest.json']) {
        throw new Error('Archive decrypted, but manifest.json is missing.');
      }
      const manifest = JSON.parse(strFromU8(entries['manifest.json'])) as BackupManifest;
      const out: RestoredEntry[] = [];
      let mismatches = 0;

      for (const mf of manifest.files) {
        const data = entries[`payload/${mf.name}`];
        const actualSha = data ? await sha256Hex(data) : 'MISSING';
        const verified = Boolean(data && actualSha === mf.sha256);
        if (!verified) mismatches += 1;
        const url = data ? URL.createObjectURL(new Blob([new Uint8Array(data)])) : '';
        out.push({
          ...mf,
          actualSha256: actualSha,
          verified,
          downloadUrl: url,
        });
      }

      await recordToolExecution({
        toolId: mod.id,
        toolName: mod.title,
        category: mod.pillarLabel,
        severity: mismatches > 0 ? 'high' : 'info',
        summary: `Restored ${sourceLabel}: ${out.length - mismatches}/${out.length} files passed SHA-256 manifest verification.`,
        metrics: {
          restoredFiles: out.length,
          mismatches,
        },
        findings:
          mismatches > 0
            ? [
                {
                  id: `backup-mismatch-${Date.now()}`,
                  title: 'Backup Manifest Integrity Mismatch',
                  severity: 'high',
                  detail: `${mismatches} restored file(s) failed SHA-256 verification against manifest.json.`,
                },
              ]
            : [],
      });

      setRestored(out);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Restore failed.');
    }
  };

  const handleLoadSample = async () => {
    const f1 = new File(['DB_HOST=10.0.14.20\nTLS_MODE=verify-full\n'], 'prod-db.env', { type: 'text/plain' });
    const f2 = new File(['allow 10.0.14.0/24;\ndeny all;\n'], 'firewall-acl.conf', { type: 'text/plain' });
    const f3 = new File(['{"policy":"zero-trust","mfaRequired":true}\n'], 'iam-policy.json', { type: 'application/json' });
    const samplePass = 'BackupVault2026!';
    setMode('backup');
    setFiles([f1, f2, f3]);
    setPassphrase(samplePass);
    await createBackup([f1, f2, f3], samplePass);
  };

  return (
    <ToolShell
      module={mod}
      onLoadSample={() => void handleLoadSample()}
      inputPanel={
        <div className="space-y-4">
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => setMode('backup')}
              className={`px-3.5 py-2 rounded-lg text-xs font-medium border cursor-pointer ${
                mode === 'backup'
                  ? 'bg-sky-600 text-white border-sky-600'
                  : 'bg-surface border-borderc text-txtsecondary hover:text-txtprimary'
              }`}
            >
              Create Encrypted Backup
            </button>
            <button
              type="button"
              onClick={() => setMode('restore')}
              className={`px-3.5 py-2 rounded-lg text-xs font-medium border cursor-pointer ${
                mode === 'restore'
                  ? 'bg-sky-600 text-white border-sky-600'
                  : 'bg-surface border-borderc text-txtsecondary hover:text-txtprimary'
              }`}
            >
              Restore &amp; Verify Backup
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {mode === 'backup' ? (
              <label className="flex flex-col items-center justify-center rounded-xl border-2 border-dashed border-borderc bg-canvas/50 hover:border-sky-500/50 p-5 cursor-pointer">
                <Upload className="w-6 h-6 text-sky-500 mb-1.5" />
                <span className="text-xs font-medium text-txtprimary">
                  {files.length > 0
                    ? `${files.length} file(s) staged for backup`
                    : 'Select multiple files to bundle & encrypt'}
                </span>
                <input
                  type="file"
                  multiple
                  className="hidden"
                  onChange={(e: ChangeEvent<HTMLInputElement>) => {
                    const list = Array.from(e.target.files ?? []);
                    if (list.length) setFiles(list);
                    e.target.value = '';
                  }}
                />
              </label>
            ) : (
              <label className="flex flex-col items-center justify-center rounded-xl border-2 border-dashed border-borderc bg-canvas/50 hover:border-sky-500/50 p-5 cursor-pointer">
                <Archive className="w-6 h-6 text-sky-500 mb-1.5" />
                <span className="text-xs font-medium text-txtprimary">
                  {restoreFile ? restoreFile.name : 'Upload .sdeckb backup archive'}
                </span>
                <input
                  type="file"
                  accept=".sdeckb,.sdeck"
                  className="hidden"
                  onChange={(e: ChangeEvent<HTMLInputElement>) => {
                    const f = e.target.files?.[0];
                    if (f) setRestoreFile(f);
                    e.target.value = '';
                  }}
                />
              </label>
            )}

            <div className="space-y-3">
              <div>
                <label className="block text-xs text-txtsecondary mb-1">Backup Passphrase</label>
                <input
                  type="password"
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                  placeholder="Enter backup passphrase..."
                  className="sd-input w-full rounded-lg px-3 py-2.5 font-mono text-xs"
                />
              </div>
              {mode === 'backup' ? (
                <button
                  type="button"
                  disabled={files.length === 0 || !passphrase}
                  onClick={() => void createBackup(files, passphrase)}
                  className="w-full py-2.5 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
                >
                  Bundle Manifest + Encrypt (.sdeckb)
                </button>
              ) : (
                <button
                  type="button"
                  disabled={!restoreFile || !passphrase}
                  onClick={async () => {
                    if (!restoreFile) return;
                    const bytes = new Uint8Array(await restoreFile.arrayBuffer());
                    await restoreBackupBytes(bytes, passphrase, restoreFile.name);
                  }}
                  className="w-full py-2.5 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
                >
                  Decrypt &amp; Verify Manifest Hashes
                </button>
              )}
            </div>
          </div>

          {error && <p className="text-xs font-mono text-red-500">{error}</p>}
        </div>
      }
      resultsPanel={
        backupBundle || restored ? (
          <div className="space-y-5">
            {backupBundle && (
              <div className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2 p-4 rounded-xl border border-borderc bg-canvas/60">
                  <div>
                    <div className="font-mono text-sm font-semibold text-txtprimary">
                      {backupBundle.name}
                    </div>
                    <div className="text-xs text-txtsecondary">
                      {backupBundle.manifest.files.length} files · {formatBytes(backupBundle.size)} encrypted
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() =>
                        void restoreBackupBytes(backupBundle.bytes, passphrase, backupBundle.name)
                      }
                      className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium border border-borderc bg-surface hover:bg-elevated text-txtprimary cursor-pointer"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500" />
                      Test Restore &amp; Verify
                    </button>
                    <a
                      href={backupBundle.url}
                      download={backupBundle.name}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-white"
                    >
                      <Download className="w-3.5 h-3.5" />
                      Download .sdeckb
                    </a>
                  </div>
                </div>
              </div>
            )}

            {restored && (
              <div className="space-y-2.5">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-txtsecondary">
                  Restored Manifest Verification
                </h4>
                <div className="overflow-x-auto rounded-xl border border-borderc">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-elevated/70 font-mono text-[10px] uppercase text-txtsecondary">
                      <tr>
                        <th className="px-3 py-2">File</th>
                        <th className="px-3 py-2">Size</th>
                        <th className="px-3 py-2">SHA-256 Manifest Check</th>
                        <th className="px-3 py-2">Status</th>
                        <th className="px-3 py-2 text-right">Extract</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-borderc">
                      {restored.map((r) => (
                        <tr key={r.name}>
                          <td className="px-3 py-2 font-mono font-medium text-txtprimary">{r.name}</td>
                          <td className="px-3 py-2 text-txtsecondary">{formatBytes(r.size)}</td>
                          <td className="px-3 py-2 font-mono text-[11px] text-txtsecondary">
                            {r.sha256.slice(0, 24)}...
                          </td>
                          <td className="px-3 py-2">
                            {r.verified ? (
                              <SeverityBadge severity="info" label="SHA-256 Verified" />
                            ) : (
                              <SeverityBadge severity="critical" label="Corrupted" />
                            )}
                          </td>
                          <td className="px-3 py-2 text-right">
                            {r.downloadUrl ? (
                              <a
                                href={r.downloadUrl}
                                download={r.name}
                                className="text-sky-600 dark:text-sky-400 hover:underline font-medium"
                              >
                                Save
                              </a>
                            ) : (
                              <ShieldAlert className="w-4 h-4 text-red-500 inline" />
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        ) : (
          <p className="text-sm text-txtsecondary">
            Stage multiple files or click <strong>Load Sample Data</strong> to generate an AES-256-GCM encrypted backup with a SHA-256 manifest.
          </p>
        )
      }
    />
  );
}
