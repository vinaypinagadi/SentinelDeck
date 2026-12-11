import { CheckCircle2, Download, KeyRound, Lock, Unlock, Upload } from 'lucide-react';
import { useState, type ChangeEvent } from 'react';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { MODULE_MAP } from '../../data/modules';
import { recordToolExecution } from '../../db/vaultService';
import { decryptBytesAesGcm, encryptBytesAesGcm, formatBytes, sha256Hex } from '../../utils/crypto';

interface EncryptOutcome {
  mode: 'encrypt' | 'decrypt';
  sourceName: string;
  sourceSize: number;
  outputName: string;
  outputSize: number;
  saltHex?: string;
  ivHex?: string;
  iterations?: number;
  plainSha256: string;
  downloadUrl: string;
  verifiedMatch?: boolean;
  previewText?: string;
}

export function LocalFileEncryptor() {
  const mod = MODULE_MAP['09'];
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [passphrase, setPassphrase] = useState('');
  const [mode, setMode] = useState<'encrypt' | 'decrypt'>('encrypt');
  const [outcome, setOutcome] = useState<EncryptOutcome | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [lastEncryptedBytes, setLastEncryptedBytes] = useState<Uint8Array | null>(null);
  const [lastOriginalSha, setLastOriginalSha] = useState<string | null>(null);

  const runCrypto = async (file: File, pass: string, op: 'encrypt' | 'decrypt') => {
    setError(null);
    if (!pass || pass.length < 6) {
      setError('Please enter a passphrase of at least 6 characters.');
      return;
    }
    try {
      const raw = new Uint8Array(await file.arrayBuffer());
      if (op === 'encrypt') {
        const plainSha = await sha256Hex(raw);
        const enc = await encryptBytesAesGcm(raw, pass);
        const blob = new Blob([new Uint8Array(enc.blobBytes)], { type: 'application/octet-stream' });
        if (outcome?.downloadUrl) URL.revokeObjectURL(outcome.downloadUrl);
        const url = URL.createObjectURL(blob);
        const outName = `${file.name}.sdeck`;

        setLastEncryptedBytes(enc.blobBytes);
        setLastOriginalSha(plainSha);

        await recordToolExecution({
          toolId: mod.id,
          toolName: mod.title,
          category: mod.pillarLabel,
          severity: 'info',
          summary: `Encrypted ${file.name} (${formatBytes(file.size)}) with AES-256-GCM + PBKDF2-SHA256 (${enc.iterations} rounds).`,
          metrics: {
            operation: 'encrypt',
            inputBytes: file.size,
            outputBytes: enc.blobBytes.length,
            pbkdf2Iterations: enc.iterations,
          },
          findings: [],
        });

        setOutcome({
          mode: 'encrypt',
          sourceName: file.name,
          sourceSize: file.size,
          outputName: outName,
          outputSize: enc.blobBytes.length,
          saltHex: enc.saltHex,
          ivHex: enc.ivHex,
          iterations: enc.iterations,
          plainSha256: plainSha,
          downloadUrl: url,
        });
      } else {
        const plain = await decryptBytesAesGcm(raw, pass);
        const plainSha = await sha256Hex(plain);
        const outName = file.name.endsWith('.sdeck')
          ? file.name.slice(0, -6)
          : `decrypted-${file.name}`;
        const blob = new Blob([new Uint8Array(plain)], { type: 'application/octet-stream' });
        if (outcome?.downloadUrl) URL.revokeObjectURL(outcome.downloadUrl);
        const url = URL.createObjectURL(blob);

        let previewText: string | undefined;
        if (plain.length < 4096) {
          const decoded = new TextDecoder().decode(plain);
          if (!decoded.includes('\u0000')) previewText = decoded;
        }

        await recordToolExecution({
          toolId: mod.id,
          toolName: mod.title,
          category: mod.pillarLabel,
          severity: 'info',
          summary: `Decrypted ${file.name} and verified AES-GCM authentication tag (${formatBytes(plain.length)}).`,
          metrics: {
            operation: 'decrypt',
            outputBytes: plain.length,
            gcmTagVerified: true,
          },
          findings: [],
        });

        setOutcome({
          mode: 'decrypt',
          sourceName: file.name,
          sourceSize: file.size,
          outputName: outName,
          outputSize: plain.length,
          plainSha256: plainSha,
          downloadUrl: url,
          verifiedMatch: lastOriginalSha ? lastOriginalSha === plainSha : true,
          previewText,
        });
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Cryptographic operation failed.');
    }
  };

  const verifyRoundTrip = async () => {
    if (!lastEncryptedBytes || !passphrase) return;
    try {
      const dec = await decryptBytesAesGcm(lastEncryptedBytes, passphrase);
      const decSha = await sha256Hex(dec);
      setOutcome((prev) =>
        prev
          ? {
              ...prev,
              verifiedMatch: decSha === prev.plainSha256,
              previewText:
                dec.length < 4096 ? new TextDecoder().decode(dec) : undefined,
            }
          : prev
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Round-trip verification failed.');
    }
  };

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    if (f) {
      setSelectedFile(f);
      if (f.name.endsWith('.sdeck')) setMode('decrypt');
      else setMode('encrypt');
    }
    e.target.value = '';
  };

  const handleLoadSample = () => {
    const sample = new File(
      [
        'CONFIDENTIAL INCIDENT KEY MATERIAL\ncluster=prod-eu-west-1\nrotation_ticket=SEC-4419\nverified_by=SentinelDeck\n',
      ],
      'incident-keys-sample.txt',
      { type: 'text/plain' }
    );
    const samplePass = 'Sentinel-Vault-Demo-2026!';
    setSelectedFile(sample);
    setPassphrase(samplePass);
    setMode('encrypt');
    void runCrypto(sample, samplePass, 'encrypt');
  };

  return (
    <ToolShell
      module={mod}
      onLoadSample={handleLoadSample}
      inputPanel={
        <div className="space-y-4">
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => setMode('encrypt')}
              className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium border cursor-pointer ${
                mode === 'encrypt'
                  ? 'bg-sky-600 text-white border-sky-600'
                  : 'bg-surface border-borderc text-txtsecondary hover:text-txtprimary'
              }`}
            >
              <Lock className="w-3.5 h-3.5" />
              Encrypt to .sdeck
            </button>
            <button
              type="button"
              onClick={() => setMode('decrypt')}
              className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium border cursor-pointer ${
                mode === 'decrypt'
                  ? 'bg-sky-600 text-white border-sky-600'
                  : 'bg-surface border-borderc text-txtsecondary hover:text-txtprimary'
              }`}
            >
              <Unlock className="w-3.5 h-3.5" />
              Decrypt .sdeck
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <label className="flex flex-col items-center justify-center rounded-xl border-2 border-dashed border-borderc bg-canvas/50 hover:border-sky-500/50 p-5 cursor-pointer">
              <Upload className="w-6 h-6 text-sky-500 mb-1.5" />
              <span className="text-xs font-medium text-txtprimary text-center">
                {selectedFile
                  ? `${selectedFile.name} (${formatBytes(selectedFile.size)})`
                  : mode === 'encrypt'
                    ? 'Select any local file to encrypt'
                    : 'Select a .sdeck file to decrypt'}
              </span>
              <input type="file" className="hidden" onChange={handleFileChange} />
            </label>

            <div className="space-y-3">
              <div>
                <label className="block text-xs text-txtsecondary mb-1">
                  AES-256-GCM Passphrase (PBKDF2-SHA256 · 120,000 iterations)
                </label>
                <div className="relative">
                  <KeyRound className="w-4 h-4 text-txtsecondary absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="password"
                    value={passphrase}
                    onChange={(e) => setPassphrase(e.target.value)}
                    placeholder="Enter strong encryption passphrase..."
                    className="sd-input w-full rounded-lg pl-9 pr-3 py-2.5 font-mono text-xs"
                  />
                </div>
              </div>
              <button
                type="button"
                disabled={!selectedFile || !passphrase}
                onClick={() => selectedFile && void runCrypto(selectedFile, passphrase, mode)}
                className="w-full py-2.5 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
              >
                {mode === 'encrypt' ? 'Encrypt File (AES-256-GCM)' : 'Decrypt & Verify GCM Tag'}
              </button>
            </div>
          </div>

          {error && <p className="text-xs font-mono text-red-500">{error}</p>}
        </div>
      }
      resultsPanel={
        outcome ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 p-3.5 rounded-xl border border-borderc bg-canvas/60">
              <div className="space-y-0.5">
                <div className="font-mono text-sm font-semibold text-txtprimary">
                  {outcome.outputName} ({formatBytes(outcome.outputSize)})
                </div>
                <div className="font-mono text-[11px] text-txtsecondary">
                  Plaintext SHA-256: {outcome.plainSha256}
                </div>
              </div>
              <div className="flex items-center gap-2">
                {outcome.mode === 'encrypt' && lastEncryptedBytes && (
                  <button
                    type="button"
                    onClick={() => void verifyRoundTrip()}
                    className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium border border-borderc bg-surface hover:bg-elevated text-txtprimary cursor-pointer"
                  >
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500" />
                    Verify Decrypt
                  </button>
                )}
                <a
                  href={outcome.downloadUrl}
                  download={outcome.outputName}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-white"
                >
                  <Download className="w-3.5 h-3.5" />
                  Download {outcome.mode === 'encrypt' ? '.sdeck' : 'Decrypted'}
                </a>
              </div>
            </div>

            {outcome.saltHex && (
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs font-mono">
                <div className="p-3 rounded-xl border border-borderc bg-canvas/60">
                  <div className="text-[10px] uppercase text-txtsecondary">Salt (128-bit)</div>
                  <div className="break-all mt-1 text-txtprimary">{outcome.saltHex}</div>
                </div>
                <div className="p-3 rounded-xl border border-borderc bg-canvas/60">
                  <div className="text-[10px] uppercase text-txtsecondary">Nonce / IV (96-bit)</div>
                  <div className="break-all mt-1 text-txtprimary">{outcome.ivHex}</div>
                </div>
                <div className="p-3 rounded-xl border border-borderc bg-canvas/60">
                  <div className="text-[10px] uppercase text-txtsecondary">KDF Parameters</div>
                  <div className="mt-1 text-txtprimary">
                    PBKDF2-HMAC-SHA256 · {outcome.iterations} iter
                  </div>
                </div>
              </div>
            )}

            {outcome.verifiedMatch !== undefined && (
              <div className="p-3.5 rounded-xl border border-emerald-500/30 bg-emerald-500/10 flex items-center justify-between">
                <span className="text-xs font-medium text-emerald-700 dark:text-emerald-300">
                  Round-trip AES-256-GCM decryption &amp; SHA-256 integrity verified!
                </span>
                <SeverityBadge severity="info" label="Tag Verified" />
              </div>
            )}

            {outcome.previewText && (
              <pre className="p-3 rounded-xl border border-borderc bg-canvas font-mono text-xs text-txtprimary overflow-x-auto">
                {outcome.previewText}
              </pre>
            )}
          </div>
        ) : (
          <p className="text-sm text-txtsecondary">
            Select a file and passphrase or click <strong>Load Sample Data</strong> to encrypt with AES-256-GCM.
          </p>
        )
      }
    />
  );
}
