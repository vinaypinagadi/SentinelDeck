import { KeySquare, Upload } from 'lucide-react';
import { useState, type ChangeEvent } from 'react';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { MODULE_MAP } from '../../data/modules';
import { SAMPLE_SECRET_CODE } from '../../data/samples';
import type { ScanFinding, Severity } from '../../db/types';
import { recordToolExecution } from '../../db/vaultService';
import { shannonEntropyPerChar } from '../../utils/crypto';

interface SecretHit {
  line: number;
  rule: string;
  severity: Severity;
  redactedPreview: string;
  entropy: number;
}

const SECRET_RULES: Array<{ name: string; regex: RegExp; severity: Severity }> = [
  { name: 'AWS Access Key ID', regex: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, severity: 'critical' },
  { name: 'GitHub Personal Access Token', regex: /\bgh[pousr]_[A-Za-z0-9_]{24,}\b/g, severity: 'critical' },
  { name: 'Stripe Live Secret Key', regex: /\b[sr]k_live_[0-9a-zA-Z]{20,}\b/g, severity: 'critical' },
  { name: 'Google / Gemini API Key', regex: /\bAIza[0-9A-Za-z_-]{20,}\b/g, severity: 'high' },
  { name: 'Slack Bot / App Token', regex: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/g, severity: 'high' },
  { name: 'Private Key PEM Block', regex: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g, severity: 'critical' },
  { name: 'JSON Web Token (JWT)', regex: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, severity: 'high' },
];

function redactSecret(val: string): string {
  if (val.length <= 8) return '********';
  return `${val.slice(0, 6)}...${val.slice(-4)}`;
}

export function SecretScanner() {
  const mod = MODULE_MAP['23'];
  const [sourceCode, setSourceCode] = useState('');
  const [hits, setHits] = useState<SecretHit[] | null>(null);

  const scanText = async (code: string, label = 'Pasted Snippet') => {
    const lines = code.split(/\r?\n/);
    const found: SecretHit[] = [];

    lines.forEach((lineText, idx) => {
      const lineNo = idx + 1;
      let matchedOnLine = false;

      for (const rule of SECRET_RULES) {
        const re = new RegExp(rule.regex.source, rule.regex.flags);
        const matches = lineText.match(re);
        if (matches) {
          for (const m of matches) {
            matchedOnLine = true;
            found.push({
              line: lineNo,
              rule: rule.name,
              severity: rule.severity,
              redactedPreview: redactSecret(m),
              entropy: Number(shannonEntropyPerChar(m).toFixed(2)),
            });
          }
        }
      }

      // High-entropy quoted literal fallback (catches AWS secret keys / custom tokens)
      if (!matchedOnLine) {
        const literals = lineText.matchAll(/["'`]([A-Za-z0-9+/=_-]{24,})["'`]/g);
        for (const lit of literals) {
          const val = lit[1];
          const ent = shannonEntropyPerChar(val);
          if (ent >= 4.1) {
            found.push({
              line: lineNo,
              rule: 'High-Entropy Secret Literal',
              severity: 'high',
              redactedPreview: redactSecret(val),
              entropy: Number(ent.toFixed(2)),
            });
          }
        }
      }
    });

    setHits(found);

    const findings: ScanFinding[] = found.map((h, i) => ({
      id: `sec-${i}-L${h.line}`,
      title: `${h.rule} Exposed at Line ${h.line}`,
      severity: h.severity,
      detail: `Detected ${h.rule} (${h.redactedPreview}, entropy ${h.entropy} bits/ch) in ${label}.`,
      remediation: 'Revoke credential immediately and move secret to environment/vault injection.',
    }));

    const topSev: Severity = found.some((f) => f.severity === 'critical')
      ? 'critical'
      : found.some((f) => f.severity === 'high')
        ? 'high'
        : 'info';

    await recordToolExecution({
      toolId: mod.id,
      toolName: mod.title,
      category: mod.pillarLabel,
      severity: topSev,
      summary: `Scanned ${lines.length} line(s) of ${label}: found ${found.length} potential hardcoded secret(s).`,
      metrics: {
        linesScanned: lines.length,
        secretsDetected: found.length,
        criticalSecrets: found.filter((f) => f.severity === 'critical').length,
      },
      findings,
    });
  };

  const handleUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    if (!f) return;
    const text = await f.text();
    setSourceCode(text);
    await scanText(text, f.name);
    e.target.value = '';
  };

  return (
    <ToolShell
      module={mod}
      onLoadSample={() => {
        setSourceCode(SAMPLE_SECRET_CODE);
        void scanText(SAMPLE_SECRET_CODE, 'deployConfig.ts (Sample)');
      }}
      inputPanel={
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs text-txtsecondary">
              Regex + Shannon entropy secret scanner (AWS, GCP/Gemini, GitHub, Stripe, JWT, Slack, Private Keys).
            </span>
            <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-borderc bg-surface hover:bg-elevated text-txtprimary cursor-pointer">
              <Upload className="w-3.5 h-3.5" />
              Upload Source / .env File
              <input type="file" className="hidden" onChange={(e) => void handleUpload(e)} />
            </label>
          </div>
          <textarea
            rows={7}
            value={sourceCode}
            onChange={(e) => setSourceCode(e.target.value)}
            placeholder="Paste source code, .env, or YAML config to scan for leaked secrets..."
            className="sd-input w-full rounded-xl p-3 font-mono text-xs"
          />
          <div className="flex justify-end">
            <button
              type="button"
              disabled={!sourceCode.trim()}
              onClick={() => void scanText(sourceCode)}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
            >
              <KeySquare className="w-3.5 h-3.5" />
              Scan for Leaked Secrets
            </button>
          </div>
        </div>
      }
      resultsPanel={
        hits ? (
          hits.length > 0 ? (
            <div className="overflow-x-auto rounded-xl border border-borderc">
              <table className="w-full text-left text-xs">
                <thead className="bg-elevated/70 font-mono text-[10px] uppercase text-txtsecondary">
                  <tr>
                    <th className="px-3 py-2">Line</th>
                    <th className="px-3 py-2">Signature / Rule</th>
                    <th className="px-3 py-2">Severity</th>
                    <th className="px-3 py-2">Redacted Preview</th>
                    <th className="px-3 py-2">Entropy</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-borderc">
                  {hits.map((h, i) => (
                    <tr key={`${i}-${h.line}-${h.rule}`}>
                      <td className="px-3 py-2 font-mono text-txtsecondary">L{h.line}</td>
                      <td className="px-3 py-2 font-medium text-txtprimary">{h.rule}</td>
                      <td className="px-3 py-2">
                        <SeverityBadge severity={h.severity} />
                      </td>
                      <td className="px-3 py-2 font-mono text-red-600 dark:text-red-400">
                        {h.redactedPreview}
                      </td>
                      <td className="px-3 py-2 font-mono text-txtsecondary">{h.entropy} bits/ch</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="p-4 rounded-xl border border-emerald-500/30 bg-emerald-500/10 text-xs text-emerald-700 dark:text-emerald-300 font-medium">
              Clean scan: no hardcoded API keys, private keys, or high-entropy secret literals detected.
            </div>
          )
        ) : (
          <p className="text-sm text-txtsecondary">
            Paste code or click <strong>Load Sample Data</strong> to test regex + entropy secret detection.
          </p>
        )
      }
    />
  );
}
