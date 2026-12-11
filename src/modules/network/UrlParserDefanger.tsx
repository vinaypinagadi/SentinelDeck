import { AlertTriangle, Check, Copy, Link2, ShieldOff, Shield } from 'lucide-react';
import { useState } from 'react';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { MODULE_MAP } from '../../data/modules';
import { SAMPLE_URL } from '../../data/samples';
import type { ScanFinding } from '../../db/types';
import { recordToolExecution } from '../../db/vaultService';

interface ParsedUrlInfo {
  original: string;
  defanged: string;
  refanged: string;
  scheme: string;
  credentials: string;
  subdomain: string;
  registrableDomain: string;
  hostname: string;
  port: string;
  pathSegments: string[];
  queryParams: Array<{ key: string; value: string }>;
  fragment: string;
  warnings: string[];
}

export function defangString(input: string): string {
  return input
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/https:\/\//gi, 'hxxps[://]')
    .replace(/http:\/\//gi, 'hxxp[://]')
    .replace(/\./g, '[.]');
}

export function refangString(input: string): string {
  return input
    .replace(/hxxps\[?:\/\/\]?/gi, 'https://')
    .replace(/hxxp\[?:\/\/\]?/gi, 'http://')
    .replace(/\[\.\]/g, '.');
}

export function UrlParserDefanger() {
  const mod = MODULE_MAP['15'];
  const [rawUrl, setRawUrl] = useState('');
  const [parsed, setParsed] = useState<ParsedUrlInfo | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const inspectUrl = async (input: string) => {
    setError(null);
    const cleaned = refangString(input.trim());
    if (!cleaned) return;
    try {
      const normalized = /^[a-z]+:\/\//i.test(cleaned) ? cleaned : `https://${cleaned}`;
      const u = new URL(normalized);
      const hostParts = u.hostname.split('.').filter(Boolean);
      const registrableDomain =
        hostParts.length >= 2 ? hostParts.slice(-2).join('.') : u.hostname;
      const subdomain =
        hostParts.length > 2 ? hostParts.slice(0, -2).join('.') : '(none)';
      const pathSegments = u.pathname.split('/').filter(Boolean);
      const queryParams: Array<{ key: string; value: string }> = [];
      u.searchParams.forEach((value, key) => queryParams.push({ key, value }));

      const warnings: string[] = [];
      if (u.username || u.password) {
        warnings.push('Embedded credentials in URL authority (user:pass@) — common phishing obfuscation.');
      }
      if (u.hostname.includes('xn--')) {
        warnings.push(`Punycode / IDN label detected (${u.hostname}) — inspect for homograph spoofing.`);
      }
      if (u.protocol === 'http:') {
        warnings.push('Cleartext HTTP scheme (no TLS transport encryption).');
      }
      if (queryParams.some((q) => /redirect|next|url|target|return/i.test(q.key))) {
        warnings.push('Contains open-redirect style query parameter (inspect target URL).');
      }

      const defanged = defangString(u.href);
      const findings: ScanFinding[] = warnings.map((w, idx) => ({
        id: `url-warn-${idx}`,
        title: `URL Risk Signal on ${u.hostname}`,
        severity: u.hostname.includes('xn--') || u.username ? 'high' : 'medium',
        detail: w,
        indicator: u.href,
      }));

      const nestedUrls = queryParams
        .map((q) => q.value)
        .filter((v) => /^https?:\/\//i.test(v));

      await recordToolExecution({
        toolId: mod.id,
        toolName: mod.title,
        category: mod.pillarLabel,
        severity: findings.some((f) => f.severity === 'high')
          ? 'high'
          : findings.length > 0
            ? 'medium'
            : 'info',
        summary: `Parsed URL ${u.hostname} (${queryParams.length} query params, ${warnings.length} risk signals).`,
        metrics: {
          hostname: u.hostname,
          queryCount: queryParams.length,
          warnings: warnings.length,
        },
        findings,
        extractedIndicators: [u.href, u.hostname, ...nestedUrls],
      });

      setParsed({
        original: u.href,
        defanged,
        refanged: refangString(defanged),
        scheme: u.protocol.replace(':', ''),
        credentials: u.username ? `${u.username}:${u.password ? '***' : ''}` : '(none)',
        subdomain,
        registrableDomain,
        hostname: u.hostname,
        port: u.port || (u.protocol === 'https:' ? '443 (default)' : '80 (default)'),
        pathSegments,
        queryParams,
        fragment: u.hash || '(none)',
        warnings,
      });
    } catch {
      setError('Invalid URL syntax. Provide a valid URL or defanged link.');
    }
  };

  const copyDefanged = async () => {
    if (!parsed) return;
    await navigator.clipboard.writeText(parsed.defanged).catch(() => {});
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1400);
  };

  return (
    <ToolShell
      module={mod}
      onLoadSample={() => {
        setRawUrl(SAMPLE_URL);
        void inspectUrl(SAMPLE_URL);
      }}
      inputPanel={
        <div className="space-y-3">
          <div className="flex flex-col sm:flex-row gap-2.5">
            <input
              type="text"
              value={rawUrl}
              onChange={(e) => setRawUrl(e.target.value)}
              placeholder="Paste raw or defanged URL (e.g. hxxps://example[.]com/login?next=...)..."
              className="sd-input flex-1 rounded-xl px-3.5 py-2.5 font-mono text-xs"
            />
            <button
              type="button"
              disabled={!rawUrl.trim()}
              onClick={() => void inspectUrl(rawUrl)}
              className="inline-flex items-center justify-center gap-1.5 px-4 py-2.5 rounded-xl text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
            >
              <Link2 className="w-3.5 h-3.5" />
              Parse &amp; Defang
            </button>
          </div>
          {rawUrl.trim() && (
            <div className="flex flex-wrap gap-2 text-xs">
              <button
                type="button"
                onClick={() => setRawUrl((prev) => defangString(prev))}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-borderc bg-surface hover:bg-elevated text-txtsecondary cursor-pointer"
              >
                <ShieldOff className="w-3 h-3" />
                Defang Input
              </button>
              <button
                type="button"
                onClick={() => setRawUrl((prev) => refangString(prev))}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-borderc bg-surface hover:bg-elevated text-txtsecondary cursor-pointer"
              >
                <Shield className="w-3 h-3" />
                Refang Input
              </button>
            </div>
          )}
          {error && <p className="text-xs font-mono text-red-500">{error}</p>}
        </div>
      }
      resultsPanel={
        parsed ? (
          <div className="space-y-4">
            <div className="p-4 rounded-xl border border-borderc bg-canvas/60 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="min-w-0">
                <div className="text-[11px] font-mono uppercase text-txtsecondary">
                  Safe Defanged Indicator
                </div>
                <code className="font-mono text-xs text-sky-600 dark:text-sky-400 break-all">
                  {parsed.defanged}
                </code>
              </div>
              <button
                type="button"
                onClick={() => void copyDefanged()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-borderc bg-surface hover:bg-elevated text-txtprimary shrink-0 cursor-pointer"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
                {copied ? 'Copied' : 'Copy Defanged'}
              </button>
            </div>

            {parsed.warnings.length > 0 && (
              <div className="p-3.5 rounded-xl border border-amber-500/30 bg-amber-500/10 space-y-1.5">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-amber-700 dark:text-amber-300">
                  <AlertTriangle className="w-4 h-4" />
                  URL Security Warnings
                </div>
                <ul className="list-disc pl-5 text-xs text-txtprimary space-y-0.5">
                  {parsed.warnings.map((w) => (
                    <li key={w}>{w}</li>
                  ))}
                </ul>
              </div>
            )}

            <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
              {[
                ['Scheme', parsed.scheme],
                ['Subdomain', parsed.subdomain],
                ['Registrable Domain', parsed.registrableDomain],
                ['Port', parsed.port],
                ['Credentials', parsed.credentials],
                ['Path Segments', parsed.pathSegments.join(' / ') || '/'],
                ['Fragment', parsed.fragment],
                ['Host', parsed.hostname],
              ].map(([k, v]) => (
                <div key={k} className="p-3 rounded-xl border border-borderc bg-canvas/60">
                  <div className="text-[10px] uppercase font-mono text-txtsecondary">{k}</div>
                  <div className="mt-1 font-mono text-txtprimary break-all">{v}</div>
                </div>
              ))}
            </div>

            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-txtsecondary">
                  Decoded Query Parameters ({parsed.queryParams.length})
                </h4>
                <SeverityBadge
                  severity={parsed.warnings.length > 0 ? 'high' : 'info'}
                  label={parsed.warnings.length > 0 ? `${parsed.warnings.length} Warnings` : 'Clean Structure'}
                />
              </div>
              {parsed.queryParams.length > 0 ? (
                <div className="overflow-x-auto rounded-xl border border-borderc">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-elevated/70 font-mono text-[10px] uppercase text-txtsecondary">
                      <tr>
                        <th className="px-3 py-2">Key</th>
                        <th className="px-3 py-2">Decoded Value</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-borderc">
                      {parsed.queryParams.map((qp, i) => (
                        <tr key={`${i}-${qp.key}`}>
                          <td className="px-3 py-2 font-mono font-medium text-txtprimary">{qp.key}</td>
                          <td className="px-3 py-2 font-mono text-txtsecondary break-all">{qp.value}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="text-xs text-txtsecondary">No query string parameters present.</p>
              )}
            </div>
          </div>
        ) : (
          <p className="text-sm text-txtsecondary">
            Paste any suspicious URL or click <strong>Load Sample Data</strong> to inspect punycode, redirect targets, and defanged indicators.
          </p>
        )
      }
    />
  );
}
