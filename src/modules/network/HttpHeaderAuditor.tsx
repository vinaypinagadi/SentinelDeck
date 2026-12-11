import { Cpu, ShieldAlert } from 'lucide-react';
import { useState } from 'react';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { useAgent } from '../../context/AgentContext';
import { MODULE_MAP } from '../../data/modules';
import { SAMPLE_CURL_HEADERS } from '../../data/samples';
import type { ScanFinding, Severity } from '../../db/types';
import { recordToolExecution } from '../../db/vaultService';

interface HeaderCheck {
  header: string;
  present: boolean;
  value: string;
  severity: Severity;
  recommendation: string;
}

interface HeaderAuditResult {
  target: string;
  grade: string;
  score: number;
  checks: HeaderCheck[];
  leaks: string[];
}

const REQUIRED_HEADERS: Array<{
  key: string;
  label: string;
  weight: number;
  missingSeverity: Severity;
  snippet: string;
}> = [
  {
    key: 'content-security-policy',
    label: 'Content-Security-Policy',
    weight: 25,
    missingSeverity: 'high',
    snippet: "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; object-src 'none';",
  },
  {
    key: 'strict-transport-security',
    label: 'Strict-Transport-Security',
    weight: 20,
    missingSeverity: 'high',
    snippet: 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload',
  },
  {
    key: 'x-frame-options',
    label: 'X-Frame-Options',
    weight: 15,
    missingSeverity: 'medium',
    snippet: 'X-Frame-Options: DENY',
  },
  {
    key: 'x-content-type-options',
    label: 'X-Content-Type-Options',
    weight: 15,
    missingSeverity: 'medium',
    snippet: 'X-Content-Type-Options: nosniff',
  },
  {
    key: 'referrer-policy',
    label: 'Referrer-Policy',
    weight: 12,
    missingSeverity: 'low',
    snippet: 'Referrer-Policy: strict-origin-when-cross-origin',
  },
  {
    key: 'permissions-policy',
    label: 'Permissions-Policy',
    weight: 13,
    missingSeverity: 'low',
    snippet: 'Permissions-Policy: camera=(), microphone=(), geolocation=()',
  },
];

function evaluateHeadersMap(target: string, headerMap: Record<string, string>): HeaderAuditResult {
  const normalized: Record<string, string> = {};
  for (const [k, v] of Object.entries(headerMap)) {
    normalized[k.toLowerCase()] = v;
  }

  let score = 0;
  const checks: HeaderCheck[] = REQUIRED_HEADERS.map((req) => {
    const val = normalized[req.key];
    const present = Boolean(val);
    if (present) score += req.weight;
    return {
      header: req.label,
      present,
      value: val || 'Missing',
      severity: present ? 'info' : req.missingSeverity,
      recommendation: req.snippet,
    };
  });

  const leaks: string[] = [];
  if (normalized['x-powered-by']) {
    leaks.push(`X-Powered-By exposes framework (${normalized['x-powered-by']})`);
    score = Math.max(0, score - 8);
  }
  if (normalized['server'] && /\d/.test(normalized['server'])) {
    leaks.push(`Server banner leaks version (${normalized['server']})`);
    score = Math.max(0, score - 5);
  }
  if (normalized['access-control-allow-origin'] === '*') {
    leaks.push('Wildcard CORS (Access-Control-Allow-Origin: *) enabled');
    score = Math.max(0, score - 10);
  }

  const grade =
    score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 55 ? 'C' : score >= 35 ? 'D' : 'F';

  return { target, grade, score, checks, leaks };
}

function parseRawCurlHeaders(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of raw.split(/\r?\n/)) {
    const idx = line.indexOf(':');
    if (idx > 0) {
      const k = line.slice(0, idx).trim().toLowerCase();
      const v = line.slice(idx + 1).trim();
      out[k] = v;
    }
  }
  return out;
}

export function HttpHeaderAuditor() {
  const mod = MODULE_MAP['14'];
  const { online, requestAgent } = useAgent();
  const [urlInput, setUrlInput] = useState('https://example.com');
  const [rawHeaders, setRawHeaders] = useState('');
  const [audit, setAudit] = useState<HeaderAuditResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const persistAudit = async (res: HeaderAuditResult) => {
    const findings: ScanFinding[] = res.checks
      .filter((c) => !c.present)
      .map((c) => ({
        id: `hdr-miss-${c.header}`,
        title: `Missing Security Header: ${c.header}`,
        severity: c.severity,
        detail: `${res.target} omitted ${c.header} (Grade ${res.grade}, ${res.score}/100).`,
        remediation: c.recommendation,
      }));
    for (const leak of res.leaks) {
      findings.push({
        id: `hdr-leak-${leak.slice(0, 12)}`,
        title: `HTTP Response Header Weakness`,
        severity: 'medium',
        detail: leak,
      });
    }

    const sev: Severity =
      res.grade === 'F' || res.grade === 'D' ? 'high' : res.grade === 'C' ? 'medium' : 'info';

    await recordToolExecution({
      toolId: mod.id,
      toolName: mod.title,
      category: mod.pillarLabel,
      severity: sev,
      summary: `Audited HTTP headers for ${res.target}: Grade ${res.grade} (${res.score}/100), ${findings.length} finding(s).`,
      metrics: {
        target: res.target,
        grade: res.grade,
        score: res.score,
        missingHeaders: res.checks.filter((c) => !c.present).length,
      },
      findings,
    });
  };

  const runLiveAgent = async () => {
    setBusy(true);
    setError(null);
    try {
      const data = await requestAgent<{ url: string; headers: Record<string, string> }>(
        `/api/headers?url=${encodeURIComponent(urlInput.trim())}`
      );
      const res = evaluateHeadersMap(data.url, data.headers);
      setAudit(res);
      await persistAudit(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Header probe failed.');
    } finally {
      setBusy(false);
    }
  };

  const runOffline = async (text: string, targetLabel = 'Pasted curl -I Headers') => {
    setError(null);
    const map = parseRawCurlHeaders(text);
    if (Object.keys(map).length === 0) {
      setError('No valid HTTP header lines (Key: Value) found.');
      return;
    }
    const res = evaluateHeadersMap(targetLabel, map);
    setAudit(res);
    await persistAudit(res);
  };

  return (
    <ToolShell
      module={mod}
      onLoadSample={() => {
        setRawHeaders(SAMPLE_CURL_HEADERS);
        void runOffline(SAMPLE_CURL_HEADERS, 'https://api.example.com (Sample)');
      }}
      inputPanel={
        <div className="space-y-4">
          {online && (
            <div className="p-3.5 rounded-xl border border-sky-500/30 bg-sky-500/5 flex flex-col sm:flex-row gap-2.5">
              <input
                type="url"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder="https://target.example"
                className="sd-input flex-1 rounded-lg px-3 py-2 font-mono text-xs"
              />
              <button
                type="button"
                disabled={busy || !urlInput.trim()}
                onClick={() => void runLiveAgent()}
                className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
              >
                <Cpu className="w-3.5 h-3.5" />
                {busy ? 'Auditing...' : 'Fetch & Audit via Agent'}
              </button>
            </div>
          )}

          <div className="space-y-2">
            <label className="text-xs text-txtsecondary block">
              Paste raw <code className="font-mono">curl -I https://target.com</code> headers (Offline Mode):
            </label>
            <textarea
              rows={6}
              value={rawHeaders}
              onChange={(e) => setRawHeaders(e.target.value)}
              placeholder="HTTP/2 200&#10;content-security-policy: ..."
              className="sd-input w-full rounded-xl p-3 font-mono text-xs"
            />
            <div className="flex justify-end">
              <button
                type="button"
                disabled={!rawHeaders.trim()}
                onClick={() => void runOffline(rawHeaders)}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
              >
                <ShieldAlert className="w-3.5 h-3.5" />
                Grade Security Headers
              </button>
            </div>
          </div>
          {error && <p className="text-xs font-mono text-red-500">{error}</p>}
        </div>
      }
      resultsPanel={
        audit ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-4 p-4 rounded-xl border border-borderc bg-canvas/60">
              <div>
                <div className="text-xs text-txtsecondary">Target Audited</div>
                <div className="font-mono text-sm font-semibold text-txtprimary">{audit.target}</div>
              </div>
              <div className="flex items-center gap-4">
                <div className="text-right">
                  <div className="text-xs text-txtsecondary">Security Score</div>
                  <div className="font-mono text-lg font-semibold text-txtprimary">{audit.score}/100</div>
                </div>
                <div
                  className={`w-12 h-12 rounded-xl flex items-center justify-center font-mono text-xl font-bold border ${
                    audit.grade === 'A' || audit.grade === 'B'
                      ? 'bg-emerald-500/15 text-emerald-500 border-emerald-500/30'
                      : audit.grade === 'C'
                        ? 'bg-amber-500/15 text-amber-500 border-amber-500/30'
                        : 'bg-red-500/15 text-red-500 border-red-500/30'
                  }`}
                >
                  {audit.grade}
                </div>
              </div>
            </div>

            {audit.leaks.length > 0 && (
              <div className="p-3.5 rounded-xl border border-amber-500/30 bg-amber-500/10 space-y-1">
                <div className="text-xs font-semibold text-amber-700 dark:text-amber-300">
                  Exposure &amp; CORS Warnings
                </div>
                <ul className="list-disc pl-4 text-xs text-txtprimary space-y-0.5">
                  {audit.leaks.map((l) => (
                    <li key={l}>{l}</li>
                  ))}
                </ul>
              </div>
            )}

            <div className="overflow-x-auto rounded-xl border border-borderc">
              <table className="w-full text-left text-xs">
                <thead className="bg-elevated/70 font-mono text-[10px] uppercase text-txtsecondary">
                  <tr>
                    <th className="px-3 py-2">Header</th>
                    <th className="px-3 py-2">Status</th>
                    <th className="px-3 py-2">Observed / Recommended Fix</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-borderc">
                  {audit.checks.map((c) => (
                    <tr key={c.header}>
                      <td className="px-3 py-2.5 font-mono font-medium text-txtprimary whitespace-nowrap">
                        {c.header}
                      </td>
                      <td className="px-3 py-2.5">
                        <SeverityBadge severity={c.severity} label={c.present ? 'Present' : 'Missing'} />
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-txtsecondary break-all">
                        {c.present ? (
                          <span className="text-txtprimary">{c.value}</span>
                        ) : (
                          <span className="text-sky-600 dark:text-sky-400">Add: {c.recommendation}</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        ) : (
          <p className="text-sm text-txtsecondary">
            Probe a URL via Python Agent or click <strong>Load Sample Data</strong> to grade HTTP security headers.
          </p>
        )
      }
    />
  );
}
