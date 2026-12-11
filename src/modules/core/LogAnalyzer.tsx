import { Play, Upload } from 'lucide-react';
import { useState, type ChangeEvent } from 'react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { MODULE_MAP } from '../../data/modules';
import { SAMPLE_NGINX_SYSLOG } from '../../data/samples';
import type { ScanFinding, Severity } from '../../db/types';
import { recordToolExecution } from '../../db/vaultService';

interface ParsedLogLine {
  lineNo: number;
  ip: string;
  status: string;
  severity: Severity;
  summary: string;
  suspiciousReason?: string;
}

interface LogAnalysisState {
  totalLines: number;
  errorCount: number;
  suspiciousCount: number;
  statusBuckets: Array<{ bucket: string; count: number }>;
  topIps: Array<{ ip: string; count: number; errors: number }>;
  entries: ParsedLogLine[];
  iocHits: number;
}

const SUSPICIOUS_RE = /(\/\.\.\/|\/\.env|wp-login|sqlmap|hydra|nuclei|actuator\/env|authentication failure|error|timed out|config\.php)/i;
const IP_EXTRACT_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
const HTTP_STATUS_RE = /"\s+(\d{3})\s+/;

export function LogAnalyzer() {
  const mod = MODULE_MAP['03'];
  const [rawLog, setRawLog] = useState('');
  const [result, setResult] = useState<LogAnalysisState | null>(null);

  const runAnalysis = async (inputText: string) => {
    const lines = inputText
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    if (lines.length === 0) return;

    const bucketMap: Record<string, number> = {
      '2xx OK': 0,
      '3xx Redirect': 0,
      '4xx Client Err': 0,
      '5xx Server Err': 0,
      'Syslog/JSON': 0,
    };
    const ipStats = new Map<string, { count: number; errors: number }>();
    const entries: ParsedLogLine[] = [];
    const findings: ScanFinding[] = [];
    const timelineEntries: Array<{ severity: Severity; entity: string; summary: string }> = [];
    const extractedIps = new Set<string>();

    let errorCount = 0;
    let suspiciousCount = 0;

    lines.forEach((line, idx) => {
      let ip = line.match(IP_EXTRACT_RE)?.[0] ?? 'local-host';
      let status = 'LOG';
      let severity: Severity = 'info';
      let summary = line;

      if (line.startsWith('{')) {
        try {
          const obj = JSON.parse(line) as Record<string, unknown>;
          ip = String(obj.ip ?? obj.clientIp ?? obj.src ?? ip);
          status = String(obj.status ?? obj.level ?? 'JSON');
          summary = String(obj.message ?? obj.msg ?? obj.path ?? line);
        } catch {
          // Keep plain parsing
        }
      } else {
        const statusMatch = line.match(HTTP_STATUS_RE);
        if (statusMatch) {
          status = statusMatch[1];
        }
      }

      if (ip !== 'local-host') extractedIps.add(ip);

      const codeNum = Number(status);
      if (Number.isFinite(codeNum) && codeNum >= 200 && codeNum < 600) {
        if (codeNum < 300) bucketMap['2xx OK'] += 1;
        else if (codeNum < 400) bucketMap['3xx Redirect'] += 1;
        else if (codeNum < 500) {
          bucketMap['4xx Client Err'] += 1;
          severity = codeNum === 401 || codeNum === 403 ? 'medium' : 'low';
          errorCount += 1;
        } else {
          bucketMap['5xx Server Err'] += 1;
          severity = 'high';
          errorCount += 1;
        }
      } else {
        bucketMap['Syslog/JSON'] += 1;
        if (/error|fail|critical|denied|timeout/i.test(line)) {
          severity = 'high';
          errorCount += 1;
        }
      }

      const suspMatch = line.match(SUSPICIOUS_RE);
      let suspiciousReason: string | undefined;
      if (suspMatch) {
        suspiciousCount += 1;
        suspiciousReason = `Matched pattern: ${suspMatch[1]}`;
        severity = severity === 'info' ? 'medium' : severity === 'low' ? 'medium' : 'high';
        if (/sqlmap|hydra|\.\.\/|authentication failure/i.test(line)) {
          severity = 'high';
        }
        findings.push({
          id: `log-susp-${idx + 1}`,
          title: `Suspicious Log Event (Line ${idx + 1})`,
          severity,
          detail: line.slice(0, 180),
          indicator: ip !== 'local-host' ? ip : undefined,
          remediation: 'Block abusive IP or investigate target endpoint access.',
        });
        timelineEntries.push({
          severity,
          entity: ip,
          summary: `Log Analyzer flagged ${suspMatch[1]} from ${ip}`,
        });
      }

      const cur = ipStats.get(ip) ?? { count: 0, errors: 0 };
      cur.count += 1;
      if (severity !== 'info' && severity !== 'low') cur.errors += 1;
      ipStats.set(ip, cur);

      entries.push({
        lineNo: idx + 1,
        ip,
        status,
        severity,
        summary,
        suspiciousReason,
      });
    });

    const topIps = Array.from(ipStats.entries())
      .map(([ip, v]) => ({ ip, ...v }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 8);

    const statusBuckets = Object.entries(bucketMap).map(([bucket, count]) => ({ bucket, count }));

    const runSeverity: Severity =
      findings.some((f) => f.severity === 'critical')
        ? 'critical'
        : findings.some((f) => f.severity === 'high')
          ? 'high'
          : suspiciousCount > 0
            ? 'medium'
            : 'info';

    const execRes = await recordToolExecution({
      toolId: mod.id,
      toolName: mod.title,
      category: mod.pillarLabel,
      severity: runSeverity,
      summary: `Parsed ${lines.length} log entries: ${errorCount} error/4xx-5xx events, ${suspiciousCount} suspicious probe signatures.`,
      metrics: {
        totalLines: lines.length,
        errorCount,
        suspiciousCount,
        uniqueIps: ipStats.size,
      },
      findings,
      extractedIndicators: Array.from(extractedIps),
      timelineEntries,
    });

    setResult({
      totalLines: lines.length,
      errorCount,
      suspiciousCount,
      statusBuckets,
      topIps,
      entries,
      iocHits: execRes.iocMatches.length,
    });
  };

  const handleUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const txt = await file.text();
    setRawLog(txt);
    await runAnalysis(txt);
    e.target.value = '';
  };

  const handleLoadSample = () => {
    setRawLog(SAMPLE_NGINX_SYSLOG);
    void runAnalysis(SAMPLE_NGINX_SYSLOG);
  };

  return (
    <ToolShell
      module={mod}
      onLoadSample={handleLoadSample}
      inputPanel={
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs text-txtsecondary">
              Paste Apache, Nginx, Syslog, or JSON lines logs (or upload a `.log` / `.txt` file).
            </span>
            <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-borderc bg-surface hover:bg-elevated text-txtprimary cursor-pointer">
              <Upload className="w-3.5 h-3.5" />
              Upload Log File
              <input type="file" accept=".log,.txt,.json" className="hidden" onChange={(e) => void handleUpload(e)} />
            </label>
          </div>
          <textarea
            rows={7}
            value={rawLog}
            onChange={(e) => setRawLog(e.target.value)}
            placeholder="Paste raw log lines here..."
            className="sd-input w-full rounded-xl p-3 font-mono text-xs leading-relaxed"
          />
          <div className="flex justify-end">
            <button
              type="button"
              disabled={!rawLog.trim()}
              onClick={() => void runAnalysis(rawLog)}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5" />
              Analyze Logs
            </button>
          </div>
        </div>
      }
      resultsPanel={
        result ? (
          <div className="space-y-6">
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
              <div className="p-4 rounded-xl border border-borderc bg-canvas/60">
                <div className="text-xs text-txtsecondary">Lines Parsed</div>
                <div className="mt-1 font-mono text-xl font-semibold text-txtprimary">
                  {result.totalLines}
                </div>
              </div>
              <div className="p-4 rounded-xl border border-borderc bg-canvas/60">
                <div className="text-xs text-txtsecondary">Errors / 4xx-5xx</div>
                <div className="mt-1 font-mono text-xl font-semibold text-orange-600 dark:text-orange-400">
                  {result.errorCount}
                </div>
              </div>
              <div className="p-4 rounded-xl border border-borderc bg-canvas/60">
                <div className="text-xs text-txtsecondary">Suspicious Probes</div>
                <div className="mt-1 font-mono text-xl font-semibold text-red-600 dark:text-red-400">
                  {result.suspiciousCount}
                </div>
              </div>
              <div className="p-4 rounded-xl border border-borderc bg-canvas/60">
                <div className="text-xs text-txtsecondary">IOC Feed Matches</div>
                <div className="mt-1 font-mono text-xl font-semibold text-sky-600 dark:text-sky-400">
                  {result.iocHits}
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="p-4 rounded-xl border border-borderc bg-canvas/60 space-y-2">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-txtsecondary">
                  Status &amp; Event Distribution
                </h4>
                <div className="h-56 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={result.statusBuckets}>
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.2)" />
                      <XAxis dataKey="bucket" tick={{ fontSize: 11, fill: '#94a3b8' }} />
                      <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: '#94a3b8' }} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#0f172a',
                          border: '1px solid #1e293b',
                          borderRadius: '0.5rem',
                          color: '#f8fafc',
                          fontSize: '12px',
                        }}
                      />
                      <Bar dataKey="count" fill="#0ea5e9" radius={[6, 6, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="p-4 rounded-xl border border-borderc bg-canvas/60 space-y-2">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-txtsecondary">
                  Top Source IPs
                </h4>
                <div className="overflow-x-auto">
                  <table className="w-full text-xs text-left">
                    <thead className="font-mono text-[10px] uppercase text-txtsecondary border-b border-borderc">
                      <tr>
                        <th className="py-2">IP Address</th>
                        <th className="py-2">Events</th>
                        <th className="py-2">Flagged</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-borderc">
                      {result.topIps.map((row) => (
                        <tr key={row.ip}>
                          <td className="py-2 font-mono text-txtprimary">{row.ip}</td>
                          <td className="py-2 font-mono">{row.count}</td>
                          <td className="py-2 font-mono text-orange-500">{row.errors}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>

            <div className="overflow-x-auto rounded-xl border border-borderc max-h-72">
              <table className="w-full text-left text-xs">
                <thead className="bg-elevated/70 font-mono text-[10px] uppercase text-txtsecondary sticky top-0">
                  <tr>
                    <th className="px-3 py-2">#</th>
                    <th className="px-3 py-2">Source IP</th>
                    <th className="px-3 py-2">Status</th>
                    <th className="px-3 py-2">Severity</th>
                    <th className="px-3 py-2">Line / Reason</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-borderc">
                  {result.entries.map((e) => (
                    <tr key={e.lineNo} className="hover:bg-elevated/40">
                      <td className="px-3 py-2 font-mono text-txtsecondary">{e.lineNo}</td>
                      <td className="px-3 py-2 font-mono text-txtprimary whitespace-nowrap">{e.ip}</td>
                      <td className="px-3 py-2 font-mono">{e.status}</td>
                      <td className="px-3 py-2">
                        <SeverityBadge severity={e.severity} />
                      </td>
                      <td className="px-3 py-2 font-mono text-[11px] text-txtsecondary">
                        {e.suspiciousReason && (
                          <span className="text-red-500 font-semibold mr-2">[{e.suspiciousReason}]</span>
                        )}
                        {e.summary}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        ) : (
          <p className="text-sm text-txtsecondary">
            Paste logs or click <strong>Load Sample Data</strong> to parse traffic, plot status spikes, and push suspicious events to the Incident Timeline.
          </p>
        )
      }
    />
  );
}
