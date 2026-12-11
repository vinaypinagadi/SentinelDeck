import { ShieldAlert, Upload } from 'lucide-react';
import { useState, type ChangeEvent } from 'react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { MODULE_MAP } from '../../data/modules';
import { SAMPLE_AUTH_LOGS } from '../../data/samples';
import type { ScanFinding, Severity } from '../../db/types';
import { recordToolExecution } from '../../db/vaultService';

interface AttackerBurst {
  ip: string;
  failures: number;
  usernames: string[];
  firstSeen: string;
  lastSeen: string;
  spanSeconds: number;
  severity: Severity;
  burstDetected: boolean;
}

function parseTimestampToSeconds(line: string): { label: string; sec: number } {
  const iso = line.match(/\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}/);
  if (iso) {
    const ms = Date.parse(iso[0]);
    return { label: iso[0], sec: Number.isFinite(ms) ? ms / 1000 : 0 };
  }
  const syslog = line.match(/^[A-Z][a-z]{2}\s+\d+\s+(\d{2}):(\d{2}):(\d{2})/);
  if (syslog) {
    const sec = Number(syslog[1]) * 3600 + Number(syslog[2]) * 60 + Number(syslog[3]);
    return { label: syslog[0], sec };
  }
  return { label: 'N/A', sec: 0 };
}

export function FailedLoginDetector() {
  const mod = MODULE_MAP['04'];
  const [rawLogs, setRawLogs] = useState('');
  const [threshold, setThreshold] = useState(4);
  const [windowMins, setWindowMins] = useState(5);
  const [bursts, setBursts] = useState<AttackerBurst[] | null>(null);
  const [totals, setTotals] = useState({ failed: 0, accepted: 0, flaggedIps: 0 });

  const analyzeAuth = async (text: string) => {
    const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    if (lines.length === 0) return;

    const byIp = new Map<
      string,
      { times: number[]; labels: string[]; users: Set<string> }
    >();
    let failed = 0;
    let accepted = 0;

    for (const line of lines) {
      const isFail = /failed password|authentication failure|invalid credentials|failed|denied/i.test(line);
      const isSuccess = /accepted publickey|accepted password|login succeeded/i.test(line);
      if (isSuccess) accepted += 1;
      if (!isFail) continue;
      failed += 1;

      const ipMatch = line.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
      const ip = ipMatch?.[0] ?? 'unknown-ip';
      const userMatch = line.match(/(?:invalid user|for)\s+([a-zA-Z0-9._-]+)/i) ?? line.match(/user=([a-zA-Z0-9._-]+)/i);
      const user = userMatch?.[1] ?? 'unknown';
      const ts = parseTimestampToSeconds(line);

      const entry = byIp.get(ip) ?? { times: [], labels: [], users: new Set() };
      entry.times.push(ts.sec);
      entry.labels.push(ts.label);
      entry.users.add(user);
      byIp.set(ip, entry);
    }

    const windowSec = windowMins * 60;
    const rows: AttackerBurst[] = [];
    const findings: ScanFinding[] = [];
    const timelineEntries: Array<{ severity: Severity; entity: string; summary: string }> = [];

    for (const [ip, data] of byIp.entries()) {
      const sorted = [...data.times].sort((a, b) => a - b);
      let maxInWindow = 0;
      let left = 0;
      for (let right = 0; right < sorted.length; right++) {
        while (sorted[right] - sorted[left] > windowSec) {
          left++;
        }
        maxInWindow = Math.max(maxInWindow, right - left + 1);
      }

      const spanSeconds = sorted.length > 1 ? Math.max(0, sorted[sorted.length - 1] - sorted[0]) : 0;
      const burstDetected = maxInWindow >= threshold;
      const sev: Severity =
        maxInWindow >= threshold * 1.5
          ? 'critical'
          : burstDetected
            ? 'high'
            : data.times.length >= 2
              ? 'medium'
              : 'low';

      rows.push({
        ip,
        failures: data.times.length,
        usernames: Array.from(data.users),
        firstSeen: data.labels[0] ?? 'N/A',
        lastSeen: data.labels[data.labels.length - 1] ?? 'N/A',
        spanSeconds,
        severity: sev,
        burstDetected,
      });

      if (burstDetected) {
        findings.push({
          id: `auth-burst-${ip}`,
          title: `Brute-Force Burst Detected from ${ip}`,
          severity: sev,
          detail: `${data.times.length} failed login attempts (${maxInWindow} within ${windowMins}m window) targeting: ${Array.from(data.users).join(', ')}.`,
          indicator: ip,
          remediation: `Block ${ip} at firewall/fail2ban and enforce SSH key-only authentication.`,
        });
        timelineEntries.push({
          severity: sev,
          entity: ip,
          summary: `SSH/Auth brute-force burst (${data.times.length} fails) against ${Array.from(data.users).join(', ')}`,
        });
      }
    }

    rows.sort((a, b) => b.failures - a.failures);
    const flaggedIps = rows.filter((r) => r.burstDetected).length;
    setBursts(rows);
    setTotals({ failed, accepted, flaggedIps });

    const overallSev: Severity = rows.some((r) => r.severity === 'critical')
      ? 'critical'
      : rows.some((r) => r.severity === 'high')
        ? 'high'
        : failed > 0
          ? 'medium'
          : 'info';

    await recordToolExecution({
      toolId: mod.id,
      toolName: mod.title,
      category: mod.pillarLabel,
      severity: overallSev,
      summary: `Analyzed ${lines.length} auth events: ${failed} failures across ${rows.length} IPs (${flaggedIps} burst alerts >= ${threshold} fails/${windowMins}m).`,
      metrics: {
        failedAttempts: failed,
        acceptedLogins: accepted,
        flaggedIps,
        threshold,
        windowMins,
      },
      findings,
      extractedIndicators: rows.map((r) => r.ip),
      timelineEntries,
    });
  };

  const handleUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setRawLogs(text);
    await analyzeAuth(text);
    e.target.value = '';
  };

  return (
    <ToolShell
      module={mod}
      onLoadSample={() => {
        setRawLogs(SAMPLE_AUTH_LOGS);
        void analyzeAuth(SAMPLE_AUTH_LOGS);
      }}
      inputPanel={
        <div className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-end">
            <div>
              <label className="block text-xs font-medium text-txtsecondary mb-1">
                Failure Threshold (Burst)
              </label>
              <input
                type="number"
                min={2}
                max={100}
                value={threshold}
                onChange={(e) => setThreshold(Math.max(2, Number(e.target.value) || 4))}
                className="sd-input w-full rounded-lg px-3 py-2 font-mono text-xs"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-txtsecondary mb-1">
                Sliding Window (Minutes)
              </label>
              <input
                type="number"
                min={1}
                max={1440}
                value={windowMins}
                onChange={(e) => setWindowMins(Math.max(1, Number(e.target.value) || 5))}
                className="sd-input w-full rounded-lg px-3 py-2 font-mono text-xs"
              />
            </div>
            <label className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium border border-borderc bg-surface hover:bg-elevated text-txtprimary cursor-pointer">
              <Upload className="w-3.5 h-3.5" />
              Upload Auth Log / CSV
              <input type="file" accept=".log,.txt,.csv" className="hidden" onChange={(e) => void handleUpload(e)} />
            </label>
          </div>
          <textarea
            rows={6}
            value={rawLogs}
            onChange={(e) => setRawLogs(e.target.value)}
            placeholder="Paste SSH auth.log, syslog, or CSV login failures..."
            className="sd-input w-full rounded-xl p-3 font-mono text-xs"
          />
          <div className="flex justify-end">
            <button
              type="button"
              disabled={!rawLogs.trim()}
              onClick={() => void analyzeAuth(rawLogs)}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
            >
              <ShieldAlert className="w-3.5 h-3.5" />
              Detect Brute-Force Bursts
            </button>
          </div>
        </div>
      }
      resultsPanel={
        bursts ? (
          <div className="space-y-5">
            <div className="grid grid-cols-3 gap-3">
              <div className="p-4 rounded-xl border border-borderc bg-canvas/60">
                <div className="text-xs text-txtsecondary">Failed Attempts</div>
                <div className="mt-1 font-mono text-xl font-semibold text-red-500">{totals.failed}</div>
              </div>
              <div className="p-4 rounded-xl border border-borderc bg-canvas/60">
                <div className="text-xs text-txtsecondary">Successful Logins</div>
                <div className="mt-1 font-mono text-xl font-semibold text-emerald-500">{totals.accepted}</div>
              </div>
              <div className="p-4 rounded-xl border border-borderc bg-canvas/60">
                <div className="text-xs text-txtsecondary">Brute-Force Sources</div>
                <div className="mt-1 font-mono text-xl font-semibold text-orange-500">{totals.flaggedIps}</div>
              </div>
            </div>

            {bursts.length > 0 && (
              <div className="h-52 w-full p-3 rounded-xl border border-borderc bg-canvas/60">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={bursts}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.2)" />
                    <XAxis dataKey="ip" tick={{ fontSize: 11, fill: '#94a3b8' }} />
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
                    <Bar dataKey="failures" name="Failed Attempts" fill="#f97316" radius={[6, 6, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}

            <div className="overflow-x-auto rounded-xl border border-borderc">
              <table className="w-full text-left text-xs">
                <thead className="bg-elevated/70 font-mono text-[10px] uppercase text-txtsecondary">
                  <tr>
                    <th className="px-3 py-2">Source IP</th>
                    <th className="px-3 py-2">Failures</th>
                    <th className="px-3 py-2">Targeted Users</th>
                    <th className="px-3 py-2">Window</th>
                    <th className="px-3 py-2">Verdict</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-borderc">
                  {bursts.map((b) => (
                    <tr key={b.ip}>
                      <td className="px-3 py-2 font-mono font-medium text-txtprimary">{b.ip}</td>
                      <td className="px-3 py-2 font-mono">{b.failures}</td>
                      <td className="px-3 py-2 font-mono text-txtsecondary">{b.usernames.join(', ')}</td>
                      <td className="px-3 py-2 font-mono text-txtsecondary">{b.spanSeconds}s span</td>
                      <td className="px-3 py-2">
                        <SeverityBadge
                          severity={b.severity}
                          label={b.burstDetected ? 'Brute-Force Burst' : 'Low Volume'}
                        />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        ) : (
          <p className="text-sm text-txtsecondary">
            Load sample auth logs or upload SSH logs to detect credential-stuffing and brute-force attacks.
          </p>
        )
      }
    />
  );
}
