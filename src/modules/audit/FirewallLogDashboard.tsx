import { Flame, PlusCircle, Upload } from 'lucide-react';
import { useState, type ChangeEvent } from 'react';
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { MODULE_MAP } from '../../data/modules';
import { SAMPLE_FIREWALL_LOGS } from '../../data/samples';
import { db } from '../../db/database';
import type { ScanFinding, Severity } from '../../db/types';
import { recordToolExecution } from '../../db/vaultService';

interface FirewallStats {
  total: number;
  allowed: number;
  blocked: number;
  protoSeries: Array<{ proto: string; allowed: number; blocked: number }>;
  topBlockedIps: Array<{ ip: string; count: number; ports: string[] }>;
  topTargetedPorts: Array<{ port: string; blocks: number }>;
}

export function FirewallLogDashboard() {
  const mod = MODULE_MAP['21'];
  const [rawLogs, setRawLogs] = useState('');
  const [stats, setStats] = useState<FirewallStats | null>(null);
  const [addedIps, setAddedIps] = useState<Set<string>>(new Set());

  const analyzeFirewall = async (text: string) => {
    const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    if (lines.length === 0) return;

    let allowed = 0;
    let blocked = 0;
    const protoMap = new Map<string, { allowed: number; blocked: number }>();
    const blockedIpMap = new Map<string, { count: number; ports: Set<string> }>();
    const portBlocks = new Map<string, number>();

    for (const line of lines) {
      const isAllow = /\b(ALLOW|ACCEPT|PASS)\b/i.test(line);
      const isBlock = /\b(BLOCK|DROP|DENY|REJECT)\b/i.test(line);
      if (!isAllow && !isBlock) continue;

      const proto = line.match(/PROTO=([A-Z0-9]+)/i)?.[1]?.toUpperCase() ??
        (line.includes(',TCP,') ? 'TCP' : line.includes(',UDP,') ? 'UDP' : 'TCP');
      const src = line.match(/SRC=([0-9.]+)/i)?.[1] ??
        line.match(/\b((?:\d{1,3}\.){3}\d{1,3})\b/)?.[1] ??
        'unknown';
      const dpt = line.match(/DPT=(\d+)/i)?.[1] ?? 'unknown';

      const pEntry = protoMap.get(proto) ?? { allowed: 0, blocked: 0 };
      if (isBlock) {
        blocked += 1;
        pEntry.blocked += 1;
        const bIp = blockedIpMap.get(src) ?? { count: 0, ports: new Set() };
        bIp.count += 1;
        bIp.ports.add(dpt);
        blockedIpMap.set(src, bIp);
        if (dpt !== 'unknown') {
          portBlocks.set(dpt, (portBlocks.get(dpt) ?? 0) + 1);
        }
      } else {
        allowed += 1;
        pEntry.allowed += 1;
      }
      protoMap.set(proto, pEntry);
    }

    const topBlockedIps = Array.from(blockedIpMap.entries())
      .map(([ip, v]) => ({ ip, count: v.count, ports: Array.from(v.ports) }))
      .sort((a, b) => b.count - a.count);

    const topTargetedPorts = Array.from(portBlocks.entries())
      .map(([port, blocks]) => ({ port, blocks }))
      .sort((a, b) => b.blocks - a.blocks);

    const protoSeries = Array.from(protoMap.entries()).map(([proto, v]) => ({
      proto,
      allowed: v.allowed,
      blocked: v.blocked,
    }));

    const findings: ScanFinding[] = topBlockedIps
      .filter((i) => i.count >= 2)
      .map((i) => ({
        id: `fw-blk-${i.ip}`,
        title: `Repeated Firewall Drops from ${i.ip}`,
        severity: i.count >= 3 ? 'high' : 'medium',
        detail: `${i.count} blocked connection attempts targeting ports ${i.ports.join(', ')}.`,
        indicator: i.ip,
        remediation: 'Add persistent block rule or promote IP to IOC watchlist.',
      }));

    const sev: Severity = findings.some((f) => f.severity === 'high') ? 'high' : blocked > 0 ? 'medium' : 'info';

    await recordToolExecution({
      toolId: mod.id,
      toolName: mod.title,
      category: mod.pillarLabel,
      severity: sev,
      summary: `Parsed ${allowed + blocked} firewall events: ${blocked} Blocked, ${allowed} Allowed across ${topBlockedIps.length} hostile IPs.`,
      metrics: {
        totalEvents: allowed + blocked,
        blocked,
        allowed,
        blockedSources: topBlockedIps.length,
      },
      findings,
      extractedIndicators: topBlockedIps.map((i) => i.ip),
    });

    setStats({
      total: allowed + blocked,
      allowed,
      blocked,
      protoSeries,
      topBlockedIps,
      topTargetedPorts,
    });
  };

  const addIpToIoc = async (ip: string) => {
    const exists = await db.ioc_feeds.where('value').equals(ip).first();
    if (!exists) {
      await db.ioc_feeds.add({
        type: 'ip',
        value: ip,
        severity: 'high',
        source: 'Firewall-Log-Triage (#21)',
        createdAt: new Date().toISOString(),
      });
    }
    setAddedIps((prev) => new Set(prev).add(ip));
  };

  const handleUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    if (!f) return;
    const text = await f.text();
    setRawLogs(text);
    await analyzeFirewall(text);
    e.target.value = '';
  };

  return (
    <ToolShell
      module={mod}
      onLoadSample={() => {
        setRawLogs(SAMPLE_FIREWALL_LOGS);
        void analyzeFirewall(SAMPLE_FIREWALL_LOGS);
      }}
      inputPanel={
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs text-txtsecondary">
              Supports UFW, iptables, pfSense, and CSV firewall drop/allow logs.
            </span>
            <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-borderc bg-surface hover:bg-elevated text-txtprimary cursor-pointer">
              <Upload className="w-3.5 h-3.5" />
              Upload Firewall Log
              <input type="file" accept=".log,.txt,.csv" className="hidden" onChange={(e) => void handleUpload(e)} />
            </label>
          </div>
          <textarea
            rows={6}
            value={rawLogs}
            onChange={(e) => setRawLogs(e.target.value)}
            placeholder="Paste UFW / iptables / pfSense log lines..."
            className="sd-input w-full rounded-xl p-3 font-mono text-xs"
          />
          <div className="flex justify-end">
            <button
              type="button"
              disabled={!rawLogs.trim()}
              onClick={() => void analyzeFirewall(rawLogs)}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
            >
              <Flame className="w-3.5 h-3.5" />
              Analyze Firewall Telemetry
            </button>
          </div>
        </div>
      }
      resultsPanel={
        stats ? (
          <div className="space-y-5">
            <div className="grid grid-cols-3 gap-3">
              <div className="p-4 rounded-xl border border-borderc bg-canvas/60">
                <div className="text-xs text-txtsecondary">Total Events</div>
                <div className="mt-1 font-mono text-xl font-semibold text-txtprimary">{stats.total}</div>
              </div>
              <div className="p-4 rounded-xl border border-borderc bg-canvas/60">
                <div className="text-xs text-txtsecondary">Blocked / Dropped</div>
                <div className="mt-1 font-mono text-xl font-semibold text-red-500">{stats.blocked}</div>
              </div>
              <div className="p-4 rounded-xl border border-borderc bg-canvas/60">
                <div className="text-xs text-txtsecondary">Allowed Traffic</div>
                <div className="mt-1 font-mono text-xl font-semibold text-emerald-500">{stats.allowed}</div>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="p-4 rounded-xl border border-borderc bg-canvas/60 space-y-2">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-txtsecondary">
                  Allowed vs. Blocked by Protocol
                </h4>
                <div className="h-52 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={stats.protoSeries}>
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.2)" />
                      <XAxis dataKey="proto" tick={{ fontSize: 11, fill: '#94a3b8' }} />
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
                      <Legend wrapperStyle={{ fontSize: '11px' }} />
                      <Bar dataKey="blocked" name="Blocked" fill="#ef4444" radius={[4, 4, 0, 0]} />
                      <Bar dataKey="allowed" name="Allowed" fill="#10b981" radius={[4, 4, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="p-4 rounded-xl border border-borderc bg-canvas/60 space-y-2">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-txtsecondary">
                  Top Targeted Ports
                </h4>
                <div className="space-y-2">
                  {stats.topTargetedPorts.map((p) => (
                    <div
                      key={p.port}
                      className="flex items-center justify-between text-xs py-1.5 border-b border-borderc last:border-b-0"
                    >
                      <span className="font-mono font-medium text-txtprimary">Port {p.port}</span>
                      <SeverityBadge severity={p.blocks >= 2 ? 'high' : 'medium'} label={`${p.blocks} blocks`} />
                    </div>
                  ))}
                </div>
              </div>
            </div>

            <div className="overflow-x-auto rounded-xl border border-borderc">
              <table className="w-full text-left text-xs">
                <thead className="bg-elevated/70 font-mono text-[10px] uppercase text-txtsecondary">
                  <tr>
                    <th className="px-3 py-2">Blocked Source IP</th>
                    <th className="px-3 py-2">Drop Count</th>
                    <th className="px-3 py-2">Target Ports</th>
                    <th className="px-3 py-2 text-right">Watchlist Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-borderc">
                  {stats.topBlockedIps.map((row) => (
                    <tr key={row.ip}>
                      <td className="px-3 py-2 font-mono font-medium text-txtprimary">{row.ip}</td>
                      <td className="px-3 py-2 font-mono text-red-500">{row.count}</td>
                      <td className="px-3 py-2 font-mono text-txtsecondary">{row.ports.join(', ')}</td>
                      <td className="px-3 py-2 text-right">
                        <button
                          type="button"
                          disabled={addedIps.has(row.ip)}
                          onClick={() => void addIpToIoc(row.ip)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-[11px] font-medium border border-borderc bg-surface hover:bg-elevated text-sky-600 dark:text-sky-400 cursor-pointer disabled:opacity-50"
                        >
                          <PlusCircle className="w-3 h-3" />
                          {addedIps.has(row.ip) ? 'In IOC Feed' : 'Add IP to IOC Feed'}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        ) : (
          <p className="text-sm text-txtsecondary">
            Paste UFW/iptables logs or click <strong>Load Sample Data</strong> to inspect blocked traffic and promote abusive IPs to your IOC watchlist.
          </p>
        )
      }
    />
  );
}
