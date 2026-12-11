import { useLiveQuery } from 'dexie-react-hooks';
import {
  Activity,
  AlertOctagon,
  ArrowUpRight,
  CheckCheck,
  Database,
  Eye,
  Radar,
  ShieldAlert,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { MODULES, MODULE_MAP, PILLARS } from '../../data/modules';
import { db } from '../../db/database';
import type { AlertStatus, SecurityAlert, Severity } from '../../db/types';
import { recordToolExecution, upsertTrackedAsset } from '../../db/vaultService';

interface LabAlertDashboardProps {
  onSelectModule: (moduleId: string) => void;
}

const SEV_COLORS: Record<Severity, string> = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#f59e0b',
  low: '#3b82f6',
  info: '#10b981',
};

export function LabAlertDashboard({ onSelectModule }: LabAlertDashboardProps) {
  const mod = MODULE_MAP['30'];
  const [statusFilter, setStatusFilter] = useState<'all' | AlertStatus>('all');
  const [sevFilter, setSevFilter] = useState<string>('all');
  const [selectedAlert, setSelectedAlert] = useState<SecurityAlert | null>(null);
  const [launcherFilter, setLauncherFilter] = useState('');

  const scanRuns = useLiveQuery(() => db.scan_runs.orderBy('id').reverse().toArray(), [], []);
  const alerts = useLiveQuery(() => db.alerts.orderBy('id').reverse().toArray(), [], []);
  const trackedAssets = useLiveQuery(() => db.tracked_assets.toArray(), [], []);
  const iocCount = useLiveQuery(() => db.ioc_feeds.count(), [], 0);

  const openCritHigh = useMemo(
    () =>
      alerts.filter(
        (a) => a.status === 'open' && (a.severity === 'critical' || a.severity === 'high')
      ).length,
    [alerts]
  );

  const severityDistribution = useMemo(() => {
    const counts: Record<Severity, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    };
    for (const a of alerts) counts[a.severity] += 1;
    return (Object.keys(counts) as Severity[]).map((sev) => ({
      name: sev.toUpperCase(),
      count: counts[sev],
      fill: SEV_COLORS[sev],
    }));
  }, [alerts]);

  const pillarActivity = useMemo(() => {
    return PILLARS.map((p) => {
      const count = scanRuns.filter((r) => r.category === p.label).length;
      return { pillar: p.label.split(' ')[0], scans: count };
    });
  }, [scanRuns]);

  const filteredAlerts = useMemo(() => {
    return alerts.filter((a) => {
      if (statusFilter !== 'all' && a.status !== statusFilter) return false;
      if (sevFilter !== 'all' && a.severity !== sevFilter) return false;
      return true;
    });
  }, [alerts, statusFilter, sevFilter]);

  const updateAlertStatus = async (alert: SecurityAlert, status: AlertStatus) => {
    if (!alert.id) return;
    await db.alerts.update(alert.id, { status });
    if (selectedAlert?.id === alert.id) {
      setSelectedAlert({ ...alert, status });
    }
  };

  const handleLoadSample = async () => {
    await upsertTrackedAsset({
      assetType: 'tls_cert',
      identifier: 'portal.sentineldeck.example',
      expiryDate: '2026-12-28',
      status: 'Expiring Soon',
      updatedAt: new Date().toISOString(),
    });
    await upsertTrackedAsset({
      assetType: 'lan_device',
      identifier: '10.0.14.66',
      status: 'Rogue Device',
      metadata: { mac: 'de:ad:be:ef:99:14', hostname: 'unknown-esp32-device' },
      updatedAt: new Date().toISOString(),
    });

    await recordToolExecution({
      toolId: '04',
      toolName: 'Failed Login Detector',
      category: 'Core Basics',
      severity: 'critical',
      summary: 'Sample SOC Telemetry: Detected 6 SSH failures in 18s from 185.220.101.47.',
      metrics: { failedAttempts: 6, flaggedIps: 1 },
      findings: [
        {
          id: 'dash-samp-1',
          title: 'SSH Brute-Force Burst from Tor Exit 185.220.101.47',
          severity: 'critical',
          detail: 'Repeated root/admin password failures on bastion-01.',
          indicator: '185.220.101.47',
        },
      ],
      extractedIndicators: ['185.220.101.47'],
    });

    await recordToolExecution({
      toolId: '23',
      toolName: 'Secret Scanner',
      category: 'System & Code',
      severity: 'high',
      summary: 'Sample SOC Telemetry: Detected hardcoded Stripe & GitHub credentials in deployConfig.ts.',
      metrics: { secretsDetected: 2 },
      findings: [
        {
          id: 'dash-samp-2',
          title: 'Hardcoded GitHub PAT & Stripe Key Found',
          severity: 'high',
          detail: 'Secret Scanner flagged ghp_9xK2...EfGh in deployConfig.ts.',
        },
      ],
    });
  };

  const visibleLauncherModules = useMemo(() => {
    const q = launcherFilter.trim().toLowerCase();
    if (!q) return MODULES;
    return MODULES.filter(
      (m) =>
        m.id.includes(q) ||
        m.title.toLowerCase().includes(q) ||
        m.pillarLabel.toLowerCase().includes(q)
    );
  }, [launcherFilter]);

  return (
    <ToolShell
      module={mod}
      sampleLabel="Load Sample Telemetry"
      onLoadSample={() => void handleLoadSample()}
    >
      {/* KPI Stat Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
        <div className="sd-card rounded-xl p-4 flex items-start justify-between">
          <div>
            <div className="text-xs text-txtsecondary">Total Scans Executed</div>
            <div className="mt-1 font-mono text-2xl font-bold text-txtprimary">{scanRuns.length}</div>
          </div>
          <div className="p-2 rounded-lg bg-sky-500/12 text-sky-600 dark:text-sky-400">
            <Activity className="w-4 h-4" />
          </div>
        </div>
        <div className="sd-card rounded-xl p-4 flex items-start justify-between">
          <div>
            <div className="text-xs text-txtsecondary">Open Critical / High</div>
            <div className="mt-1 font-mono text-2xl font-bold text-red-500">{openCritHigh}</div>
          </div>
          <div className="p-2 rounded-lg bg-red-500/12 text-red-500">
            <AlertOctagon className="w-4 h-4" />
          </div>
        </div>
        <div className="sd-card rounded-xl p-4 flex items-start justify-between">
          <div>
            <div className="text-xs text-txtsecondary">Tracked Assets</div>
            <div className="mt-1 font-mono text-2xl font-bold text-txtprimary">{trackedAssets.length}</div>
          </div>
          <div className="p-2 rounded-lg bg-emerald-500/12 text-emerald-500">
            <Radar className="w-4 h-4" />
          </div>
        </div>
        <div className="sd-card rounded-xl p-4 flex items-start justify-between">
          <div>
            <div className="text-xs text-txtsecondary">IOC Watchlist Entries</div>
            <div className="mt-1 font-mono text-2xl font-bold text-sky-600 dark:text-sky-400">{iocCount}</div>
          </div>
          <div className="p-2 rounded-lg bg-amber-500/12 text-amber-500">
            <Database className="w-4 h-4" />
          </div>
        </div>
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="sd-card rounded-xl p-5 space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-txtsecondary">
            Alert Severity Distribution
          </h3>
          <div className="h-52 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={severityDistribution}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.2)" />
                <XAxis dataKey="name" tick={{ fontSize: 11, fill: '#94a3b8' }} />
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
                <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                  {severityDistribution.map((entry) => (
                    <Cell key={entry.name} fill={entry.fill} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="sd-card rounded-xl p-5 space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-txtsecondary">
            Scan Activity by Security Pillar
          </h3>
          <div className="h-52 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={pillarActivity}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.2)" />
                <XAxis dataKey="pillar" tick={{ fontSize: 11, fill: '#94a3b8' }} />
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
                <Bar dataKey="scans" fill="#0ea5e9" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Interactive Alert Queue + Recent Scan Runs */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <div className="xl:col-span-2 sd-card rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-txtsecondary flex items-center gap-1.5">
              <ShieldAlert className="w-4 h-4 text-red-500" />
              SOC Alert Triage Queue ({filteredAlerts.length})
            </h3>
            <div className="flex flex-wrap gap-2">
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value as 'all' | AlertStatus)}
                className="sd-input rounded-lg px-2.5 py-1 text-xs"
              >
                <option value="all">All Statuses</option>
                <option value="open">Open</option>
                <option value="acknowledged">Acknowledged</option>
                <option value="resolved">Resolved</option>
              </select>
              <select
                value={sevFilter}
                onChange={(e) => setSevFilter(e.target.value)}
                className="sd-input rounded-lg px-2.5 py-1 text-xs"
              >
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
              </select>
            </div>
          </div>

          {filteredAlerts.length === 0 ? (
            <p className="text-xs text-txtsecondary py-6 text-center">
              No matching alerts in queue. Run tools across Pillars 1–5 or click <strong>Load Sample Telemetry</strong>.
            </p>
          ) : (
            <div className="space-y-2 max-h-80 overflow-y-auto pr-1">
              {filteredAlerts.map((a) => (
                <div
                  key={a.id}
                  className="p-3.5 rounded-xl border border-borderc bg-canvas/60 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                >
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={a.severity} />
                      <span className="font-mono text-[11px] px-1.5 py-0.5 rounded bg-elevated text-sky-600 dark:text-sky-400">
                        #{a.toolId}
                      </span>
                      <span className="font-mono text-[10px] uppercase text-txtsecondary">
                        {a.status}
                      </span>
                    </div>
                    <div className="text-xs font-semibold text-txtprimary truncate">{a.title}</div>
                    <div className="text-[11px] text-txtsecondary line-clamp-2">{a.details}</div>
                  </div>

                  <div className="flex items-center gap-1.5 shrink-0">
                    <button
                      type="button"
                      onClick={() => setSelectedAlert(a)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-[11px] border border-borderc bg-surface hover:bg-elevated text-txtprimary cursor-pointer"
                    >
                      <Eye className="w-3 h-3" />
                      Inspect
                    </button>
                    {a.status === 'open' && (
                      <button
                        type="button"
                        onClick={() => void updateAlertStatus(a, 'acknowledged')}
                        className="px-2.5 py-1.5 rounded-lg text-[11px] border border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300 hover:bg-amber-500/20 cursor-pointer"
                      >
                        Acknowledge
                      </button>
                    )}
                    {a.status !== 'resolved' && (
                      <button
                        type="button"
                        onClick={() => void updateAlertStatus(a, 'resolved')}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-[11px] bg-emerald-600 hover:bg-emerald-500 text-white cursor-pointer"
                      >
                        <CheckCheck className="w-3 h-3" />
                        Resolve
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}

          {selectedAlert && (
            <div className="p-4 rounded-xl border border-sky-500/30 bg-sky-500/5 space-y-2 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-txtprimary">{selectedAlert.title}</span>
                <button
                  type="button"
                  onClick={() => setSelectedAlert(null)}
                  className="text-txtsecondary hover:text-txtprimary cursor-pointer"
                >
                  Close
                </button>
              </div>
              <p className="text-txtsecondary">{selectedAlert.details}</p>
              <div className="font-mono text-[11px] text-txtsecondary flex flex-wrap gap-3">
                <span>Source Module: #{selectedAlert.toolId}</span>
                <span>Created: {new Date(selectedAlert.createdAt).toLocaleString()}</span>
                <span>Status: {selectedAlert.status}</span>
              </div>
            </div>
          )}
        </div>

        {/* Recent Scan Runs Feed */}
        <div className="sd-card rounded-xl p-5 space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-txtsecondary">
            Recent Scan Runs ({scanRuns.length})
          </h3>
          {scanRuns.length === 0 ? (
            <p className="text-xs text-txtsecondary py-6 text-center">No scans recorded yet.</p>
          ) : (
            <div className="space-y-2 max-h-80 overflow-y-auto pr-1">
              {scanRuns.slice(0, 15).map((run) => (
                <button
                  key={run.id}
                  type="button"
                  onClick={() => onSelectModule(run.toolId)}
                  className="w-full text-left p-3 rounded-xl border border-borderc bg-canvas/60 hover:border-sky-500/40 transition-colors space-y-1 cursor-pointer"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[11px] font-semibold text-sky-600 dark:text-sky-400">
                      #{run.toolId} {run.toolName}
                    </span>
                    <SeverityBadge severity={run.severity} />
                  </div>
                  <p className="text-[11px] text-txtsecondary line-clamp-2">{run.summary}</p>
                  <div className="font-mono text-[10px] text-txtsecondary">
                    {new Date(run.timestamp).toLocaleTimeString()}
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Quick-Launch Tiles for All 30 Modules */}
      <div className="sd-card rounded-xl p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-txtsecondary">
            All 30 Security Modules — Quick Launcher
          </h3>
          <input
            type="text"
            value={launcherFilter}
            onChange={(e) => setLauncherFilter(e.target.value)}
            placeholder="Filter modules..."
            className="sd-input rounded-lg px-3 py-1.5 text-xs w-full sm:w-60"
          />
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5 gap-2.5">
          {visibleLauncherModules.map((m) => (
            <button
              key={m.id}
              type="button"
              onClick={() => onSelectModule(m.id)}
              className="group text-left p-3 rounded-xl border border-borderc bg-canvas/50 hover:border-sky-500/50 hover:bg-elevated/60 transition-all cursor-pointer flex flex-col justify-between gap-2"
            >
              <div className="flex items-center justify-between gap-1">
                <span className="font-mono text-[11px] font-semibold text-sky-600 dark:text-sky-400">
                  {m.number}
                </span>
                <ArrowUpRight className="w-3.5 h-3.5 text-txtsecondary group-hover:text-sky-500 transition-colors" />
              </div>
              <div>
                <div className="text-xs font-semibold text-txtprimary leading-snug">{m.title}</div>
                <div className="text-[11px] text-txtsecondary mt-0.5 line-clamp-2">{m.purpose}</div>
              </div>
              <div className="text-[10px] font-mono text-txtsecondary uppercase">
                {m.pillarLabel} · {m.mode === 'browser' ? 'Native' : 'Agent'}
              </div>
            </button>
          ))}
        </div>
      </div>
    </ToolShell>
  );
}
