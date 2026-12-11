import { useLiveQuery } from 'dexie-react-hooks';
import { Clock, Download, Plus, Search, Trash2 } from 'lucide-react';
import { useMemo, useState } from 'react';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { MODULE_MAP } from '../../data/modules';
import { db } from '../../db/database';
import type { Severity } from '../../db/types';

export function IncidentTimelineBuilder() {
  const mod = MODULE_MAP['29'];
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [toolFilter, setToolFilter] = useState<string>('all');

  const [noteEntity, setNoteEntity] = useState('');
  const [noteSummary, setNoteSummary] = useState('');
  const [noteSeverity, setNoteSeverity] = useState<Severity>('medium');

  const events =
    useLiveQuery(() => db.timeline_events.orderBy('timestamp').reverse().toArray(), [], []);

  const sourceTools = useMemo(
    () => Array.from(new Set(events.map((e) => e.sourceTool))).sort(),
    [events]
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return events.filter((e) => {
      if (severityFilter !== 'all' && e.severity !== severityFilter) return false;
      if (toolFilter !== 'all' && e.sourceTool !== toolFilter) return false;
      if (
        q &&
        !e.summary.toLowerCase().includes(q) &&
        !e.entity.toLowerCase().includes(q) &&
        !e.sourceTool.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [events, severityFilter, toolFilter, search]);

  const addAnalystMilestone = async () => {
    if (!noteSummary.trim()) return;
    await db.timeline_events.add({
      timestamp: new Date().toISOString(),
      sourceTool: '29 Analyst Milestone',
      severity: noteSeverity,
      entity: noteEntity.trim() || 'SOC Investigation',
      summary: noteSummary.trim(),
    });
    setNoteEntity('');
    setNoteSummary('');
  };

  const handleLoadSample = async () => {
    const base = Date.now();
    await db.timeline_events.bulkAdd([
      {
        timestamp: new Date(base - 180000).toISOString(),
        sourceTool: '04 Failed Login Detector',
        severity: 'high',
        entity: '185.220.101.47',
        summary: 'SSH brute-force burst (6 failures in 18s) targeting root/admin on bastion-01.',
      },
      {
        timestamp: new Date(base - 120000).toISOString(),
        sourceTool: '25 Phishing Message & Link Triage',
        severity: 'critical',
        entity: 'secure-login-verify-auth.example',
        summary: 'Spearphishing anchor mismatch detected pointing to known credential harvester.',
      },
      {
        timestamp: new Date(base - 60000).toISOString(),
        sourceTool: '20 Packet Capture Summary',
        severity: 'critical',
        entity: '10.0.14.35 -> 185.220.101.47:4444',
        summary: 'Outbound reverse-shell session observed on port 4444 matching IOC watchlist.',
      },
      {
        timestamp: new Date(base).toISOString(),
        sourceTool: '29 Analyst Milestone',
        severity: 'info',
        entity: 'host-10.0.14.35',
        summary: 'Host isolated from production VLAN; memory & FIM baseline capture initiated.',
      },
    ]);
  };

  const exportJson = () => {
    const blob = new Blob([JSON.stringify(filtered, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentineldeck-timeline-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const exportCsv = () => {
    const escapeCsv = (v: string) => `"${v.replace(/"/g, '""')}"`;
    const rows = [
      'timestamp,sourceTool,severity,entity,summary',
      ...filtered.map((e) =>
        [e.timestamp, e.sourceTool, e.severity, e.entity, e.summary].map(escapeCsv).join(',')
      ),
    ];
    const blob = new Blob([rows.join('\n')], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentineldeck-timeline-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <ToolShell
      module={mod}
      onLoadSample={() => void handleLoadSample()}
      extraActions={
        <div className="flex gap-2">
          <button
            type="button"
            onClick={exportJson}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium border border-borderc bg-surface hover:bg-elevated text-txtprimary cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Export JSON
          </button>
          <button
            type="button"
            onClick={exportCsv}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium border border-borderc bg-surface hover:bg-elevated text-txtprimary cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Export CSV
          </button>
        </div>
      }
      inputPanel={
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-2.5">
            <input
              type="text"
              value={noteEntity}
              onChange={(e) => setNoteEntity(e.target.value)}
              placeholder="Entity / Host / IP (e.g. bastion-01)"
              className="sd-input rounded-lg px-3 py-2 font-mono text-xs"
            />
            <input
              type="text"
              value={noteSummary}
              onChange={(e) => setNoteSummary(e.target.value)}
              placeholder="Add investigation note or containment milestone..."
              className="sd-input md:col-span-2 rounded-lg px-3 py-2 text-xs"
            />
            <div className="flex gap-2">
              <select
                value={noteSeverity}
                onChange={(e) => setNoteSeverity(e.target.value as Severity)}
                className="sd-input rounded-lg px-2.5 py-2 font-mono text-xs flex-1"
              >
                <option value="info">Info</option>
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </select>
              <button
                type="button"
                disabled={!noteSummary.trim()}
                onClick={() => void addAnalystMilestone()}
                className="inline-flex items-center gap-1 px-3 py-2 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
              >
                <Plus className="w-3.5 h-3.5" />
                Add Note
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 pt-2 border-t border-borderc">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-txtsecondary absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter timeline events..."
                className="sd-input w-full rounded-lg pl-8 pr-3 py-2 text-xs"
              />
            </div>
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="sd-input rounded-lg px-3 py-2 text-xs"
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="info">Clean / Info</option>
            </select>
            <select
              value={toolFilter}
              onChange={(e) => setToolFilter(e.target.value)}
              className="sd-input rounded-lg px-3 py-2 text-xs"
            >
              <option value="all">All Source Tools</option>
              {sourceTools.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
          </div>
        </div>
      }
      resultsPanel={
        filtered.length > 0 ? (
          <div className="relative pl-6 space-y-3 before:content-[''] before:absolute before:left-2.5 before:top-2 before:bottom-2 before:w-px before:bg-borderc">
            {filtered.map((ev) => (
              <div
                key={ev.id}
                className="relative p-3.5 rounded-xl border border-borderc bg-canvas/60 space-y-1.5"
              >
                <span className="absolute -left-[21px] top-4 w-3 h-3 rounded-full bg-sky-500 ring-4 ring-surface" />
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span className="inline-flex items-center gap-1 font-mono text-[11px] text-txtsecondary">
                      <Clock className="w-3 h-3" />
                      {new Date(ev.timestamp).toLocaleString()}
                    </span>
                    <span className="px-2 py-0.5 rounded bg-elevated font-mono text-[11px] text-sky-600 dark:text-sky-400">
                      {ev.sourceTool}
                    </span>
                    <span className="font-mono text-xs font-semibold text-txtprimary">
                      {ev.entity}
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <SeverityBadge severity={ev.severity} />
                    <button
                      type="button"
                      onClick={() => ev.id && void db.timeline_events.delete(ev.id)}
                      className="p-1 text-txtsecondary hover:text-red-500 cursor-pointer"
                      title="Delete event"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
                <p className="text-xs text-txtsecondary">{ev.summary}</p>
              </div>
            ))}
          </div>
        ) : (
          <p className="text-sm text-txtsecondary">
            No timeline events yet. Execute any tool or click <strong>Load Sample Data</strong> to build a live incident chronology.
          </p>
        )
      }
    />
  );
}
