import { useLiveQuery } from 'dexie-react-hooks';
import { Download, FileText, Printer } from 'lucide-react';
import { useMemo, useState } from 'react';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { MODULE_MAP } from '../../data/modules';
import { db } from '../../db/database';
import { recordToolExecution } from '../../db/vaultService';

export function SecurityReportGenerator() {
  const mod = MODULE_MAP['28'];
  const [title, setTitle] = useState('SentinelDeck Security Assessment Report');
  const [analyst, setAnalyst] = useState('SOC Lead Analyst');
  const [excludedIds, setExcludedIds] = useState<Set<number>>(new Set());

  const scanRuns = useLiveQuery(() => db.scan_runs.orderBy('id').reverse().toArray(), [], []);
  const alerts = useLiveQuery(() => db.alerts.orderBy('id').reverse().toArray(), [], []);
  const trackedAssets = useLiveQuery(() => db.tracked_assets.toArray(), [], []);

  const includedRuns = useMemo(
    () => scanRuns.filter((r) => r.id !== undefined && !excludedIds.has(r.id)),
    [scanRuns, excludedIds]
  );

  const reportTimestamp = scanRuns[0]?.timestamp ?? '';

  const toggleRun = (id: number) => {
    setExcludedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const openAlerts = alerts.filter((a) => a.status !== 'resolved');
  const criticalCount = openAlerts.filter((a) => a.severity === 'critical').length;
  const highCount = openAlerts.filter((a) => a.severity === 'high').length;

  const generateMarkdown = (): string => {
    const lines: string[] = [
      `# ${title}`,
      '',
      `- **Generated:** ${new Date().toISOString()}`,
      `- **Analyst:** ${analyst}`,
      `- **Included Scan Runs:** ${includedRuns.length}`,
      `- **Open / Acknowledged Alerts:** ${openAlerts.length} (${criticalCount} Critical, ${highCount} High)`,
      `- **Tracked Assets:** ${trackedAssets.length}`,
      '',
      '## 1. Executive Summary',
      `This assessment consolidates ${includedRuns.length} local security utility execution(s) persisted in SentinelDeck IndexedDB. Currently, ${openAlerts.length} unresolved alert(s) require attention (${criticalCount} critical, ${highCount} high).`,
      '',
      '## 2. Active Security Alerts',
    ];

    if (openAlerts.length === 0) {
      lines.push('_No active alerts._');
    } else {
      for (const a of openAlerts) {
        lines.push(`- **[${a.severity.toUpperCase()}]** (${a.status}) ${a.title} — ${a.details}`);
      }
    }

    lines.push('', '## 3. Tracked Infrastructure & Assets');
    if (trackedAssets.length === 0) {
      lines.push('_No tracked assets recorded._');
    } else {
      for (const asset of trackedAssets) {
        lines.push(
          `- \`${asset.assetType}\` **${asset.identifier}** — Status: ${asset.status}${asset.expiryDate ? ` (Expiry: ${asset.expiryDate})` : ''}`
        );
      }
    }

    lines.push('', '## 4. Technical Scan Findings');
    for (const run of includedRuns) {
      lines.push(
        `### #${run.toolId} ${run.toolName} (${run.severity.toUpperCase()})`,
        `- Timestamp: ${run.timestamp}`,
        `- Summary: ${run.summary}`
      );
      for (const f of run.findings) {
        lines.push(`  - **[${f.severity.toUpperCase()}]** ${f.title}: ${f.detail}`);
      }
      lines.push('');
    }
    return lines.join('\n');
  };

  const exportMarkdown = () => {
    const md = generateMarkdown();
    const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentineldeck-report-${new Date().toISOString().slice(0, 10)}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const exportHtml = () => {
    const escapeHtml = (s: string) =>
      s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>${escapeHtml(title)}</title>
<style>
  body { font-family: Inter, system-ui, sans-serif; max-width: 960px; margin: 40px auto; padding: 0 24px; color: #0f172a; line-height: 1.6; }
  h1, h2, h3 { color: #0b1120; }
  .meta { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 16px; margin-bottom: 24px; }
  .card { border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px; margin-bottom: 12px; }
  .badge { display: inline-block; font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 999px; background: #e0f2fe; color: #0369a1; }
  code { font-family: monospace; background: #f1f5f9; padding: 2px 5px; border-radius: 4px; }
</style>
</head>
<body>
  <h1>${escapeHtml(title)}</h1>
  <div class="meta">
    <div><strong>Analyst:</strong> ${escapeHtml(analyst)}</div>
    <div><strong>Generated:</strong> ${new Date().toISOString()}</div>
    <div><strong>Included Scans:</strong> ${includedRuns.length} · <strong>Open Alerts:</strong> ${openAlerts.length} · <strong>Tracked Assets:</strong> ${trackedAssets.length}</div>
  </div>
  <h2>Active Security Alerts</h2>
  ${openAlerts.map((a) => `<div class="card"><span class="badge">${escapeHtml(a.severity.toUpperCase())}</span> <strong>${escapeHtml(a.title)}</strong><div>${escapeHtml(a.details)}</div></div>`).join('') || '<p>No unresolved alerts.</p>'}
  <h2>Technical Scan Runs</h2>
  ${includedRuns.map((r) => `<div class="card"><h3>#${escapeHtml(r.toolId)} ${escapeHtml(r.toolName)} <span class="badge">${escapeHtml(r.severity.toUpperCase())}</span></h3><p>${escapeHtml(r.summary)}</p><ul>${r.findings.map((f) => `<li><strong>[${escapeHtml(f.severity.toUpperCase())}]</strong> ${escapeHtml(f.title)} — ${escapeHtml(f.detail)}</li>`).join('')}</ul></div>`).join('')}
</body>
</html>`;
    const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentineldeck-report-${new Date().toISOString().slice(0, 10)}.html`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleLoadSample = async () => {
    setTitle('Q4 Enterprise Perimeter & Secrets Audit');
    setAnalyst('Elena Vance (Principal Security Engineer)');
    if (scanRuns.length === 0) {
      await recordToolExecution({
        toolId: '23',
        toolName: 'Secret Scanner',
        category: 'System & Code',
        severity: 'critical',
        summary: 'Sample Audit: Detected exposed AWS Access Key and RSA Private Key in deployConfig.ts.',
        metrics: { secretsDetected: 2 },
        findings: [
          {
            id: 'rep-samp-1',
            title: 'AWS Access Key ID Exposed at Line 4',
            severity: 'critical',
            detail: 'AKIA****MPLE found in repository config.',
          },
        ],
      });
    }
  };

  return (
    <ToolShell
      module={mod}
      onLoadSample={() => void handleLoadSample()}
      extraActions={
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={exportMarkdown}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium border border-borderc bg-surface hover:bg-elevated text-txtprimary cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Export .md
          </button>
          <button
            type="button"
            onClick={exportHtml}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium border border-borderc bg-surface hover:bg-elevated text-txtprimary cursor-pointer"
          >
            <FileText className="w-3.5 h-3.5" />
            Export .html
          </button>
          <button
            type="button"
            onClick={() => window.print()}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-white cursor-pointer"
          >
            <Printer className="w-3.5 h-3.5" />
            Print / PDF
          </button>
        </div>
      }
      inputPanel={
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs text-txtsecondary mb-1">Engagement / Report Title</label>
            <input
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              className="sd-input w-full rounded-lg px-3 py-2 text-xs"
            />
          </div>
          <div>
            <label className="block text-xs text-txtsecondary mb-1">Lead Analyst</label>
            <input
              type="text"
              value={analyst}
              onChange={(e) => setAnalyst(e.target.value)}
              className="sd-input w-full rounded-lg px-3 py-2 text-xs"
            />
          </div>

          <div className="md:col-span-2 space-y-2">
            <div className="text-xs font-medium text-txtsecondary">
              Include Scan Runs from IndexedDB ({includedRuns.length} / {scanRuns.length} selected):
            </div>
            {scanRuns.length === 0 ? (
              <p className="text-xs text-txtsecondary">
                No scan runs recorded yet. Run any tool or click <strong>Load Sample Data</strong>.
              </p>
            ) : (
              <div className="max-h-44 overflow-y-auto grid grid-cols-1 sm:grid-cols-2 gap-2">
                {scanRuns.map((run) => {
                  const id = run.id ?? -1;
                  const checked = !excludedIds.has(id);
                  return (
                    <label
                      key={id}
                      className="flex items-center justify-between gap-2 p-2.5 rounded-lg border border-borderc bg-canvas/60 text-xs cursor-pointer"
                    >
                      <span className="flex items-center gap-2 min-w-0">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => id > 0 && toggleRun(id)}
                        />
                        <span className="font-mono font-semibold text-sky-600 dark:text-sky-400">
                          #{run.toolId}
                        </span>
                        <span className="truncate text-txtprimary">{run.toolName}</span>
                      </span>
                      <SeverityBadge severity={run.severity} />
                    </label>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      }
      resultsPanel={
        <div className="space-y-5 p-4 sm:p-6 rounded-xl border border-borderc bg-canvas/40">
          <div className="border-b border-borderc pb-4 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <h3 className="text-lg font-bold text-txtprimary">{title}</h3>
              <p className="text-xs text-txtsecondary">
                Prepared by {analyst}
                {reportTimestamp ? ` · Last Scan: ${new Date(reportTimestamp).toLocaleString()}` : ''}
              </p>
            </div>
            <SeverityBadge
              severity={criticalCount > 0 ? 'critical' : highCount > 0 ? 'high' : 'info'}
              label={`${openAlerts.length} Open Alerts`}
            />
          </div>

          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
            <div className="p-3 rounded-lg border border-borderc bg-surface">
              <div className="text-txtsecondary">Included Scans</div>
              <div className="font-mono text-lg font-semibold text-txtprimary">{includedRuns.length}</div>
            </div>
            <div className="p-3 rounded-lg border border-borderc bg-surface">
              <div className="text-txtsecondary">Critical Alerts</div>
              <div className="font-mono text-lg font-semibold text-red-500">{criticalCount}</div>
            </div>
            <div className="p-3 rounded-lg border border-borderc bg-surface">
              <div className="text-txtsecondary">High Alerts</div>
              <div className="font-mono text-lg font-semibold text-orange-500">{highCount}</div>
            </div>
            <div className="p-3 rounded-lg border border-borderc bg-surface">
              <div className="text-txtsecondary">Tracked Assets</div>
              <div className="font-mono text-lg font-semibold text-txtprimary">{trackedAssets.length}</div>
            </div>
          </div>

          <div className="space-y-2.5">
            <h4 className="text-xs font-semibold uppercase tracking-wider text-txtsecondary">
              Consolidated Technical Findings
            </h4>
            {includedRuns.length === 0 ? (
              <p className="text-xs text-txtsecondary">No scan runs selected for report preview.</p>
            ) : (
              includedRuns.map((run) => (
                <div key={run.id} className="p-4 rounded-xl border border-borderc bg-surface space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="font-semibold text-xs text-txtprimary">
                      <span className="font-mono text-sky-600 dark:text-sky-400 mr-1.5">
                        #{run.toolId}
                      </span>
                      {run.toolName}
                    </div>
                    <SeverityBadge severity={run.severity} />
                  </div>
                  <p className="text-xs text-txtsecondary">{run.summary}</p>
                  {run.findings.length > 0 && (
                    <ul className="space-y-1 pl-4 list-disc text-xs text-txtprimary">
                      {run.findings.map((f) => (
                        <li key={f.id}>
                          <span className="font-semibold">[{f.severity.toUpperCase()}]</span> {f.title} —{' '}
                          <span className="text-txtsecondary">{f.detail}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              ))
            )}
          </div>
        </div>
      }
    />
  );
}
