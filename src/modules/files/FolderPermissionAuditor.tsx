import { Cpu, FolderLock, Terminal } from 'lucide-react';
import { useState } from 'react';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { useAgent } from '../../context/AgentContext';
import { MODULE_MAP } from '../../data/modules';
import { SAMPLE_PERMISSION_LS_OUTPUT } from '../../data/samples';
import type { ScanFinding, Severity } from '../../db/types';
import { recordToolExecution } from '../../db/vaultService';

interface PermissionRow {
  path: string;
  mode: string;
  owner: string;
  risk: Severity;
  issue: string;
  remediation: string;
}

function parseOfflinePermissions(raw: string): PermissionRow[] {
  const lines = raw.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const rows: PermissionRow[] = [];

  for (const line of lines) {
    // Match POSIX ls -la lines: drwxrwxrwx ... name
    const lsMatch = line.match(/^([-dlcbps][rwxstST-]{9})\s+\d+\s+(\S+)\s+(\S+)\s+\d+.*?\s(\S+)$/);
    if (lsMatch) {
      const mode = lsMatch[1];
      const owner = `${lsMatch[2]}:${lsMatch[3]}`;
      const path = lsMatch[4];
      if (path === '.' || path === '..') continue;

      const worldWrite = mode[8] === 'w';
      const worldExecSecret = mode[9] === 'x' && /\.env|secret|key|sh$/i.test(path);
      const groupWriteSecret = mode[5] === 'w' && /\.env|secret|key/i.test(path);

      let risk: Severity = 'info';
      let issue = 'Least-privilege permissions';
      let remediation = 'No action required';

      if (worldWrite) {
        risk = /\.env|secret|key|sh$/i.test(path) ? 'critical' : 'high';
        issue = 'World-writable (o+w / 777-style) permissions allow any local user to tamper';
        remediation = `chmod o-w ${path}`;
      } else if (groupWriteSecret || worldExecSecret) {
        risk = 'medium';
        issue = 'Overly broad group/other permissions on sensitive file';
        remediation = `chmod 600 ${path}`;
      }

      rows.push({ path, mode, owner, risk, issue, remediation });
      continue;
    }

    // Match Windows icacls output lines
    if (/:(\([A-Z,]+\))/i.test(line)) {
      const isBroad = /Everyone:.*\(F\)|Users:.*\(F\)|Everyone:.*\(M\)|BUILTIN\\Users:.*\(M\)/i.test(line);
      rows.push({
        path: line.split(/\s+/)[0] || 'ACL Entry',
        mode: line.match(/\([A-Z,]+\)/i)?.[0] ?? 'ACL',
        owner: line.includes('Everyone') ? 'Everyone' : 'Windows ACL',
        risk: isBroad ? 'high' : 'info',
        issue: isBroad ? 'Broad Windows ACL grants Full/Modify access to Everyone/Users' : 'Standard Windows ACL',
        remediation: isBroad ? 'icacls <path> /remove Everyone /inheritance:r' : 'No action required',
      });
    }
  }
  return rows;
}

export function FolderPermissionAuditor() {
  const mod = MODULE_MAP['12'];
  const { online, requestAgent } = useAgent();
  const [targetPath, setTargetPath] = useState('.');
  const [rawCli, setRawCli] = useState('');
  const [rows, setRows] = useState<PermissionRow[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const persistFindings = async (items: PermissionRow[], sourceLabel: string) => {
    const flagged = items.filter((r) => r.risk === 'high' || r.risk === 'critical' || r.risk === 'medium');
    const findings: ScanFinding[] = flagged.map((r, i) => ({
      id: `perm-${i}-${r.path}`,
      title: `Excessive Permissions on ${r.path} (${r.mode})`,
      severity: r.risk,
      detail: `${r.issue} (Owner: ${r.owner}).`,
      indicator: r.path,
      remediation: r.remediation,
    }));

    const topSev: Severity = items.some((r) => r.risk === 'critical')
      ? 'critical'
      : items.some((r) => r.risk === 'high')
        ? 'high'
        : items.some((r) => r.risk === 'medium')
          ? 'medium'
          : 'info';

    await recordToolExecution({
      toolId: mod.id,
      toolName: mod.title,
      category: mod.pillarLabel,
      severity: topSev,
      summary: `${sourceLabel}: Audited ${items.length} entries, flagged ${flagged.length} overly permissive path(s).`,
      metrics: {
        entriesAudited: items.length,
        flaggedEntries: flagged.length,
      },
      findings,
    });
  };

  const runLiveAgent = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await requestAgent<{ items: PermissionRow[] }>(
        `/api/permissions?path=${encodeURIComponent(targetPath)}`
      );
      setRows(res.items);
      await persistFindings(res.items, `Live Agent (${targetPath})`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Agent permission check failed.');
    } finally {
      setBusy(false);
    }
  };

  const runOfflineParse = async (text: string) => {
    setError(null);
    const parsed = parseOfflinePermissions(text);
    if (parsed.length === 0) {
      setError('Could not parse any ls -la or icacls entries.');
      return;
    }
    setRows(parsed);
    await persistFindings(parsed, 'Offline CLI Audit');
  };

  return (
    <ToolShell
      module={mod}
      onLoadSample={() => {
        setRawCli(SAMPLE_PERMISSION_LS_OUTPUT);
        void runOfflineParse(SAMPLE_PERMISSION_LS_OUTPUT);
      }}
      inputPanel={
        <div className="space-y-4">
          {online && (
            <div className="p-3.5 rounded-xl border border-sky-500/30 bg-sky-500/5 flex flex-col sm:flex-row gap-2.5">
              <input
                type="text"
                value={targetPath}
                onChange={(e) => setTargetPath(e.target.value)}
                placeholder="Enter local folder path (e.g. . or /var/www)"
                className="sd-input flex-1 rounded-lg px-3 py-2 font-mono text-xs"
              />
              <button
                type="button"
                disabled={busy}
                onClick={() => void runLiveAgent()}
                className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
              >
                <Cpu className="w-3.5 h-3.5" />
                {busy ? 'Auditing...' : 'Scan via Python Agent'}
              </button>
            </div>
          )}

          <div className="space-y-2">
            <label className="text-xs text-txtsecondary flex items-center gap-1.5">
              <Terminal className="w-3.5 h-3.5" />
              Paste <code className="font-mono">ls -la</code> or Windows <code className="font-mono">icacls</code> output (Offline Mode):
            </label>
            <textarea
              rows={6}
              value={rawCli}
              onChange={(e) => setRawCli(e.target.value)}
              placeholder="Paste ls -la or icacls output..."
              className="sd-input w-full rounded-xl p-3 font-mono text-xs"
            />
            <div className="flex justify-end">
              <button
                type="button"
                disabled={!rawCli.trim()}
                onClick={() => void runOfflineParse(rawCli)}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
              >
                <FolderLock className="w-3.5 h-3.5" />
                Audit Permissions
              </button>
            </div>
          </div>
          {error && <p className="text-xs font-mono text-red-500">{error}</p>}
        </div>
      }
      resultsPanel={
        rows ? (
          <div className="overflow-x-auto rounded-xl border border-borderc">
            <table className="w-full text-left text-xs">
              <thead className="bg-elevated/70 font-mono text-[10px] uppercase text-txtsecondary">
                <tr>
                  <th className="px-3 py-2">Path</th>
                  <th className="px-3 py-2">Mode / ACL</th>
                  <th className="px-3 py-2">Owner</th>
                  <th className="px-3 py-2">Severity</th>
                  <th className="px-3 py-2">Finding &amp; Remediation</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-borderc">
                {rows.map((r, i) => (
                  <tr key={`${i}-${r.path}`}>
                    <td className="px-3 py-2 font-mono font-medium text-txtprimary">{r.path}</td>
                    <td className="px-3 py-2 font-mono text-txtsecondary">{r.mode}</td>
                    <td className="px-3 py-2 font-mono text-txtsecondary">{r.owner}</td>
                    <td className="px-3 py-2">
                      <SeverityBadge severity={r.risk} />
                    </td>
                    <td className="px-3 py-2 text-txtsecondary">
                      <div>{r.issue}</div>
                      {r.risk !== 'info' && (
                        <code className="text-[11px] font-mono text-sky-600 dark:text-sky-400">
                          Fix: {r.remediation}
                        </code>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="text-sm text-txtsecondary">
            Scan a path via the local Python Agent or click <strong>Load Sample Data</strong> to audit <code className="font-mono">ls -la</code> permissions offline.
          </p>
        )
      }
    />
  );
}
