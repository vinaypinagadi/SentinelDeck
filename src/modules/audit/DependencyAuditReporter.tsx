import { PackageSearch, Upload } from 'lucide-react';
import { useMemo, useState, type ChangeEvent } from 'react';
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { MODULE_MAP } from '../../data/modules';
import { SAMPLE_NPM_AUDIT_JSON } from '../../data/samples';
import type { ScanFinding, Severity } from '../../db/types';
import { recordToolExecution } from '../../db/vaultService';

interface AuditRow {
  pkg: string;
  severity: Severity;
  title: string;
  range: string;
  fixCommand: string;
}

const COLORS: Record<Severity, string> = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#f59e0b',
  low: '#3b82f6',
  info: '#10b981',
};

function normalizeSev(raw: string): Severity {
  const s = raw.toLowerCase();
  if (s.includes('crit')) return 'critical';
  if (s.includes('high')) return 'high';
  if (s.includes('mod') || s.includes('med')) return 'medium';
  if (s.includes('low')) return 'low';
  return 'info';
}

function parseDependencyInput(text: string): AuditRow[] {
  const trimmed = text.trim();
  const rows: AuditRow[] = [];

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    const json = JSON.parse(trimmed) as Record<string, unknown>;

    // npm audit v2
    if (json.vulnerabilities && typeof json.vulnerabilities === 'object') {
      for (const [pkg, rawVal] of Object.entries(
        json.vulnerabilities as Record<string, Record<string, unknown>>
      )) {
        const sev = normalizeSev(String(rawVal.severity ?? 'medium'));
        const viaList = Array.isArray(rawVal.via) ? rawVal.via : [];
        const firstObj = viaList.find((v) => typeof v === 'object' && v !== null) as
          | Record<string, unknown>
          | undefined;
        const title = firstObj?.title ? String(firstObj.title) : `Vulnerability in ${pkg}`;
        const fixObj = rawVal.fixAvailable;
        let fixCommand = `npm update ${pkg}`;
        if (fixObj && typeof fixObj === 'object' && 'version' in fixObj) {
          fixCommand = `npm install ${pkg}@${String((fixObj as Record<string, unknown>).version)}`;
        }
        rows.push({
          pkg,
          severity: sev,
          title,
          range: String(rawVal.range ?? '*'),
          fixCommand,
        });
      }
      return rows;
    }

    // pip-audit JSON ({ dependencies: [...] } or [...])
    const pipList = Array.isArray(json)
      ? json
      : Array.isArray(json.dependencies)
        ? (json.dependencies as Array<Record<string, unknown>>)
        : null;
    if (pipList) {
      for (const item of pipList) {
        const name = String(item.name ?? 'package');
        const ver = String(item.version ?? '');
        const vulns = Array.isArray(item.vulns) ? (item.vulns as Array<Record<string, unknown>>) : [];
        for (const v of vulns) {
          const fixVersions = Array.isArray(v.fix_versions) ? v.fix_versions : [];
          rows.push({
            pkg: name,
            severity: normalizeSev(String(v.severity ?? 'high')),
            title: `${String(v.id ?? 'CVE')} — ${String(v.description ?? 'Known Python vulnerability').slice(0, 120)}`,
            range: ver || '*',
            fixCommand: fixVersions.length
              ? `pip install "${name}>=${String(fixVersions[0])}"`
              : `pip install --upgrade ${name}`,
          });
        }
      }
      return rows;
    }

    // package.json manifest check
    const deps = {
      ...((json.dependencies as Record<string, string>) ?? {}),
      ...((json.devDependencies as Record<string, string>) ?? {}),
    };
    for (const [pkg, ver] of Object.entries(deps)) {
      const unpinned = ver === '*' || ver === 'latest' || ver.startsWith('http://');
      rows.push({
        pkg,
        severity: unpinned ? 'medium' : 'info',
        title: unpinned ? 'Unpinned / floating dependency version' : 'Pinned dependency inventory',
        range: ver,
        fixCommand: unpinned ? `Pin exact semver for ${pkg}` : 'Monitor via npm audit',
      });
    }
    return rows;
  }

  // requirements.txt lines
  for (const line of trimmed.split(/\r?\n/)) {
    const clean = line.trim();
    if (!clean || clean.startsWith('#')) continue;
    const unpinned = !clean.includes('==');
    const pkg = clean.split(/[<>=!~]/)[0].trim();
    rows.push({
      pkg,
      severity: unpinned ? 'low' : 'info',
      title: unpinned ? 'Unpinned Python requirement (no == hash/version lock)' : 'Pinned requirement',
      range: clean,
      fixCommand: unpinned ? `Pin version with ${pkg}==<version>` : 'Verify with pip-audit',
    });
  }
  return rows;
}

export function DependencyAuditReporter() {
  const mod = MODULE_MAP['22'];
  const [rawInput, setRawInput] = useState('');
  const [rows, setRows] = useState<AuditRow[] | null>(null);
  const [filterSev, setFilterSev] = useState<string>('all');
  const [error, setError] = useState<string | null>(null);

  const runAudit = async (text: string) => {
    setError(null);
    try {
      const parsed = parseDependencyInput(text);
      if (parsed.length === 0) {
        setError('No vulnerabilities or dependency entries detected.');
        return;
      }
      setRows(parsed);

      const findings: ScanFinding[] = parsed
        .filter((r) => r.severity === 'critical' || r.severity === 'high' || r.severity === 'medium')
        .map((r, i) => ({
          id: `dep-${i}-${r.pkg}`,
          title: `Vulnerable Dependency: ${r.pkg} (${r.range})`,
          severity: r.severity,
          detail: r.title,
          remediation: r.fixCommand,
        }));

      const topSev: Severity = parsed.some((r) => r.severity === 'critical')
        ? 'critical'
        : parsed.some((r) => r.severity === 'high')
          ? 'high'
          : parsed.some((r) => r.severity === 'medium')
            ? 'medium'
            : 'info';

      await recordToolExecution({
        toolId: mod.id,
        toolName: mod.title,
        category: mod.pillarLabel,
        severity: topSev,
        summary: `Audited ${parsed.length} dependency item(s): ${parsed.filter((r) => r.severity === 'critical' || r.severity === 'high').length} Critical/High CVEs.`,
        metrics: {
          packagesAnalyzed: parsed.length,
          criticalCount: parsed.filter((r) => r.severity === 'critical').length,
          highCount: parsed.filter((r) => r.severity === 'high').length,
        },
        findings,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to parse audit JSON.');
    }
  };

  const chartData = useMemo(() => {
    if (!rows) return [];
    const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const r of rows) counts[r.severity] += 1;
    return (Object.keys(counts) as Severity[])
      .filter((k) => counts[k] > 0)
      .map((k) => ({ name: k.toUpperCase(), value: counts[k], color: COLORS[k] }));
  }, [rows]);

  const filtered = useMemo(() => {
    if (!rows) return [];
    if (filterSev === 'all') return rows;
    return rows.filter((r) => r.severity === filterSev);
  }, [rows, filterSev]);

  const handleUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    if (!f) return;
    const text = await f.text();
    setRawInput(text);
    await runAudit(text);
    e.target.value = '';
  };

  return (
    <ToolShell
      module={mod}
      onLoadSample={() => {
        setRawInput(SAMPLE_NPM_AUDIT_JSON);
        void runAudit(SAMPLE_NPM_AUDIT_JSON);
      }}
      inputPanel={
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs text-txtsecondary">
              Paste <code className="font-mono">npm audit --json</code>, <code className="font-mono">pip-audit -f json</code>, <code className="font-mono">package.json</code>, or <code className="font-mono">requirements.txt</code>.
            </span>
            <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-borderc bg-surface hover:bg-elevated text-txtprimary cursor-pointer">
              <Upload className="w-3.5 h-3.5" />
              Upload Audit / Manifest
              <input type="file" accept=".json,.txt" className="hidden" onChange={(e) => void handleUpload(e)} />
            </label>
          </div>
          <textarea
            rows={6}
            value={rawInput}
            onChange={(e) => setRawInput(e.target.value)}
            placeholder="Paste npm audit --json or pip-audit output..."
            className="sd-input w-full rounded-xl p-3 font-mono text-xs"
          />
          {error && <p className="text-xs font-mono text-red-500">{error}</p>}
          <div className="flex justify-end">
            <button
              type="button"
              disabled={!rawInput.trim()}
              onClick={() => void runAudit(rawInput)}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
            >
              <PackageSearch className="w-3.5 h-3.5" />
              Generate Vulnerability Report
            </button>
          </div>
        </div>
      }
      resultsPanel={
        rows ? (
          <div className="space-y-5">
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 items-center">
              <div className="h-52 rounded-xl border border-borderc bg-canvas/60 p-2">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={chartData}
                      dataKey="value"
                      nameKey="name"
                      innerRadius={45}
                      outerRadius={75}
                      paddingAngle={3}
                    >
                      {chartData.map((d) => (
                        <Cell key={d.name} fill={d.color} />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0f172a',
                        border: '1px solid #1e293b',
                        borderRadius: '0.5rem',
                        color: '#f8fafc',
                        fontSize: '12px',
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="lg:col-span-2 space-y-3">
                <div className="flex flex-wrap gap-1.5">
                  {['all', 'critical', 'high', 'medium', 'low', 'info'].map((sev) => (
                    <button
                      key={sev}
                      type="button"
                      onClick={() => setFilterSev(sev)}
                      className={`px-3 py-1 rounded-full text-xs font-medium border cursor-pointer ${
                        filterSev === sev
                          ? 'bg-sky-600 text-white border-sky-600'
                          : 'bg-surface border-borderc text-txtsecondary hover:text-txtprimary'
                      }`}
                    >
                      {sev.toUpperCase()}
                    </button>
                  ))}
                </div>
                <div className="overflow-x-auto rounded-xl border border-borderc">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-elevated/70 font-mono text-[10px] uppercase text-txtsecondary">
                      <tr>
                        <th className="px-3 py-2">Package</th>
                        <th className="px-3 py-2">Severity</th>
                        <th className="px-3 py-2">Advisory</th>
                        <th className="px-3 py-2">Upgrade Command</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-borderc">
                      {filtered.map((r, i) => (
                        <tr key={`${i}-${r.pkg}`}>
                          <td className="px-3 py-2 font-mono font-medium text-txtprimary">
                            {r.pkg} <span className="text-txtsecondary">({r.range})</span>
                          </td>
                          <td className="px-3 py-2">
                            <SeverityBadge severity={r.severity} />
                          </td>
                          <td className="px-3 py-2 text-txtsecondary">{r.title}</td>
                          <td className="px-3 py-2 font-mono text-[11px] text-sky-600 dark:text-sky-400">
                            {r.fixCommand}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          </div>
        ) : (
          <p className="text-sm text-txtsecondary">
            Paste audit JSON or click <strong>Load Sample Data</strong> to inspect CVE breakdown and upgrade steps.
          </p>
        )
      }
    />
  );
}
