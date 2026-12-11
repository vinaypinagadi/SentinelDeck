import { Cpu, Network } from 'lucide-react';
import { useState } from 'react';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { useAgent } from '../../context/AgentContext';
import { MODULE_MAP } from '../../data/modules';
import { SAMPLE_NETSTAT_OUTPUT } from '../../data/samples';
import type { ScanFinding, Severity } from '../../db/types';
import { recordToolExecution, upsertTrackedAsset } from '../../db/vaultService';

interface PortEntry {
  proto: string;
  bindAddress: string;
  port: number;
  pid: string;
  process: string;
  exposed: boolean;
  severity: Severity;
  note: string;
}

const HIGH_RISK_PORTS = new Set([21, 23, 445, 1433, 3306, 3389, 5432, 6379, 27017]);

function classifyPort(port: number, bindAddress: string): { exposed: boolean; severity: Severity; note: string } {
  const exposed =
    bindAddress === '0.0.0.0' ||
    bindAddress === '::' ||
    bindAddress === '*' ||
    bindAddress === '[::]';
  if (exposed && HIGH_RISK_PORTS.has(port)) {
    return {
      exposed: true,
      severity: 'high',
      note: `Sensitive service port ${port} exposed on all interfaces (${bindAddress})`,
    };
  }
  if (exposed) {
    return {
      exposed: true,
      severity: 'medium',
      note: `Listening on all network interfaces (${bindAddress})`,
    };
  }
  return {
    exposed: false,
    severity: 'info',
    note: 'Loopback-only bind',
  };
}

function parseNetstatOrSs(raw: string): PortEntry[] {
  const lines = raw.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const out: PortEntry[] = [];

  for (const line of lines) {
    if (/^(Active|Proto|Netid)/i.test(line)) continue;
    const cols = line.split(/\s+/);
    if (cols.length < 4) continue;

    // Windows netstat -ano or ss -tulnp
    const proto = cols[0].toUpperCase();
    if (!['TCP', 'UDP', 'TCP6', 'UDP6'].includes(proto)) continue;

    const localCol = cols.find((c) => /:\d+$/.test(c)) ?? cols[1];
    const lastColon = localCol.lastIndexOf(':');
    if (lastColon === -1) continue;
    const bindAddress = localCol.slice(0, lastColon);
    const port = Number(localCol.slice(lastColon + 1));
    if (!Number.isFinite(port)) continue;

    const pid = cols.find((c) => /^\d+$/.test(c)) ?? '—';
    const lastCol = cols[cols.length - 1];
    const process =
      lastCol !== pid && !/LISTENING|LISTEN|\*/i.test(lastCol)
        ? lastCol.replace(/^users:\(\("|"\)\)$/g, '')
        : 'unknown';

    const cls = classifyPort(port, bindAddress);
    out.push({ proto, bindAddress, port, pid, process, ...cls });
  }
  return out;
}

export function LocalPortInventory() {
  const mod = MODULE_MAP['18'];
  const { online, requestAgent } = useAgent();
  const [rawText, setRawText] = useState('');
  const [ports, setPorts] = useState<PortEntry[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const persistPorts = async (entries: PortEntry[], source: string) => {
    const exposed = entries.filter((p) => p.exposed);
    const findings: ScanFinding[] = exposed
      .filter((p) => p.severity === 'high')
      .map((p) => ({
        id: `port-exp-${p.proto}-${p.port}`,
        title: `Exposed Sensitive Port ${p.port}/${p.proto} (${p.process})`,
        severity: 'high',
        detail: p.note,
        indicator: `${p.bindAddress}:${p.port}`,
        remediation: 'Bind service to 127.0.0.1 or restrict ingress via host firewall.',
      }));

    for (const p of exposed.slice(0, 10)) {
      await upsertTrackedAsset({
        assetType: 'port',
        identifier: `${p.proto}:${p.port} (${p.process})`,
        status: p.severity === 'high' ? 'Exposed Sensitive' : 'Exposed',
        metadata: { bindAddress: p.bindAddress, pid: p.pid },
        updatedAt: new Date().toISOString(),
      });
    }

    await recordToolExecution({
      toolId: mod.id,
      toolName: mod.title,
      category: mod.pillarLabel,
      severity: findings.length > 0 ? 'high' : exposed.length > 0 ? 'medium' : 'info',
      summary: `${source}: Enumerated ${entries.length} listening socket(s); ${exposed.length} bound to 0.0.0.0/::.`,
      metrics: {
        listeningSockets: entries.length,
        exposedBinds: exposed.length,
        highRiskPorts: findings.length,
      },
      findings,
    });
  };

  const scanViaAgent = async () => {
    setBusy(true);
    setError(null);
    try {
      const data = await requestAgent<{
        ports: Array<{ proto: string; bindAddress: string; port: number; pid: number | string; process: string }>;
      }>('/api/ports');
      const mapped = data.ports.map((p) => ({
        proto: p.proto,
        bindAddress: p.bindAddress,
        port: p.port,
        pid: String(p.pid),
        process: p.process,
        ...classifyPort(p.port, p.bindAddress),
      }));
      setPorts(mapped);
      await persistPorts(mapped, 'Python Agent psutil');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Port inventory failed.');
    } finally {
      setBusy(false);
    }
  };

  const parseOffline = async (text: string) => {
    setError(null);
    const parsed = parseNetstatOrSs(text);
    if (parsed.length === 0) {
      setError('No listening TCP/UDP socket lines recognized.');
      return;
    }
    setPorts(parsed);
    await persistPorts(parsed, 'Offline netstat/ss');
  };

  return (
    <ToolShell
      module={mod}
      onLoadSample={() => {
        setRawText(SAMPLE_NETSTAT_OUTPUT);
        void parseOffline(SAMPLE_NETSTAT_OUTPUT);
      }}
      inputPanel={
        <div className="space-y-4">
          {online && (
            <div className="flex items-center justify-between p-3.5 rounded-xl border border-sky-500/30 bg-sky-500/5">
              <span className="text-xs text-txtprimary">
                Local Python Agent detected — query live OS sockets via <code className="font-mono">psutil</code>.
              </span>
              <button
                type="button"
                disabled={busy}
                onClick={() => void scanViaAgent()}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
              >
                <Cpu className="w-3.5 h-3.5" />
                {busy ? 'Scanning...' : 'Scan Live Ports'}
              </button>
            </div>
          )}

          <div className="space-y-2">
            <label className="text-xs text-txtsecondary block">
              Paste <code className="font-mono">netstat -ano</code> or <code className="font-mono">ss -tulnp</code> output (Offline Mode):
            </label>
            <textarea
              rows={6}
              value={rawText}
              onChange={(e) => setRawText(e.target.value)}
              placeholder="Paste netstat -ano or ss -tulnp output..."
              className="sd-input w-full rounded-xl p-3 font-mono text-xs"
            />
            <div className="flex justify-end">
              <button
                type="button"
                disabled={!rawText.trim()}
                onClick={() => void parseOffline(rawText)}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
              >
                <Network className="w-3.5 h-3.5" />
                Parse Listening Ports
              </button>
            </div>
          </div>
          {error && <p className="text-xs font-mono text-red-500">{error}</p>}
        </div>
      }
      resultsPanel={
        ports ? (
          <div className="overflow-x-auto rounded-xl border border-borderc">
            <table className="w-full text-left text-xs">
              <thead className="bg-elevated/70 font-mono text-[10px] uppercase text-txtsecondary">
                <tr>
                  <th className="px-3 py-2">Proto</th>
                  <th className="px-3 py-2">Bind Address</th>
                  <th className="px-3 py-2">Port</th>
                  <th className="px-3 py-2">PID / Process</th>
                  <th className="px-3 py-2">Exposure</th>
                  <th className="px-3 py-2">Assessment</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-borderc">
                {ports.map((p, idx) => (
                  <tr key={`${idx}-${p.proto}-${p.port}`}>
                    <td className="px-3 py-2 font-mono">{p.proto}</td>
                    <td className="px-3 py-2 font-mono text-txtprimary">{p.bindAddress}</td>
                    <td className="px-3 py-2 font-mono font-semibold text-sky-600 dark:text-sky-400">
                      {p.port}
                    </td>
                    <td className="px-3 py-2 font-mono text-txtsecondary">
                      {p.pid} · {p.process}
                    </td>
                    <td className="px-3 py-2">
                      <SeverityBadge
                        severity={p.severity}
                        label={p.exposed ? 'All Interfaces' : 'Loopback'}
                      />
                    </td>
                    <td className="px-3 py-2 text-txtsecondary">{p.note}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="text-sm text-txtsecondary">
            Scan local sockets via Python Agent or click <strong>Load Sample Data</strong> to audit exposed ports.
          </p>
        )
      }
    />
  );
}
