import { useLiveQuery } from 'dexie-react-hooks';
import { CheckCircle2, Cpu, Radar, Trash2 } from 'lucide-react';
import { useState } from 'react';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { useAgent } from '../../context/AgentContext';
import { MODULE_MAP } from '../../data/modules';
import { SAMPLE_LAN_ARP } from '../../data/samples';
import { db } from '../../db/database';
import type { ScanFinding } from '../../db/types';
import { recordToolExecution, upsertTrackedAsset } from '../../db/vaultService';

interface LanHost {
  ip: string;
  mac: string;
  hostname: string;
  isNew: boolean;
  macChanged: boolean;
}

function parseArpOrNmap(raw: string): Array<{ ip: string; mac: string; hostname: string }> {
  const results: Array<{ ip: string; mac: string; hostname: string }> = [];
  const seen = new Set<string>();

  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || /^Interface:/i.test(trimmed)) continue;
    const ipMatch = trimmed.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
    const macMatch = trimmed.match(/\b([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\b/);
    if (!ipMatch) continue;
    const ip = ipMatch[1];
    if (ip.endsWith('.255') || ip.startsWith('224.') || ip === '255.255.255.255') continue;
    const mac = macMatch ? macMatch[1].toLowerCase().replace(/-/g, ':') : 'unknown';
    const hostMatch = line.match(/\b([a-zA-Z0-9._-]+\.(?:lan|local|internal)|unknown-[a-zA-Z0-9_-]+)\b/i);
    const hostname = hostMatch?.[1] ?? 'unlabeled-host';

    if (!seen.has(ip)) {
      seen.add(ip);
      results.push({ ip, mac, hostname });
    }
  }
  return results;
}

export function HomeNetworkInventory() {
  const mod = MODULE_MAP['19'];
  const { online, requestAgent } = useAgent();
  const [rawScan, setRawScan] = useState('');
  const [hosts, setHosts] = useState<LanHost[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const savedDevices =
    useLiveQuery(() => db.tracked_assets.where('assetType').equals('lan_device').toArray(), []) ?? [];

  const diffAndRecord = async (
    discovered: Array<{ ip: string; mac: string; hostname: string }>,
    source: string
  ) => {
    const existing = await db.tracked_assets.where('assetType').equals('lan_device').toArray();
    const byIp = new Map(existing.map((e) => [e.identifier, e]));

    const rows: LanHost[] = [];
    const findings: ScanFinding[] = [];

    for (const d of discovered) {
      const known = byIp.get(d.ip);
      const knownMac = known?.metadata?.mac ? String(known.metadata.mac) : null;
      const isNew = !known;
      const macChanged = Boolean(known && knownMac && d.mac !== 'unknown' && knownMac !== d.mac);

      rows.push({ ...d, isNew, macChanged });

      if (isNew || macChanged) {
        findings.push({
          id: `lan-${d.ip}-${d.mac}`,
          title: macChanged
            ? `ARP/MAC Address Change on ${d.ip}`
            : `Rogue / Newly Discovered LAN Device: ${d.ip} (${d.hostname})`,
          severity: macChanged ? 'critical' : 'high',
          detail: macChanged
            ? `Expected MAC ${knownMac}, observed ${d.mac}. Potential ARP spoofing or host replacement.`
            : `Unregistered device MAC ${d.mac} appeared on LAN (${d.hostname}).`,
          indicator: d.ip,
          remediation: 'Verify device ownership in DHCP leases or isolate port if unauthorized.',
        });
      }
    }

    setHosts(rows);
    const rogueCount = rows.filter((r) => r.isNew || r.macChanged).length;

    await recordToolExecution({
      toolId: mod.id,
      toolName: mod.title,
      category: mod.pillarLabel,
      severity: rows.some((r) => r.macChanged)
        ? 'critical'
        : rogueCount > 0
          ? 'high'
          : 'info',
      summary: `${source}: Discovered ${rows.length} LAN host(s); ${rogueCount} new/rogue device(s) flagged.`,
      metrics: {
        discoveredHosts: rows.length,
        knownHosts: rows.length - rogueCount,
        rogueHosts: rogueCount,
      },
      findings,
      extractedIndicators: rows.map((r) => r.ip),
    });
  };

  const scanViaAgent = async () => {
    setBusy(true);
    setError(null);
    try {
      const data = await requestAgent<{
        devices: Array<{ ip: string; mac: string; hostname: string }>;
      }>('/api/network');
      await diffAndRecord(data.devices, 'Python Agent LAN Scan');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Network scan failed.');
    } finally {
      setBusy(false);
    }
  };

  const approveHost = async (h: LanHost) => {
    await upsertTrackedAsset({
      assetType: 'lan_device',
      identifier: h.ip,
      status: 'Trusted',
      metadata: { mac: h.mac, hostname: h.hostname },
      updatedAt: new Date().toISOString(),
    });
    setHosts((prev) =>
      prev ? prev.map((x) => (x.ip === h.ip ? { ...x, isNew: false, macChanged: false } : x)) : prev
    );
  };

  const handleLoadSample = async () => {
    // Ensure 3 baseline known LAN devices exist so diff shows 3 Trusted + 2 Rogue
    const baseline = [
      { ip: '10.0.14.1', mac: '00:11:22:33:44:01', hostname: 'gateway-router.lan' },
      { ip: '10.0.14.10', mac: '00:11:22:33:44:10', hostname: 'nas-storage.lan' },
      { ip: '10.0.14.25', mac: 'a4:83:e7:19:8c:02', hostname: 'workstation-mac.lan' },
    ];
    for (const b of baseline) {
      await upsertTrackedAsset({
        assetType: 'lan_device',
        identifier: b.ip,
        status: 'Trusted',
        metadata: { mac: b.mac, hostname: b.hostname },
        updatedAt: new Date().toISOString(),
      });
    }
    setRawScan(SAMPLE_LAN_ARP);
    const parsed = parseArpOrNmap(SAMPLE_LAN_ARP);
    await diffAndRecord(parsed, 'Sample ARP Scan');
  };

  return (
    <ToolShell
      module={mod}
      onLoadSample={() => void handleLoadSample()}
      inputPanel={
        <div className="space-y-4">
          {online && (
            <div className="flex items-center justify-between p-3.5 rounded-xl border border-sky-500/30 bg-sky-500/5">
              <span className="text-xs text-txtprimary">
                Python Agent online — enumerate active ARP neighbors on your local subnet.
              </span>
              <button
                type="button"
                disabled={busy}
                onClick={() => void scanViaAgent()}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
              >
                <Cpu className="w-3.5 h-3.5" />
                {busy ? 'Discovering...' : 'Discover LAN Hosts'}
              </button>
            </div>
          )}

          <div className="space-y-2">
            <label className="text-xs text-txtsecondary block">
              Paste <code className="font-mono">arp -a</code> or <code className="font-mono">nmap -sn 192.168.1.0/24</code> output (Offline Mode):
            </label>
            <textarea
              rows={5}
              value={rawScan}
              onChange={(e) => setRawScan(e.target.value)}
              placeholder="Paste arp -a or nmap -sn output..."
              className="sd-input w-full rounded-xl p-3 font-mono text-xs"
            />
            <div className="flex justify-end">
              <button
                type="button"
                disabled={!rawScan.trim()}
                onClick={() => {
                  const parsed = parseArpOrNmap(rawScan);
                  if (parsed.length === 0) {
                    setError('No IPv4/MAC entries detected.');
                    return;
                  }
                  setError(null);
                  void diffAndRecord(parsed, 'Offline ARP/Nmap');
                }}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
              >
                <Radar className="w-3.5 h-3.5" />
                Diff Against Known Devices
              </button>
            </div>
          </div>
          {error && <p className="text-xs font-mono text-red-500">{error}</p>}
        </div>
      }
      resultsPanel={
        <div className="space-y-5">
          {hosts ? (
            <div className="overflow-x-auto rounded-xl border border-borderc">
              <table className="w-full text-left text-xs">
                <thead className="bg-elevated/70 font-mono text-[10px] uppercase text-txtsecondary">
                  <tr>
                    <th className="px-3 py-2">IP Address</th>
                    <th className="px-3 py-2">MAC Address</th>
                    <th className="px-3 py-2">Hostname</th>
                    <th className="px-3 py-2">Status</th>
                    <th className="px-3 py-2 text-right">Baseline</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-borderc">
                  {hosts.map((h) => (
                    <tr key={h.ip}>
                      <td className="px-3 py-2 font-mono font-medium text-txtprimary">{h.ip}</td>
                      <td className="px-3 py-2 font-mono text-txtsecondary">{h.mac}</td>
                      <td className="px-3 py-2 font-mono text-txtsecondary">{h.hostname}</td>
                      <td className="px-3 py-2">
                        <SeverityBadge
                          severity={h.macChanged ? 'critical' : h.isNew ? 'high' : 'info'}
                          label={h.macChanged ? 'MAC Spoof Risk' : h.isNew ? 'New / Rogue' : 'Known Asset'}
                        />
                      </td>
                      <td className="px-3 py-2 text-right">
                        {(h.isNew || h.macChanged) && (
                          <button
                            type="button"
                            onClick={() => void approveHost(h)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-[11px] font-medium border border-borderc bg-surface hover:bg-elevated text-emerald-600 dark:text-emerald-400 cursor-pointer"
                          >
                            <CheckCircle2 className="w-3 h-3" />
                            Trust Device
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="text-sm text-txtsecondary">
              Scan your LAN or click <strong>Load Sample Data</strong> to compare ARP neighbors against tracked devices.
            </p>
          )}

          {savedDevices.length > 0 && (
            <div className="space-y-2 pt-3 border-t border-borderc">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-txtsecondary">
                Trusted LAN Baseline ({savedDevices.length})
              </h4>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                {savedDevices.map((d) => (
                  <div
                    key={d.id}
                    className="p-2.5 rounded-lg border border-borderc bg-canvas/50 flex items-center justify-between text-xs font-mono"
                  >
                    <div className="min-w-0">
                      <div className="text-txtprimary font-semibold">{d.identifier}</div>
                      <div className="text-[11px] text-txtsecondary truncate">
                        {String(d.metadata?.mac ?? '')} · {String(d.metadata?.hostname ?? '')}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => d.id && void db.tracked_assets.delete(d.id)}
                      className="p-1 text-txtsecondary hover:text-red-500 cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      }
    />
  );
}
