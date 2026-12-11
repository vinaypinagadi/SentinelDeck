import { Upload } from 'lucide-react';
import { useState, type ChangeEvent } from 'react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { MODULE_MAP } from '../../data/modules';
import type { ScanFinding, Severity } from '../../db/types';
import { recordToolExecution } from '../../db/vaultService';
import { buildSamplePcapBytes } from '../../utils/binarySamples';
import { formatBytes } from '../../utils/crypto';

interface PcapSummary {
  fileName: string;
  fileSize: number;
  endianness: 'Little-Endian' | 'Big-Endian';
  version: string;
  packetCount: number;
  totalCapturedBytes: number;
  protocols: Array<{ protocol: string; count: number }>;
  topTalkers: Array<{ ip: string; packets: number; bytes: number }>;
  topPorts: Array<{ port: number; service: string; packets: number; suspicious: boolean }>;
  suspiciousFindings: ScanFinding[];
}

const PORT_SERVICE: Record<number, { name: string; suspicious: boolean }> = {
  22: { name: 'SSH', suspicious: false },
  23: { name: 'Telnet (Cleartext)', suspicious: true },
  53: { name: 'DNS', suspicious: false },
  80: { name: 'HTTP', suspicious: false },
  443: { name: 'HTTPS', suspicious: false },
  445: { name: 'SMB', suspicious: true },
  3389: { name: 'RDP', suspicious: true },
  4444: { name: 'Metasploit / C2 Shell', suspicious: true },
  8080: { name: 'HTTP-Alt / Proxy', suspicious: false },
};

function parsePcapBinary(bytes: Uint8Array, fileName: string): PcapSummary {
  if (bytes.length < 24) {
    throw new Error('File too small to be a valid .pcap capture.');
  }
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const magicBE = dv.getUint32(0, false);

  let littleEndian = false;
  if (magicBE === 0xd4c3b2a1 || magicBE === 0x4d3cb2a1) {
    littleEndian = true;
  } else if (magicBE === 0xa1b2c3d4 || magicBE === 0xa1b23c4d) {
    littleEndian = false;
  } else {
    throw new Error(`Unrecognized .pcap magic bytes (0x${magicBE.toString(16)}). Ensure standard libpcap format.`);
  }

  const verMajor = dv.getUint16(4, littleEndian);
  const verMinor = dv.getUint16(6, littleEndian);
  const linkType = dv.getUint32(20, littleEndian);

  const protoCounts = new Map<string, number>();
  const talkers = new Map<string, { packets: number; bytes: number }>();
  const dstPorts = new Map<number, number>();
  const allIps = new Set<string>();

  let offset = 24;
  let packetCount = 0;
  let totalCapturedBytes = 0;

  while (offset + 16 <= bytes.length) {
    const inclLen = dv.getUint32(offset + 8, littleEndian);
    const pktStart = offset + 16;
    if (inclLen === 0 || pktStart + inclLen > bytes.length) break;

    packetCount += 1;
    totalCapturedBytes += inclLen;

    // Decode Ethernet (1) -> IPv4
    if (linkType === 1 && inclLen >= 14) {
      const etherType = dv.getUint16(pktStart + 12, false);
      if (etherType === 0x0800 && inclLen >= 34) {
        const ipStart = pktStart + 14;
        const ihl = (bytes[ipStart] & 0x0f) * 4;
        const ipProto = bytes[ipStart + 9];
        const srcIp = `${bytes[ipStart + 12]}.${bytes[ipStart + 13]}.${bytes[ipStart + 14]}.${bytes[ipStart + 15]}`;
        const dstIp = `${bytes[ipStart + 16]}.${bytes[ipStart + 17]}.${bytes[ipStart + 18]}.${bytes[ipStart + 19]}`;
        allIps.add(srcIp);
        allIps.add(dstIp);

        const tSrc = talkers.get(srcIp) ?? { packets: 0, bytes: 0 };
        tSrc.packets += 1;
        tSrc.bytes += inclLen;
        talkers.set(srcIp, tSrc);

        const protoLabel =
          ipProto === 6 ? 'TCP' : ipProto === 17 ? 'UDP' : ipProto === 1 ? 'ICMP' : `IP(${ipProto})`;
        protoCounts.set(protoLabel, (protoCounts.get(protoLabel) ?? 0) + 1);

        const l4Start = ipStart + ihl;
        if ((ipProto === 6 || ipProto === 17) && l4Start + 4 <= pktStart + inclLen) {
          const dPort = dv.getUint16(l4Start + 2, false);
          dstPorts.set(dPort, (dstPorts.get(dPort) ?? 0) + 1);
        }
      } else if (etherType === 0x0806) {
        protoCounts.set('ARP', (protoCounts.get('ARP') ?? 0) + 1);
      } else if (etherType === 0x86dd) {
        protoCounts.set('IPv6', (protoCounts.get('IPv6') ?? 0) + 1);
      } else {
        protoCounts.set(`0x${etherType.toString(16)}`, (protoCounts.get(`0x${etherType.toString(16)}`) ?? 0) + 1);
      }
    }

    offset = pktStart + inclLen;
  }

  const protocols = Array.from(protoCounts.entries()).map(([protocol, count]) => ({ protocol, count }));
  const topTalkers = Array.from(talkers.entries())
    .map(([ip, v]) => ({ ip, ...v }))
    .sort((a, b) => b.packets - a.packets)
    .slice(0, 8);

  const topPorts = Array.from(dstPorts.entries())
    .map(([port, packets]) => {
      const meta = PORT_SERVICE[port];
      return {
        port,
        service: meta?.name ?? `Port ${port}`,
        packets,
        suspicious: Boolean(meta?.suspicious),
      };
    })
    .sort((a, b) => b.packets - a.packets)
    .slice(0, 8);

  const suspiciousFindings: ScanFinding[] = topPorts
    .filter((p) => p.suspicious)
    .map((p) => ({
      id: `pcap-port-${p.port}`,
      title: `Suspicious Destination Port Observed in PCAP: ${p.port} (${p.service})`,
      severity: p.port === 4444 || p.port === 23 ? 'critical' : 'high',
      detail: `${p.packets} packet(s) targeted ${p.service} (port ${p.port}) in ${fileName}.`,
      remediation: 'Inspect session payload and confirm whether outbound C2 or lateral movement occurred.',
    }));

  return {
    fileName,
    fileSize: bytes.length,
    endianness: littleEndian ? 'Little-Endian' : 'Big-Endian',
    version: `${verMajor}.${verMinor}`,
    packetCount,
    totalCapturedBytes,
    protocols,
    topTalkers,
    topPorts,
    suspiciousFindings,
  };
}

export function PacketCaptureSummary() {
  const mod = MODULE_MAP['20'];
  const [summary, setSummary] = useState<PcapSummary | null>(null);
  const [error, setError] = useState<string | null>(null);

  const analyzePcap = async (bytes: Uint8Array, fileName: string) => {
    setError(null);
    try {
      const parsed = parsePcapBinary(bytes, fileName);
      setSummary(parsed);

      const sev: Severity = parsed.suspiciousFindings.some((f) => f.severity === 'critical')
        ? 'critical'
        : parsed.suspiciousFindings.length > 0
          ? 'high'
          : 'info';

      await recordToolExecution({
        toolId: mod.id,
        toolName: mod.title,
        category: mod.pillarLabel,
        severity: sev,
        summary: `Parsed binary .pcap ${fileName} (${parsed.packetCount} packets, ${parsed.endianness}): ${parsed.suspiciousFindings.length} suspicious port finding(s).`,
        metrics: {
          packets: parsed.packetCount,
          capturedBytes: parsed.totalCapturedBytes,
          protocols: parsed.protocols.length,
          suspiciousPorts: parsed.suspiciousFindings.length,
        },
        findings: parsed.suspiciousFindings,
        extractedIndicators: parsed.topTalkers.map((t) => t.ip),
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to parse .pcap file.');
    }
  };

  const handleUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    if (!f) return;
    const bytes = new Uint8Array(await f.arrayBuffer());
    await analyzePcap(bytes, f.name);
    e.target.value = '';
  };

  return (
    <ToolShell
      module={mod}
      onLoadSample={() => void analyzePcap(buildSamplePcapBytes(), 'sample-c2-lateral-capture.pcap')}
      inputPanel={
        <div className="space-y-2">
          <label className="flex flex-col items-center justify-center rounded-xl border-2 border-dashed border-borderc bg-canvas/50 hover:border-sky-500/50 p-6 cursor-pointer transition-colors">
            <Upload className="w-7 h-7 text-sky-600 dark:text-sky-400 mb-2" />
            <span className="text-sm font-medium text-txtprimary">
              Upload binary <code className="font-mono">.pcap</code> capture for client-side header inspection
            </span>
            <span className="text-xs text-txtsecondary mt-1">
              Supports little-endian &amp; big-endian libpcap headers (Ethernet / IPv4 / TCP / UDP / ICMP)
            </span>
            <input type="file" accept=".pcap,.cap" className="hidden" onChange={(e) => void handleUpload(e)} />
          </label>
          {error && <p className="text-xs font-mono text-red-500">{error}</p>}
        </div>
      }
      resultsPanel={
        summary ? (
          <div className="space-y-5">
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
              <div className="p-4 rounded-xl border border-borderc bg-canvas/60">
                <div className="text-xs text-txtsecondary">Total Packets</div>
                <div className="mt-1 font-mono text-xl font-semibold text-txtprimary">{summary.packetCount}</div>
              </div>
              <div className="p-4 rounded-xl border border-borderc bg-canvas/60">
                <div className="text-xs text-txtsecondary">Captured Volume</div>
                <div className="mt-1 font-mono text-xl font-semibold text-txtprimary">
                  {formatBytes(summary.totalCapturedBytes)}
                </div>
              </div>
              <div className="p-4 rounded-xl border border-borderc bg-canvas/60">
                <div className="text-xs text-txtsecondary">PCAP Format</div>
                <div className="mt-1 font-mono text-sm font-semibold text-txtprimary">
                  v{summary.version} · {summary.endianness}
                </div>
              </div>
              <div className="p-4 rounded-xl border border-borderc bg-canvas/60">
                <div className="text-xs text-txtsecondary">Suspicious Ports</div>
                <div className="mt-1 font-mono text-xl font-semibold text-red-500">
                  {summary.suspiciousFindings.length}
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="p-4 rounded-xl border border-borderc bg-canvas/60 space-y-2">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-txtsecondary">
                  Protocol Breakdown
                </h4>
                <div className="h-52 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={summary.protocols}>
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.2)" />
                      <XAxis dataKey="protocol" tick={{ fontSize: 11, fill: '#94a3b8' }} />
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
                  Destination Ports &amp; Risk Flags
                </h4>
                <div className="overflow-x-auto">
                  <table className="w-full text-xs text-left">
                    <thead className="font-mono text-[10px] uppercase text-txtsecondary border-b border-borderc">
                      <tr>
                        <th className="py-1.5">Port</th>
                        <th className="py-1.5">Service</th>
                        <th className="py-1.5">Packets</th>
                        <th className="py-1.5">Risk</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-borderc">
                      {summary.topPorts.map((p) => (
                        <tr key={p.port}>
                          <td className="py-1.5 font-mono font-semibold text-txtprimary">{p.port}</td>
                          <td className="py-1.5 text-txtsecondary">{p.service}</td>
                          <td className="py-1.5 font-mono">{p.packets}</td>
                          <td className="py-1.5">
                            <SeverityBadge
                              severity={p.suspicious ? (p.port === 4444 || p.port === 23 ? 'critical' : 'high') : 'info'}
                              label={p.suspicious ? 'Suspicious' : 'Standard'}
                            />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>

            <div className="overflow-x-auto rounded-xl border border-borderc">
              <table className="w-full text-left text-xs">
                <thead className="bg-elevated/70 font-mono text-[10px] uppercase text-txtsecondary">
                  <tr>
                    <th className="px-3 py-2">Top Talker Source IP</th>
                    <th className="px-3 py-2">Packets</th>
                    <th className="px-3 py-2">Volume</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-borderc">
                  {summary.topTalkers.map((t) => (
                    <tr key={t.ip}>
                      <td className="px-3 py-2 font-mono font-medium text-txtprimary">{t.ip}</td>
                      <td className="px-3 py-2 font-mono">{t.packets}</td>
                      <td className="px-3 py-2 font-mono text-txtsecondary">{formatBytes(t.bytes)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        ) : (
          <p className="text-sm text-txtsecondary">
            Upload a <code className="font-mono">.pcap</code> file or click <strong>Load Sample Data</strong> to dissect binary packet headers.
          </p>
        )
      }
    />
  );
}
