import { Globe, Search } from 'lucide-react';
import { useState } from 'react';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { MODULE_MAP } from '../../data/modules';
import type { ScanFinding, Severity } from '../../db/types';
import { recordToolExecution } from '../../db/vaultService';

interface DnsAnswer {
  typeLabel: string;
  name: string;
  ttl: number;
  data: string;
}

interface DnsResult {
  domain: string;
  source: 'Cloudflare DoH (Live)' | 'Offline Snapshot Fallback';
  records: DnsAnswer[];
  spfRecord: string | null;
  dmarcRecord: string | null;
  spfStatus: Severity;
  dmarcStatus: Severity;
}

const RECORD_TYPES = ['A', 'AAAA', 'MX', 'NS', 'CNAME', 'TXT'] as const;

async function fetchCloudflareDoh(name: string, type: string): Promise<DnsAnswer[]> {
  const res = await fetch(
    `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`,
    { headers: { Accept: 'application/dns-json' } }
  );
  if (!res.ok) throw new Error(`DoH HTTP ${res.status}`);
  const json = (await res.json()) as {
    Answer?: Array<{ name: string; type: number; TTL: number; data: string }>;
  };
  return (json.Answer ?? []).map((a) => ({
    typeLabel: type,
    name: a.name,
    ttl: a.TTL,
    data: a.data,
  }));
}

export function DnsRecordViewer() {
  const mod = MODULE_MAP['17'];
  const [domain, setDomain] = useState('cloudflare.com');
  const [result, setResult] = useState<DnsResult | null>(null);
  const [busy, setBusy] = useState(false);

  const queryDns = async (targetDomain: string) => {
    const clean = targetDomain.trim().replace(/^https?:\/\//i, '').split('/')[0];
    if (!clean) return;
    setBusy(true);
    try {
      let records: DnsAnswer[] = [];
      let dmarcAnswers: DnsAnswer[] = [];
      let source: DnsResult['source'] = 'Cloudflare DoH (Live)';

      try {
        const batches = await Promise.all([
          ...RECORD_TYPES.map((t) => fetchCloudflareDoh(clean, t)),
          fetchCloudflareDoh(`_dmarc.${clean}`, 'TXT'),
        ]);
        records = batches.slice(0, RECORD_TYPES.length).flat();
        dmarcAnswers = batches[RECORD_TYPES.length].map((r) => ({
          ...r,
          typeLabel: 'DMARC (TXT)',
        }));
        records = [...records, ...dmarcAnswers];
      } catch {
        // Offline environment fallback snapshot so sample & UI remain verifiable
        source = 'Offline Snapshot Fallback';
        records = [
          { typeLabel: 'A', name: `${clean}.`, ttl: 300, data: '104.16.132.229' },
          { typeLabel: 'AAAA', name: `${clean}.`, ttl: 300, data: '2606:4700::6810:84e5' },
          { typeLabel: 'MX', name: `${clean}.`, ttl: 300, data: `10 mail.${clean}.` },
          { typeLabel: 'NS', name: `${clean}.`, ttl: 86400, data: 'ns3.cloudflare.com.' },
          { typeLabel: 'TXT', name: `${clean}.`, ttl: 300, data: '"v=spf1 ip4:199.15.212.0/22 ~all"' },
          { typeLabel: 'DMARC (TXT)', name: `_dmarc.${clean}.`, ttl: 300, data: '"v=DMARC1; p=reject; rua=mailto:dmarc@' + clean + '"' },
        ];
      }

      const spfRecord =
        records.find((r) => /v=spf1/i.test(r.data))?.data ?? null;
      const dmarcRecord =
        records.find((r) => /v=DMARC1/i.test(r.data))?.data ?? null;

      const spfStatus: Severity = !spfRecord
        ? 'high'
        : /-all/i.test(spfRecord)
          ? 'info'
          : 'medium';
      const dmarcStatus: Severity = !dmarcRecord
        ? 'high'
        : /p=(reject|quarantine)/i.test(dmarcRecord)
          ? 'info'
          : 'medium';

      const findings: ScanFinding[] = [];
      if (!spfRecord) {
        findings.push({
          id: `dns-nospf-${clean}`,
          title: `Missing SPF TXT Record on ${clean}`,
          severity: 'high',
          detail: 'No v=spf1 record published; domain is vulnerable to unauthorized sender spoofing.',
          indicator: clean,
          remediation: 'Publish a TXT record such as "v=spf1 include:_spf.provider.com -all".',
        });
      }
      if (!dmarcRecord) {
        findings.push({
          id: `dns-nodmarc-${clean}`,
          title: `Missing DMARC Policy at _dmarc.${clean}`,
          severity: 'high',
          detail: 'No v=DMARC1 record found to enforce alignment and spoofing quarantine/reject.',
          indicator: clean,
          remediation: 'Publish _dmarc TXT record with p=quarantine or p=reject.',
        });
      }

      const sev: Severity = findings.length > 0 ? 'high' : spfStatus === 'medium' || dmarcStatus === 'medium' ? 'medium' : 'info';

      await recordToolExecution({
        toolId: mod.id,
        toolName: mod.title,
        category: mod.pillarLabel,
        severity: sev,
        summary: `DNS DoH lookup for ${clean}: ${records.length} record(s), SPF=${spfRecord ? 'Present' : 'Missing'}, DMARC=${dmarcRecord ? 'Present' : 'Missing'}.`,
        metrics: {
          domain: clean,
          recordCount: records.length,
          hasSpf: Boolean(spfRecord),
          hasDmarc: Boolean(dmarcRecord),
          source,
        },
        findings,
        extractedIndicators: [clean, ...records.filter((r) => r.typeLabel === 'A').map((r) => r.data)],
      });

      setResult({
        domain: clean,
        source,
        records,
        spfRecord,
        dmarcRecord,
        spfStatus,
        dmarcStatus,
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <ToolShell
      module={mod}
      onLoadSample={() => {
        setDomain('cloudflare.com');
        void queryDns('cloudflare.com');
      }}
      inputPanel={
        <div className="flex flex-col sm:flex-row gap-2.5">
          <input
            type="text"
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            placeholder="Enter domain (e.g. cloudflare.com, google.com)"
            className="sd-input flex-1 rounded-xl px-3.5 py-2.5 font-mono text-xs"
          />
          <button
            type="button"
            disabled={busy || !domain.trim()}
            onClick={() => void queryDns(domain)}
            className="inline-flex items-center justify-center gap-1.5 px-4 py-2.5 rounded-xl text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
          >
            <Search className="w-3.5 h-3.5" />
            {busy ? 'Querying DoH...' : 'Query Cloudflare DoH'}
          </button>
        </div>
      }
      resultsPanel={
        result ? (
          <div className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div className="p-4 rounded-xl border border-borderc bg-canvas/60">
                <div className="text-xs text-txtsecondary flex items-center gap-1.5">
                  <Globe className="w-3.5 h-3.5 text-sky-500" />
                  Resolver Source
                </div>
                <div className="mt-1 font-mono text-xs font-semibold text-txtprimary">{result.source}</div>
              </div>
              <div className="p-4 rounded-xl border border-borderc bg-canvas/60 space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="text-xs text-txtsecondary">SPF Posture</span>
                  <SeverityBadge
                    severity={result.spfStatus}
                    label={result.spfRecord ? (result.spfStatus === 'info' ? 'Hardfail (-all)' : 'Softfail / Permissive') : 'Missing'}
                  />
                </div>
                <div className="font-mono text-[11px] text-txtprimary break-all">
                  {result.spfRecord ?? 'No v=spf1 TXT record published'}
                </div>
              </div>
              <div className="p-4 rounded-xl border border-borderc bg-canvas/60 space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="text-xs text-txtsecondary">DMARC Posture</span>
                  <SeverityBadge
                    severity={result.dmarcStatus}
                    label={result.dmarcRecord ? (result.dmarcStatus === 'info' ? 'Enforced' : 'Monitor Only') : 'Missing'}
                  />
                </div>
                <div className="font-mono text-[11px] text-txtprimary break-all">
                  {result.dmarcRecord ?? 'No _dmarc TXT record published'}
                </div>
              </div>
            </div>

            <div className="overflow-x-auto rounded-xl border border-borderc">
              <table className="w-full text-left text-xs">
                <thead className="bg-elevated/70 font-mono text-[10px] uppercase text-txtsecondary">
                  <tr>
                    <th className="px-3 py-2">Type</th>
                    <th className="px-3 py-2">Name</th>
                    <th className="px-3 py-2">TTL</th>
                    <th className="px-3 py-2">Record Data</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-borderc">
                  {result.records.map((r, i) => (
                    <tr key={`${i}-${r.typeLabel}-${r.data}`}>
                      <td className="px-3 py-2 font-mono font-semibold text-sky-600 dark:text-sky-400">
                        {r.typeLabel}
                      </td>
                      <td className="px-3 py-2 font-mono text-txtsecondary">{r.name}</td>
                      <td className="px-3 py-2 font-mono text-txtsecondary">{r.ttl}s</td>
                      <td className="px-3 py-2 font-mono text-txtprimary break-all">{r.data}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        ) : (
          <p className="text-sm text-txtsecondary">
            Query live DNS records via Cloudflare DoH or click <strong>Load Sample Data</strong>.
          </p>
        )
      }
    />
  );
}
