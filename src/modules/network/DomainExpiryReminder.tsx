import { useLiveQuery } from 'dexie-react-hooks';
import { CalendarClock, Cpu, Plus, Trash2 } from 'lucide-react';
import { useState } from 'react';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { useAgent } from '../../context/AgentContext';
import { MODULE_MAP } from '../../data/modules';
import { SAMPLE_WHOIS_TEXT } from '../../data/samples';
import { db } from '../../db/database';
import type { ScanFinding, Severity } from '../../db/types';
import { recordToolExecution, upsertTrackedAsset } from '../../db/vaultService';

interface WhoisParsed {
  domain: string;
  registrar: string;
  creationDate: string;
  expiryDate: string;
  daysRemaining: number | null;
}

function parseWhoisRaw(raw: string, fallbackDomain: string): WhoisParsed {
  const domain =
    raw.match(/Domain Name:\s*(.+)/i)?.[1]?.trim().toLowerCase() || fallbackDomain.toLowerCase();
  const registrar = raw.match(/Registrar:\s*(.+)/i)?.[1]?.trim() || 'Unknown Registrar';
  const creationDate =
    raw.match(/Creation Date:\s*(.+)/i)?.[1]?.trim() ||
    raw.match(/Created:\s*(.+)/i)?.[1]?.trim() ||
    'Unknown';
  const expiryDate =
    raw.match(/Registry Expiry Date:\s*(.+)/i)?.[1]?.trim() ||
    raw.match(/Expir(?:y|ation) Date:\s*(.+)/i)?.[1]?.trim() ||
    '';

  let daysRemaining: number | null = null;
  if (expiryDate) {
    const ms = Date.parse(expiryDate);
    if (Number.isFinite(ms)) {
      daysRemaining = Math.ceil((ms - Date.now()) / 86400000);
    }
  }

  return { domain, registrar, creationDate, expiryDate: expiryDate || 'Unknown', daysRemaining };
}

export function DomainExpiryReminder() {
  const mod = MODULE_MAP['16'];
  const { online, requestAgent } = useAgent();
  const [domainInput, setDomainInput] = useState('example.com');
  const [manualExpiry, setManualExpiry] = useState('2027-01-05');
  const [rawWhois, setRawWhois] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const trackedDomains =
    useLiveQuery(() => db.tracked_assets.where('assetType').equals('domain').toArray(), []) ?? [];

  const saveDomain = async (info: WhoisParsed, source: string) => {
    const days = info.daysRemaining;
    const status =
      days === null
        ? 'Tracked'
        : days <= 0
          ? 'Expired'
          : days <= 30
            ? `${days}d Critical`
            : days <= 60
              ? `${days}d Warning`
              : `${days}d Healthy`;

    const sev: Severity =
      days !== null && days <= 0
        ? 'critical'
        : days !== null && days <= 30
          ? 'high'
          : days !== null && days <= 60
            ? 'medium'
            : 'info';

    const findings: ScanFinding[] =
      days !== null && days <= 30
        ? [
            {
              id: `dom-exp-${info.domain}`,
              title: `Domain ${days <= 0 ? 'Expired' : 'Expiring Soon'}: ${info.domain}`,
              severity: sev,
              detail: `Domain ${info.domain} (${info.registrar}) expires ${info.expiryDate} (${days} days remaining).`,
              indicator: info.domain,
              remediation: 'Enable auto-renew and registrar lock immediately.',
            },
          ]
        : [];

    await upsertTrackedAsset({
      assetType: 'domain',
      identifier: info.domain,
      expiryDate: info.expiryDate,
      status,
      metadata: {
        registrar: info.registrar,
        creationDate: info.creationDate,
        daysRemaining: days ?? -1,
      },
      updatedAt: new Date().toISOString(),
    });

    await recordToolExecution({
      toolId: mod.id,
      toolName: mod.title,
      category: mod.pillarLabel,
      severity: sev,
      summary: `${source}: Tracked domain ${info.domain} (Registrar: ${info.registrar}, Expiry: ${info.expiryDate}).`,
      metrics: {
        domain: info.domain,
        daysRemaining: days ?? 'N/A',
      },
      findings,
      extractedIndicators: [info.domain],
    });
  };

  const runLiveWhois = async () => {
    setBusy(true);
    setError(null);
    try {
      const data = await requestAgent<WhoisParsed>(
        `/api/whois?domain=${encodeURIComponent(domainInput.trim())}`
      );
      await saveDomain(data, 'Python Agent WHOIS');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'WHOIS lookup failed.');
    } finally {
      setBusy(false);
    }
  };

  const addManual = async () => {
    setError(null);
    const d = domainInput.trim().toLowerCase();
    if (!d) return;
    const ms = Date.parse(manualExpiry);
    const days = Number.isFinite(ms) ? Math.ceil((ms - Date.now()) / 86400000) : null;
    await saveDomain(
      {
        domain: d,
        registrar: 'Manual Watchlist Entry',
        creationDate: 'N/A',
        expiryDate: manualExpiry,
        daysRemaining: days,
      },
      'Manual Asset Entry'
    );
  };

  return (
    <ToolShell
      module={mod}
      onLoadSample={() => {
        setRawWhois(SAMPLE_WHOIS_TEXT);
        const parsed = parseWhoisRaw(SAMPLE_WHOIS_TEXT, 'sentineldeck.example');
        void saveDomain(parsed, 'Sample WHOIS');
      }}
      inputPanel={
        <div className="space-y-4">
          {online && (
            <div className="p-3.5 rounded-xl border border-sky-500/30 bg-sky-500/5 flex flex-col sm:flex-row gap-2.5">
              <input
                type="text"
                value={domainInput}
                onChange={(e) => setDomainInput(e.target.value)}
                placeholder="example.com"
                className="sd-input flex-1 rounded-lg px-3 py-2 font-mono text-xs"
              />
              <button
                type="button"
                disabled={busy || !domainInput.trim()}
                onClick={() => void runLiveWhois()}
                className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
              >
                <Cpu className="w-3.5 h-3.5" />
                {busy ? 'Querying WHOIS...' : 'Query WHOIS via Agent'}
              </button>
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 items-end">
            <div>
              <label className="block text-xs text-txtsecondary mb-1">Domain Identifier</label>
              <input
                type="text"
                value={domainInput}
                onChange={(e) => setDomainInput(e.target.value)}
                className="sd-input w-full rounded-lg px-3 py-2 font-mono text-xs"
              />
            </div>
            <div>
              <label className="block text-xs text-txtsecondary mb-1">Manual Expiry Date</label>
              <input
                type="date"
                value={manualExpiry}
                onChange={(e) => setManualExpiry(e.target.value)}
                className="sd-input w-full rounded-lg px-3 py-2 font-mono text-xs"
              />
            </div>
            <button
              type="button"
              onClick={() => void addManual()}
              className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium border border-borderc bg-surface hover:bg-elevated text-txtprimary cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              Track Domain Manually
            </button>
          </div>

          <div className="space-y-2">
            <label className="text-xs text-txtsecondary block">
              Or paste raw <code className="font-mono">whois domain.com</code> output:
            </label>
            <textarea
              rows={5}
              value={rawWhois}
              onChange={(e) => setRawWhois(e.target.value)}
              placeholder="Paste raw WHOIS response..."
              className="sd-input w-full rounded-xl p-3 font-mono text-xs"
            />
            <div className="flex justify-end">
              <button
                type="button"
                disabled={!rawWhois.trim()}
                onClick={() => {
                  const parsed = parseWhoisRaw(rawWhois, domainInput);
                  void saveDomain(parsed, 'Offline WHOIS Parser');
                }}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
              >
                <CalendarClock className="w-3.5 h-3.5" />
                Parse &amp; Save Domain
              </button>
            </div>
          </div>
          {error && <p className="text-xs font-mono text-red-500">{error}</p>}
        </div>
      }
      resultsPanel={
        trackedDomains.length > 0 ? (
          <div className="overflow-x-auto rounded-xl border border-borderc">
            <table className="w-full text-left text-xs">
              <thead className="bg-elevated/70 font-mono text-[10px] uppercase text-txtsecondary">
                <tr>
                  <th className="px-3 py-2">Domain</th>
                  <th className="px-3 py-2">Registrar</th>
                  <th className="px-3 py-2">Expiry Date</th>
                  <th className="px-3 py-2">Countdown Status</th>
                  <th className="px-3 py-2 text-right">Remove</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-borderc">
                {trackedDomains.map((d) => {
                  const days = Number(d.metadata?.daysRemaining ?? 999);
                  const sev: Severity =
                    days <= 0 ? 'critical' : days <= 30 ? 'high' : days <= 60 ? 'medium' : 'info';
                  return (
                    <tr key={d.id}>
                      <td className="px-3 py-2.5 font-mono font-medium text-txtprimary">{d.identifier}</td>
                      <td className="px-3 py-2.5 text-txtsecondary">
                        {String(d.metadata?.registrar ?? 'Unknown')}
                      </td>
                      <td className="px-3 py-2.5 font-mono text-txtsecondary">{d.expiryDate}</td>
                      <td className="px-3 py-2.5">
                        <SeverityBadge severity={sev} label={d.status} />
                      </td>
                      <td className="px-3 py-2.5 text-right">
                        <button
                          type="button"
                          onClick={() => d.id && void db.tracked_assets.delete(d.id)}
                          className="p-1 text-txtsecondary hover:text-red-500 cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="text-sm text-txtsecondary">
            Track a domain via WHOIS or click <strong>Load Sample Data</strong> to populate countdown alerts.
          </p>
        )
      }
    />
  );
}
