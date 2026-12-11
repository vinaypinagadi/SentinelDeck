import { useLiveQuery } from 'dexie-react-hooks';
import { Cpu, Lock, ShieldCheck, Trash2 } from 'lucide-react';
import { useState } from 'react';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { useAgent } from '../../context/AgentContext';
import { MODULE_MAP } from '../../data/modules';
import { SAMPLE_OPENSSL_OUTPUT } from '../../data/samples';
import { db } from '../../db/database';
import type { ScanFinding, Severity } from '../../db/types';
import { recordToolExecution, upsertTrackedAsset } from '../../db/vaultService';

interface TlsCertInfo {
  host: string;
  subject: string;
  issuer: string;
  sans: string[];
  protocol: string;
  cipher: string;
  notBefore: string;
  notAfter: string;
  daysRemaining: number | null;
}

function parseOpenSslText(raw: string, fallbackHost: string): TlsCertInfo {
  const subjectMatch = raw.match(/subject\s*=\s*(.+)/i) ?? raw.match(/0\s+s:(.+)/i);
  const issuerMatch = raw.match(/issuer\s*=\s*(.+)/i) ?? raw.match(/i:(.+)/i);
  const nbMatch = raw.match(/notBefore\s*=\s*(.+)/i);
  const naMatch = raw.match(/notAfter\s*=\s*(.+)/i);
  const protoMatch = raw.match(/(TLSv1\.\d|SSLv\d)/i);
  const cipherMatch = raw.match(/Cipher\s*(?:is|:)\s*([A-Za-z0-9_-]+)/i);

  const sans: string[] = [];
  const sanMatches = raw.matchAll(/DNS:([^\s,]+)/gi);
  for (const m of sanMatches) {
    if (m[1] && !sans.includes(m[1])) sans.push(m[1]);
  }

  const subject = subjectMatch?.[1]?.trim() ?? `CN = ${fallbackHost}`;
  const cnMatch = subject.match(/CN\s*=\s*([^,\n/]+)/i);
  const host = cnMatch?.[1]?.trim() || sans[0] || fallbackHost || 'unknown-host';

  const notAfter = naMatch?.[1]?.trim() ?? '';
  let daysRemaining: number | null = null;
  if (notAfter) {
    const expMs = Date.parse(notAfter);
    if (Number.isFinite(expMs)) {
      daysRemaining = Math.ceil((expMs - Date.now()) / 86400000);
    }
  }

  return {
    host,
    subject,
    issuer: issuerMatch?.[1]?.trim() ?? 'Unknown CA',
    sans,
    protocol: protoMatch?.[1] ?? 'Unknown',
    cipher: cipherMatch?.[1] ?? 'Unknown',
    notBefore: nbMatch?.[1]?.trim() ?? 'Unknown',
    notAfter: notAfter || 'Unknown',
    daysRemaining,
  };
}

export function TlsCertificateChecker() {
  const mod = MODULE_MAP['13'];
  const { online, requestAgent } = useAgent();
  const [hostInput, setHostInput] = useState('example.com');
  const [rawOpenSsl, setRawOpenSsl] = useState('');
  const [cert, setCert] = useState<TlsCertInfo | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const trackedCerts =
    useLiveQuery(
      () => db.tracked_assets.where('assetType').equals('tls_cert').toArray(),
      []
    ) ?? [];

  const saveAndRecord = async (info: TlsCertInfo, modeLabel: string) => {
    const days = info.daysRemaining;
    const isExpired = days !== null && days <= 0;
    const isExpiringSoon = days !== null && days < 30;
    const weakProto = /TLSv1\.[01]|SSL/i.test(info.protocol);

    const severity: Severity = isExpired
      ? 'critical'
      : isExpiringSoon || weakProto
        ? 'high'
        : 'info';

    const findings: ScanFinding[] = [];
    if (isExpired) {
      findings.push({
        id: `tls-exp-${info.host}`,
        title: `TLS Certificate EXPIRED for ${info.host}`,
        severity: 'critical',
        detail: `Expired ${Math.abs(days ?? 0)} days ago (${info.notAfter}).`,
        indicator: info.host,
        remediation: 'Renew and deploy a valid X.509 certificate immediately.',
      });
    } else if (isExpiringSoon) {
      findings.push({
        id: `tls-soon-${info.host}`,
        title: `TLS Certificate Expiring in ${days} Days (${info.host})`,
        severity: 'high',
        detail: `Certificate expires on ${info.notAfter} (threshold: < 30 days).`,
        indicator: info.host,
        remediation: 'Trigger ACME/Let’s Encrypt renewal or upload replacement certificate.',
      });
    }
    if (weakProto) {
      findings.push({
        id: `tls-weak-${info.host}`,
        title: `Deprecated TLS Protocol (${info.protocol}) on ${info.host}`,
        severity: 'high',
        detail: `Server negotiated ${info.protocol} instead of TLSv1.2/TLSv1.3.`,
        indicator: info.host,
        remediation: 'Disable TLS 1.0/1.1 and enforce TLS 1.2+ with AEAD ciphers.',
      });
    }

    await upsertTrackedAsset({
      assetType: 'tls_cert',
      identifier: info.host,
      expiryDate: info.notAfter,
      status: isExpired ? 'Expired' : isExpiringSoon ? 'Expiring Soon' : 'Valid',
      metadata: {
        issuer: info.issuer,
        protocol: info.protocol,
        daysRemaining: days ?? -1,
      },
      updatedAt: new Date().toISOString(),
    });

    await recordToolExecution({
      toolId: mod.id,
      toolName: mod.title,
      category: mod.pillarLabel,
      severity,
      summary: `${modeLabel} TLS inspection for ${info.host}: ${info.protocol}, ${days !== null ? `${days} days remaining` : 'expiry unknown'}.`,
      metrics: {
        host: info.host,
        protocol: info.protocol,
        daysRemaining: days ?? 'N/A',
        sanCount: info.sans.length,
      },
      findings,
      extractedIndicators: [info.host, ...info.sans],
    });
  };

  const inspectViaAgent = async () => {
    setBusy(true);
    setError(null);
    try {
      const data = await requestAgent<TlsCertInfo>(
        `/api/tls?host=${encodeURIComponent(hostInput.trim())}`
      );
      setCert(data);
      await saveAndRecord(data, 'Python Agent');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'TLS probe failed.');
    } finally {
      setBusy(false);
    }
  };

  const inspectOffline = async (text: string) => {
    setError(null);
    const info = parseOpenSslText(text, hostInput.trim());
    setCert(info);
    await saveAndRecord(info, 'Offline OpenSSL');
  };

  return (
    <ToolShell
      module={mod}
      onLoadSample={() => {
        setHostInput('portal.sentineldeck.example');
        setRawOpenSsl(SAMPLE_OPENSSL_OUTPUT);
        void inspectOffline(SAMPLE_OPENSSL_OUTPUT);
      }}
      inputPanel={
        <div className="space-y-4">
          {online && (
            <div className="p-3.5 rounded-xl border border-sky-500/30 bg-sky-500/5 flex flex-col sm:flex-row gap-2.5">
              <input
                type="text"
                value={hostInput}
                onChange={(e) => setHostInput(e.target.value)}
                placeholder="Hostname (e.g. cloudflare.com or api.example.com:443)"
                className="sd-input flex-1 rounded-lg px-3 py-2 font-mono text-xs"
              />
              <button
                type="button"
                disabled={busy || !hostInput.trim()}
                onClick={() => void inspectViaAgent()}
                className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
              >
                <Cpu className="w-3.5 h-3.5" />
                {busy ? 'Probing TLS...' : 'Probe via Agent'}
              </button>
            </div>
          )}

          <div className="space-y-2">
            <label className="text-xs text-txtsecondary block">
              Paste <code className="font-mono">openssl s_client -connect host:443 -servername host</code> output (Offline Mode):
            </label>
            <textarea
              rows={6}
              value={rawOpenSsl}
              onChange={(e) => setRawOpenSsl(e.target.value)}
              placeholder="Paste openssl s_client certificate output..."
              className="sd-input w-full rounded-xl p-3 font-mono text-xs"
            />
            <div className="flex justify-end">
              <button
                type="button"
                disabled={!rawOpenSsl.trim()}
                onClick={() => void inspectOffline(rawOpenSsl)}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
              >
                <Lock className="w-3.5 h-3.5" />
                Parse Certificate
              </button>
            </div>
          </div>
          {error && <p className="text-xs font-mono text-red-500">{error}</p>}
        </div>
      }
      resultsPanel={
        <div className="space-y-5">
          {cert ? (
            <div className="space-y-4">
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
                <div className="p-4 rounded-xl border border-borderc bg-canvas/60">
                  <div className="text-xs text-txtsecondary">Subject / Host</div>
                  <div className="mt-1 font-mono text-sm font-semibold text-txtprimary truncate">
                    {cert.host}
                  </div>
                </div>
                <div className="p-4 rounded-xl border border-borderc bg-canvas/60">
                  <div className="text-xs text-txtsecondary">Protocol &amp; Cipher</div>
                  <div className="mt-1 font-mono text-sm font-semibold text-txtprimary">
                    {cert.protocol}
                  </div>
                  <div className="font-mono text-[11px] text-txtsecondary truncate">{cert.cipher}</div>
                </div>
                <div className="p-4 rounded-xl border border-borderc bg-canvas/60">
                  <div className="text-xs text-txtsecondary">Validity Remaining</div>
                  <div className="mt-1 font-mono text-xl font-semibold text-txtprimary">
                    {cert.daysRemaining !== null ? `${cert.daysRemaining}d` : 'Unknown'}
                  </div>
                </div>
                <div className="p-4 rounded-xl border border-borderc bg-canvas/60 flex items-center">
                  <SeverityBadge
                    severity={
                      cert.daysRemaining !== null && cert.daysRemaining <= 0
                        ? 'critical'
                        : cert.daysRemaining !== null && cert.daysRemaining < 30
                          ? 'high'
                          : 'info'
                    }
                    label={
                      cert.daysRemaining !== null && cert.daysRemaining <= 0
                        ? 'Expired'
                        : cert.daysRemaining !== null && cert.daysRemaining < 30
                          ? 'Renew (<30d)'
                          : 'Valid'
                    }
                  />
                </div>
              </div>

              <div className="p-4 rounded-xl border border-borderc bg-canvas/60 grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                <div>
                  <span className="text-txtsecondary">Issuer:</span>{' '}
                  <span className="font-mono text-txtprimary">{cert.issuer}</span>
                </div>
                <div>
                  <span className="text-txtsecondary">Not After:</span>{' '}
                  <span className="font-mono text-txtprimary">{cert.notAfter}</span>
                </div>
                <div className="md:col-span-2">
                  <span className="text-txtsecondary">SANs:</span>{' '}
                  <span className="font-mono text-txtprimary">
                    {cert.sans.length > 0 ? cert.sans.join(', ') : 'None extracted'}
                  </span>
                </div>
              </div>
            </div>
          ) : (
            <p className="text-sm text-txtsecondary">
              Probe a host via the Python Agent or click <strong>Load Sample Data</strong> to inspect an expiring X.509 certificate.
            </p>
          )}

          {trackedCerts.length > 0 && (
            <div className="space-y-2 pt-3 border-t border-borderc">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-txtsecondary flex items-center gap-1.5">
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-500" />
                Tracked TLS Certificates ({trackedCerts.length})
              </h4>
              <div className="overflow-x-auto rounded-xl border border-borderc">
                <table className="w-full text-left text-xs">
                  <thead className="bg-elevated/70 font-mono text-[10px] uppercase text-txtsecondary">
                    <tr>
                      <th className="px-3 py-2">Host</th>
                      <th className="px-3 py-2">Expiry</th>
                      <th className="px-3 py-2">Status</th>
                      <th className="px-3 py-2 text-right">Remove</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-borderc">
                    {trackedCerts.map((t) => (
                      <tr key={t.id}>
                        <td className="px-3 py-2 font-mono font-medium text-txtprimary">{t.identifier}</td>
                        <td className="px-3 py-2 font-mono text-txtsecondary">{t.expiryDate || '—'}</td>
                        <td className="px-3 py-2">
                          <SeverityBadge
                            severity={
                              t.status === 'Expired'
                                ? 'critical'
                                : t.status === 'Expiring Soon'
                                  ? 'high'
                                  : 'info'
                            }
                            label={t.status}
                          />
                        </td>
                        <td className="px-3 py-2 text-right">
                          <button
                            type="button"
                            onClick={() => t.id && void db.tracked_assets.delete(t.id)}
                            className="p-1 text-txtsecondary hover:text-red-500 cursor-pointer"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      }
    />
  );
}
