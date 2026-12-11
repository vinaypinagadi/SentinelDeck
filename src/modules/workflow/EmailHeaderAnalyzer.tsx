import { ArrowRight, MailCheck } from 'lucide-react';
import { useState } from 'react';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { MODULE_MAP } from '../../data/modules';
import { SAMPLE_EMAIL_HEADERS } from '../../data/samples';
import type { ScanFinding, Severity } from '../../db/types';
import { recordToolExecution } from '../../db/vaultService';

interface ReceivedHop {
  hopNumber: number;
  fromHost: string;
  byHost: string;
  protocol: string;
  timestamp: string;
  latencySec: number | null;
  ip?: string;
}

interface AuthVerdict {
  mechanism: 'SPF' | 'DKIM' | 'DMARC';
  result: string;
  severity: Severity;
}

interface HeaderAnalysis {
  fromAddress: string;
  returnPath: string;
  replyTo: string;
  subject: string;
  spoofingMismatch: boolean;
  replyToMismatch: boolean;
  authResults: AuthVerdict[];
  hops: ReceivedHop[];
}

function extractDomain(emailOrHeader: string): string {
  const m = emailOrHeader.match(/@([a-zA-Z0-9.-]+)/);
  return m ? m[1].toLowerCase() : '';
}

function unfoldHeaders(raw: string): string[] {
  const lines = raw.split(/\r?\n/);
  const unfolded: string[] = [];
  for (const line of lines) {
    if (/^[ \t]+/.test(line) && unfolded.length > 0) {
      unfolded[unfolded.length - 1] += ' ' + line.trim();
    } else if (line.trim()) {
      unfolded.push(line);
    }
  }
  return unfolded;
}

export function EmailHeaderAnalyzer() {
  const mod = MODULE_MAP['26'];
  const [rawHeaders, setRawHeaders] = useState('');
  const [analysis, setAnalysis] = useState<HeaderAnalysis | null>(null);

  const analyzeHeaders = async (raw: string) => {
    const unfolded = unfoldHeaders(raw);
    let fromAddress = '(none)';
    let returnPath = '(none)';
    let replyTo = '(none)';
    let subject = '(no subject)';
    let authLine = '';
    const receivedLines: string[] = [];

    for (const line of unfolded) {
      if (/^From:/i.test(line)) fromAddress = line.replace(/^From:\s*/i, '').trim();
      else if (/^Return-Path:/i.test(line)) returnPath = line.replace(/^Return-Path:\s*/i, '').trim();
      else if (/^Reply-To:/i.test(line)) replyTo = line.replace(/^Reply-To:\s*/i, '').trim();
      else if (/^Subject:/i.test(line)) subject = line.replace(/^Subject:\s*/i, '').trim();
      else if (/^Authentication-Results:/i.test(line)) authLine += ' ' + line;
      else if (/^Received:/i.test(line)) receivedLines.push(line.replace(/^Received:\s*/i, '').trim());
    }

    // Reverse Received headers so Hop 1 is the originating sender
    const chronological = [...receivedLines].reverse();
    let prevMs: number | null = null;
    const hops: ReceivedHop[] = chronological.map((rec, idx) => {
      const fromHost = rec.match(/\bfrom\s+([^\s;()]+(?:\s*\([^)]*\))?)/i)?.[1] ?? 'unknown';
      const byHost = rec.match(/\bby\s+([^\s;]+)/i)?.[1] ?? 'unknown';
      const protocol = rec.match(/\bwith\s+([A-Z0-9]+)/i)?.[1] ?? 'SMTP';
      const ip = rec.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/)?.[1];
      const semiIdx = rec.lastIndexOf(';');
      const timestamp = semiIdx !== -1 ? rec.slice(semiIdx + 1).trim() : '';
      const curMs = timestamp ? Date.parse(timestamp) : NaN;
      let latencySec: number | null = null;
      if (Number.isFinite(curMs) && prevMs !== null) {
        latencySec = Math.max(0, Math.round((curMs - prevMs) / 1000));
      }
      if (Number.isFinite(curMs)) prevMs = curMs;

      return {
        hopNumber: idx + 1,
        fromHost,
        byHost,
        protocol,
        timestamp: timestamp || 'N/A',
        latencySec,
        ip,
      };
    });

    const parseAuthMechanism = (mech: 'SPF' | 'DKIM' | 'DMARC'): AuthVerdict => {
      const m = authLine.match(new RegExp(`${mech.toLowerCase()}=([a-z]+)`, 'i'));
      const val = (m?.[1] ?? 'none').toLowerCase();
      const sev: Severity =
        val === 'pass' ? 'info' : val === 'fail' ? 'critical' : val === 'softfail' ? 'high' : 'medium';
      return { mechanism: mech, result: val.toUpperCase(), severity: sev };
    };

    const authResults: AuthVerdict[] = [
      parseAuthMechanism('SPF'),
      parseAuthMechanism('DKIM'),
      parseAuthMechanism('DMARC'),
    ];

    const fromDom = extractDomain(fromAddress);
    const returnDom = extractDomain(returnPath);
    const replyDom = extractDomain(replyTo);
    const spoofingMismatch = Boolean(fromDom && returnDom && fromDom !== returnDom);
    const replyToMismatch = Boolean(fromDom && replyDom && fromDom !== replyDom);

    const findings: ScanFinding[] = [];
    if (spoofingMismatch) {
      findings.push({
        id: 'hdr-from-return-mismatch',
        title: `From vs. Return-Path Domain Spoofing (${fromDom} ≠ ${returnDom})`,
        severity: 'high',
        detail: `Display From "${fromAddress}" does not align with Return-Path "${returnPath}".`,
        indicator: returnDom,
      });
    }
    if (replyToMismatch) {
      findings.push({
        id: 'hdr-replyto-mismatch',
        title: `External Reply-To Redirect (${replyDom})`,
        severity: 'high',
        detail: `Replies route to "${replyTo}" instead of sender domain "${fromDom}".`,
        indicator: replyDom,
      });
    }
    for (const ar of authResults) {
      if (ar.severity === 'critical' || ar.severity === 'high') {
        findings.push({
          id: `hdr-auth-${ar.mechanism}`,
          title: `Email Auth Failure: ${ar.mechanism}=${ar.result}`,
          severity: ar.severity,
          detail: `Authentication-Results reported ${ar.mechanism}=${ar.result} for subject "${subject}".`,
        });
      }
    }

    const topSev: Severity = findings.some((f) => f.severity === 'critical')
      ? 'critical'
      : findings.some((f) => f.severity === 'high')
        ? 'high'
        : 'info';

    const hopIps = hops.map((h) => h.ip).filter((x): x is string => Boolean(x));

    await recordToolExecution({
      toolId: mod.id,
      toolName: mod.title,
      category: mod.pillarLabel,
      severity: topSev,
      summary: `Analyzed email headers (${hops.length} hops): SPF=${authResults[0].result}, DKIM=${authResults[1].result}, DMARC=${authResults[2].result}.`,
      metrics: {
        hops: hops.length,
        spoofingMismatch,
        spf: authResults[0].result,
        dkim: authResults[1].result,
        dmarc: authResults[2].result,
      },
      findings,
      extractedIndicators: [...hopIps, returnDom, replyDom].filter(Boolean),
    });

    setAnalysis({
      fromAddress,
      returnPath,
      replyTo,
      subject,
      spoofingMismatch,
      replyToMismatch,
      authResults,
      hops,
    });
  };

  return (
    <ToolShell
      module={mod}
      onLoadSample={() => {
        setRawHeaders(SAMPLE_EMAIL_HEADERS);
        void analyzeHeaders(SAMPLE_EMAIL_HEADERS);
      }}
      inputPanel={
        <div className="space-y-3">
          <textarea
            rows={7}
            value={rawHeaders}
            onChange={(e) => setRawHeaders(e.target.value)}
            placeholder="Paste raw RFC 5322 email headers (Received, Authentication-Results, From, Return-Path)..."
            className="sd-input w-full rounded-xl p-3 font-mono text-xs"
          />
          <div className="flex justify-end">
            <button
              type="button"
              disabled={!rawHeaders.trim()}
              onClick={() => void analyzeHeaders(rawHeaders)}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
            >
              <MailCheck className="w-3.5 h-3.5" />
              Trace Hops &amp; Auth
            </button>
          </div>
        </div>
      }
      resultsPanel={
        analysis ? (
          <div className="space-y-5">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              {analysis.authResults.map((ar) => (
                <div
                  key={ar.mechanism}
                  className="p-4 rounded-xl border border-borderc bg-canvas/60 flex items-center justify-between"
                >
                  <span className="font-mono text-sm font-semibold text-txtprimary">
                    {ar.mechanism}
                  </span>
                  <SeverityBadge severity={ar.severity} label={ar.result} />
                </div>
              ))}
            </div>

            <div className="p-4 rounded-xl border border-borderc bg-canvas/60 space-y-2 text-xs">
              <div>
                <span className="text-txtsecondary">Subject:</span>{' '}
                <span className="font-semibold text-txtprimary">{analysis.subject}</span>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-txtsecondary">From:</span>
                <span className="font-mono text-txtprimary">{analysis.fromAddress}</span>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-txtsecondary">Return-Path:</span>
                <span className="font-mono text-txtprimary">{analysis.returnPath}</span>
                {analysis.spoofingMismatch && (
                  <SeverityBadge severity="high" label="Domain Spoof Mismatch" />
                )}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-txtsecondary">Reply-To:</span>
                <span className="font-mono text-txtprimary">{analysis.replyTo}</span>
                {analysis.replyToMismatch && (
                  <SeverityBadge severity="high" label="External Reply-To" />
                )}
              </div>
            </div>

            <div className="space-y-2">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-txtsecondary">
                Reverse-Ordered Routing Hops (Origin → Mailbox)
              </h4>
              <div className="space-y-2">
                {analysis.hops.map((hop) => (
                  <div
                    key={hop.hopNumber}
                    className="p-3.5 rounded-xl border border-borderc bg-canvas/60 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
                  >
                    <div className="flex flex-wrap items-center gap-2 font-mono">
                      <span className="px-2 py-0.5 rounded bg-sky-500/15 text-sky-600 dark:text-sky-300 font-semibold">
                        Hop {hop.hopNumber}
                      </span>
                      <span className="text-txtprimary">{hop.fromHost}</span>
                      <ArrowRight className="w-3.5 h-3.5 text-txtsecondary" />
                      <span className="text-txtprimary">{hop.byHost}</span>
                      <span className="text-txtsecondary">({hop.protocol})</span>
                    </div>
                    <div className="flex items-center gap-2 font-mono text-[11px] text-txtsecondary shrink-0">
                      <span>{hop.timestamp}</span>
                      {hop.latencySec !== null && (
                        <span className="px-2 py-0.5 rounded bg-elevated text-txtprimary">
                          +{hop.latencySec}s
                        </span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        ) : (
          <p className="text-sm text-txtsecondary">
            Paste raw email headers or click <strong>Load Sample Data</strong> to trace Received hops and verify SPF/DKIM/DMARC.
          </p>
        )
      }
    />
  );
}
