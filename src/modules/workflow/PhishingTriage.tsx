import { AlertTriangle, Fish, Upload } from 'lucide-react';
import { useState, type ChangeEvent } from 'react';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { MODULE_MAP } from '../../data/modules';
import { SAMPLE_PHISHING_EML } from '../../data/samples';
import { db } from '../../db/database';
import type { ScanFinding, Severity } from '../../db/types';
import { recordToolExecution } from '../../db/vaultService';

interface EvidenceItem {
  category: string;
  weight: number;
  severity: Severity;
  detail: string;
}

interface ExtractedLink {
  href: string;
  displayText: string;
  mismatch: boolean;
  hostname: string;
}

interface PhishingReport {
  score: number;
  verdict: string;
  verdictSeverity: Severity;
  evidence: EvidenceItem[];
  links: ExtractedLink[];
  iocHits: string[];
}

const SHORTENERS = new Set(['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'rb.gy', 'is.gd']);
const URGENCY_TERMS = [
  'urgent',
  'immediate action',
  'account suspension',
  'suspended',
  'verify your identity',
  'within 2 hours',
  '24 hours',
  'unauthorized',
  'password expire',
  'click here',
];

function safeHostname(rawUrl: string): string {
  try {
    return new URL(rawUrl).hostname.toLowerCase();
  } catch {
    return '';
  }
}

export function PhishingTriage() {
  const mod = MODULE_MAP['25'];
  const [content, setContent] = useState('');
  const [report, setReport] = useState<PhishingReport | null>(null);

  const analyzeMessage = async (text: string) => {
    if (!text.trim()) return;
    const evidence: EvidenceItem[] = [];
    const links: ExtractedLink[] = [];
    const seenHref = new Set<string>();
    const extractedDomains = new Set<string>();
    const extractedUrls = new Set<string>();

    // 1. Parse HTML <a href="...">text</a> anchors
    const anchorRe = /<a\s+[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
    for (const match of text.matchAll(anchorRe)) {
      const href = match[1].trim();
      const displayText = match[2].replace(/<[^>]+>/g, '').trim();
      const hrefHost = safeHostname(href);
      if (hrefHost) extractedDomains.add(hrefHost);
      extractedUrls.add(href);
      seenHref.add(href);

      let mismatch = false;
      const dispUrlMatch = displayText.match(/https?:\/\/[^\s<]+/i);
      if (dispUrlMatch) {
        const dispHost = safeHostname(dispUrlMatch[0]);
        if (dispHost && hrefHost && dispHost !== hrefHost) {
          mismatch = true;
          evidence.push({
            category: 'Anchor Spoofing (Display vs. Href Mismatch)',
            weight: 35,
            severity: 'critical',
            detail: `Link text claims "${dispHost}" but actual href navigates to "${hrefHost}".`,
          });
        }
      }
      links.push({ href, displayText: displayText || href, mismatch, hostname: hrefHost });
    }

    // 2. Plaintext URLs not already captured
    const plainUrls = text.match(/https?:\/\/[^\s"'<>()]+/gi) ?? [];
    for (const raw of plainUrls) {
      const cleaned = raw.replace(/[.,;!?)]+$/, '');
      if (!seenHref.has(cleaned)) {
        const host = safeHostname(cleaned);
        if (host) extractedDomains.add(host);
        extractedUrls.add(cleaned);
        links.push({ href: cleaned, displayText: cleaned, mismatch: false, hostname: host });
      }
    }

    // 3. Check shorteners, punycode, and typosquatting
    for (const host of extractedDomains) {
      if (SHORTENERS.has(host)) {
        evidence.push({
          category: 'Obfuscated Redirect / URL Shortener',
          weight: 15,
          severity: 'medium',
          detail: `Uses URL shortener domain "${host}" to conceal final destination.`,
        });
      }
      if (host.includes('xn--')) {
        evidence.push({
          category: 'IDN / Punycode Homograph Domain',
          weight: 25,
          severity: 'high',
          detail: `Punycode domain "${host}" may impersonate trusted ASCII brand characters.`,
        });
      }
    }

    if (/(?:micr0soft|paypa1|g00gle|arnazon|app1e)/i.test(text)) {
      evidence.push({
        category: 'Brand Lookalike / Typosquatting Token',
        weight: 25,
        severity: 'high',
        detail: 'Message contains homoglyph brand substitution (e.g. micr0soft / paypa1).',
      });
    }

    // 4. Social engineering urgency markers
    const lower = text.toLowerCase();
    const matchedUrgency = URGENCY_TERMS.filter((t) => lower.includes(t));
    if (matchedUrgency.length > 0) {
      evidence.push({
        category: 'Social Engineering Urgency Language',
        weight: Math.min(20, matchedUrgency.length * 6),
        severity: matchedUrgency.length >= 2 ? 'high' : 'medium',
        detail: `Urgency phrases detected: ${matchedUrgency.join(', ')}.`,
      });
    }

    // 5. Cross-check against local IndexedDB ioc_feeds
    const iocs = await db.ioc_feeds.toArray();
    const iocHits: string[] = [];
    for (const ioc of iocs) {
      const val = ioc.value.toLowerCase();
      if (
        lower.includes(val) ||
        extractedDomains.has(val) ||
        extractedUrls.has(val)
      ) {
        iocHits.push(ioc.value);
        evidence.push({
          category: `Threat Intel IOC Match (${ioc.type.toUpperCase()})`,
          weight: 30,
          severity: 'critical',
          detail: `Matched local IOC watchlist entry "${ioc.value}" (Source: ${ioc.source}).`,
        });
      }
    }

    const score = Math.min(
      100,
      evidence.reduce((sum, e) => sum + e.weight, 0)
    );
    const verdictSeverity: Severity =
      score >= 70 ? 'critical' : score >= 40 ? 'high' : score >= 15 ? 'medium' : 'info';
    const verdict =
      score >= 70
        ? 'Malicious Phishing Likely'
        : score >= 40
          ? 'Suspicious / Social Engineering'
          : score >= 15
            ? 'Low Risk — Verify Sender'
            : 'Clean / Benign';

    const findings: ScanFinding[] = evidence.map((ev, i) => ({
      id: `phish-${i}`,
      title: ev.category,
      severity: ev.severity,
      detail: ev.detail,
      indicator: iocHits[0] || Array.from(extractedDomains)[0],
    }));

    await recordToolExecution({
      toolId: mod.id,
      toolName: mod.title,
      category: mod.pillarLabel,
      severity: verdictSeverity,
      summary: `Phishing Triage scored ${score}/100 (${verdict}): extracted ${links.length} link(s), ${iocHits.length} IOC match(es).`,
      metrics: {
        riskScore: score,
        linksExtracted: links.length,
        mismatchedAnchors: links.filter((l) => l.mismatch).length,
        iocHits: iocHits.length,
      },
      findings,
      extractedIndicators: [...Array.from(extractedDomains), ...Array.from(extractedUrls)],
    });

    setReport({
      score,
      verdict,
      verdictSeverity,
      evidence,
      links,
      iocHits,
    });
  };

  const handleUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    if (!f) return;
    const text = await f.text();
    setContent(text);
    await analyzeMessage(text);
    e.target.value = '';
  };

  return (
    <ToolShell
      module={mod}
      onLoadSample={() => {
        setContent(SAMPLE_PHISHING_EML);
        void analyzeMessage(SAMPLE_PHISHING_EML);
      }}
      inputPanel={
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs text-txtsecondary">
              Paste suspicious email HTML/text, SMS messages, or upload a raw <code className="font-mono">.eml</code> file.
            </span>
            <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-borderc bg-surface hover:bg-elevated text-txtprimary cursor-pointer">
              <Upload className="w-3.5 h-3.5" />
              Upload .eml / .txt
              <input type="file" accept=".eml,.txt,.html" className="hidden" onChange={(e) => void handleUpload(e)} />
            </label>
          </div>
          <textarea
            rows={7}
            value={content}
            onChange={(e) => setContent(e.target.value)}
            placeholder="Paste suspicious email body, HTML anchors, or SMS content..."
            className="sd-input w-full rounded-xl p-3 font-mono text-xs"
          />
          <div className="flex justify-end">
            <button
              type="button"
              disabled={!content.trim()}
              onClick={() => void analyzeMessage(content)}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
            >
              <Fish className="w-3.5 h-3.5" />
              Run Phishing Triage
            </button>
          </div>
        </div>
      }
      resultsPanel={
        report ? (
          <div className="space-y-5">
            <div className="p-4 rounded-xl border border-borderc bg-canvas/60 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div className="space-y-1 flex-1">
                <div className="flex items-center gap-2.5">
                  <span className="text-xs font-semibold uppercase tracking-wider text-txtsecondary">
                    Weighted Phishing Risk Score
                  </span>
                  <SeverityBadge severity={report.verdictSeverity} label={report.verdict} />
                </div>
                <div className="w-full h-2.5 rounded-full bg-elevated overflow-hidden mt-2">
                  <div
                    className={`h-full transition-all ${
                      report.score >= 70
                        ? 'bg-red-500'
                        : report.score >= 40
                          ? 'bg-orange-500'
                          : report.score >= 15
                            ? 'bg-amber-500'
                            : 'bg-emerald-500'
                    }`}
                    style={{ width: `${report.score}%` }}
                  />
                </div>
              </div>
              <div className="font-mono text-3xl font-bold text-txtprimary shrink-0">
                {report.score}
                <span className="text-sm font-normal text-txtsecondary">/100</span>
              </div>
            </div>

            {report.evidence.length > 0 && (
              <div className="space-y-2">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-txtsecondary">
                  Itemized Risk Evidence
                </h4>
                <div className="space-y-2">
                  {report.evidence.map((ev, i) => (
                    <div
                      key={`${i}-${ev.category}`}
                      className="p-3 rounded-xl border border-borderc bg-canvas/60 flex items-start justify-between gap-3"
                    >
                      <div className="space-y-0.5">
                        <div className="text-xs font-semibold text-txtprimary flex items-center gap-1.5">
                          <AlertTriangle className="w-3.5 h-3.5 text-amber-500" />
                          {ev.category}
                        </div>
                        <p className="text-xs text-txtsecondary">{ev.detail}</p>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        <span className="font-mono text-xs text-txtsecondary">+{ev.weight}</span>
                        <SeverityBadge severity={ev.severity} />
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {report.links.length > 0 && (
              <div className="space-y-2">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-txtsecondary">
                  Extracted URLs &amp; Anchors ({report.links.length})
                </h4>
                <div className="overflow-x-auto rounded-xl border border-borderc">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-elevated/70 font-mono text-[10px] uppercase text-txtsecondary">
                      <tr>
                        <th className="px-3 py-2">Display Text</th>
                        <th className="px-3 py-2">Actual Target Href</th>
                        <th className="px-3 py-2">Inspection</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-borderc">
                      {report.links.map((l, idx) => (
                        <tr key={`${idx}-${l.href}`}>
                          <td className="px-3 py-2 font-mono text-txtsecondary break-all">{l.displayText}</td>
                          <td className="px-3 py-2 font-mono text-txtprimary break-all">{l.href}</td>
                          <td className="px-3 py-2">
                            <SeverityBadge
                              severity={l.mismatch ? 'critical' : 'info'}
                              label={l.mismatch ? 'Anchor Mismatch' : 'Extracted'}
                            />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        ) : (
          <p className="text-sm text-txtsecondary">
            Paste a suspicious message or click <strong>Load Sample Data</strong> to compute a weighted phishing risk score.
          </p>
        )
      }
    />
  );
}
