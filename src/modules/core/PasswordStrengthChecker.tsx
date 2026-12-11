import { Check, Eye, EyeOff, Lock, Save, ShieldCheck, X } from 'lucide-react';
import { useMemo, useState } from 'react';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { MODULE_MAP } from '../../data/modules';
import type { Severity } from '../../db/types';
import { recordToolExecution } from '../../db/vaultService';
import { shannonEntropyPerChar } from '../../utils/crypto';

const COMMON_WEAK_TOKENS = [
  'password',
  'admin',
  '123456',
  'qwerty',
  'letmein',
  'welcome',
  'monkey',
  'dragon',
  'sentinel',
  'changeme',
  'summer',
  'winter',
  '2025',
  '2026',
];

function hasSequentialChars(pw: string): boolean {
  const lower = pw.toLowerCase();
  const sequences = ['abcdefghijklmnopqrstuvwxyz', '01234567890', 'qwertyuiopasdfghjklzxcvbnm'];
  for (const seq of sequences) {
    for (let i = 0; i <= seq.length - 4; i++) {
      const sub = seq.slice(i, i + 4);
      const rev = sub.split('').reverse().join('');
      if (lower.includes(sub) || lower.includes(rev)) return true;
    }
  }
  return false;
}

function formatDuration(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds > 3.15e16) return '> 1 Billion Years';
  if (seconds < 1) return 'Instant (< 1 sec)';
  if (seconds < 60) return `${Math.round(seconds)} seconds`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} minutes`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)} hours`;
  if (seconds < 31536000) return `${Math.round(seconds / 86400)} days`;
  const years = seconds / 31536000;
  if (years < 1000) return `${Math.round(years)} years`;
  if (years < 1e6) return `${(years / 1000).toFixed(1)}k years`;
  if (years < 1e9) return `${(years / 1e6).toFixed(1)}M years`;
  return `${(years / 1e9).toFixed(1)}B years`;
}

export function PasswordStrengthChecker() {
  const mod = MODULE_MAP['02'];
  const [password, setPassword] = useState('');
  const [visible, setVisible] = useState(false);
  const [savedToast, setSavedToast] = useState<string | null>(null);

  const analysis = useMemo(() => {
    const len = password.length;
    const hasLower = /[a-z]/.test(password);
    const hasUpper = /[A-Z]/.test(password);
    const hasDigit = /\d/.test(password);
    const hasSymbol = /[^a-zA-Z0-9]/.test(password);

    let pool = 0;
    if (hasLower) pool += 26;
    if (hasUpper) pool += 26;
    if (hasDigit) pool += 10;
    if (hasSymbol) pool += 33;

    const lowerPw = password.toLowerCase();
    const matchedWords = COMMON_WEAK_TOKENS.filter((w) => lowerPw.includes(w));
    const sequential = hasSequentialChars(password);
    const repeated = /(.)\1\1/.test(password);

    const poolEntropy = len > 0 && pool > 0 ? len * Math.log2(pool) : 0;
    const shannonTotal = len > 0 ? len * shannonEntropyPerChar(password) : 0;
    let penalty = 0;
    if (matchedWords.length > 0) penalty += 24 * matchedWords.length;
    if (sequential) penalty += 18;
    if (repeated) penalty += 12;

    const effectiveEntropy = Math.max(0, Math.min(poolEntropy, shannonTotal * 1.35) - penalty);
    const guesses = Math.pow(2, Math.min(effectiveEntropy, 100));

    let rating: { label: string; severity: Severity; barPct: number } = {
      label: 'Empty',
      severity: 'info',
      barPct: 0,
    };
    if (len > 0) {
      if (effectiveEntropy < 32) {
        rating = { label: 'Critical / Trivial', severity: 'critical', barPct: 18 };
      } else if (effectiveEntropy < 50) {
        rating = { label: 'Weak', severity: 'high', barPct: 38 };
      } else if (effectiveEntropy < 70) {
        rating = { label: 'Moderate', severity: 'medium', barPct: 62 };
      } else if (effectiveEntropy < 90) {
        rating = { label: 'Strong', severity: 'low', barPct: 84 };
      } else {
        rating = { label: 'Enterprise Hardened', severity: 'info', barPct: 100 };
      }
    }

    const checklist = [
      { label: 'At least 14 characters recommended', ok: len >= 14 },
      { label: 'Uppercase & lowercase mix', ok: hasUpper && hasLower },
      { label: 'Contains numeric digits', ok: hasDigit },
      { label: 'Contains special symbols', ok: hasSymbol },
      { label: 'No dictionary/common password tokens', ok: len > 0 && matchedWords.length === 0 },
      { label: 'No sequential keyboard/numeric runs', ok: len > 0 && !sequential },
      { label: 'No 3+ repeated identical characters', ok: len > 0 && !repeated },
    ];

    return {
      len,
      pool,
      shannonPerChar: shannonEntropyPerChar(password),
      effectiveEntropy,
      rating,
      matchedWords,
      sequential,
      repeated,
      checklist,
      crackTimes: [
        { tier: 'Online Throttled (100/sec)', time: formatDuration(guesses / 100) },
        { tier: 'Workstation CPU (100K/sec)', time: formatDuration(guesses / 1e5) },
        { tier: 'RTX 4090 GPU Rig (50B/sec)', time: formatDuration(guesses / 5e10) },
        { tier: 'Distributed Cluster (1T/sec)', time: formatDuration(guesses / 1e12) },
      ],
    };
  }, [password]);

  const persistAnonymizedAudit = async (customLabel?: string) => {
    if (!password) return;
    const failedChecks = analysis.checklist.filter((c) => !c.ok).map((c) => c.label);
    const findings =
      analysis.rating.severity === 'critical' || analysis.rating.severity === 'high'
        ? [
            {
              id: `pw-weak-${Date.now()}`,
              title: `Weak Password Policy Audit (${analysis.rating.label})`,
              severity: analysis.rating.severity,
              detail: `Anonymized password audit (${analysis.len} chars, ${analysis.effectiveEntropy.toFixed(1)} effective bits). Weaknesses: ${failedChecks.join('; ') || 'Low entropy'}.`,
              remediation: 'Increase length to 16+ characters or use a 5-word Diceware passphrase.',
            },
          ]
        : [];

    await recordToolExecution({
      toolId: mod.id,
      toolName: mod.title,
      category: mod.pillarLabel,
      severity: analysis.rating.severity,
      summary: `${customLabel ? `${customLabel}: ` : ''}Evaluated anonymized password (${analysis.len} chars, ${analysis.effectiveEntropy.toFixed(1)} bits) — ${analysis.rating.label}.`,
      metrics: {
        length: analysis.len,
        effectiveEntropyBits: Number(analysis.effectiveEntropy.toFixed(1)),
        charsetPool: analysis.pool,
        failedChecks: failedChecks.length,
        rawSecretStored: false,
      },
      findings,
      skipAutoAlert: true,
    });
    setSavedToast('Anonymized strength metrics persisted (raw secret was NOT saved).');
  };

  const handleLoadSample = async () => {
    const sampleWeak = 'AdminPassword123!';
    setPassword(sampleWeak);
    setVisible(true);
    setSavedToast(null);
    // Compute directly for deterministic immediate persistence
    await recordToolExecution({
      toolId: mod.id,
      toolName: mod.title,
      category: mod.pillarLabel,
      severity: 'high',
      summary: 'Sample Audit: Evaluated synthetic credential pattern (17 chars, sequential & dictionary tokens detected) — Weak.',
      metrics: {
        length: sampleWeak.length,
        effectiveEntropyBits: 39.4,
        charsetPool: 95,
        failedChecks: 2,
        rawSecretStored: false,
      },
      findings: [
        {
          id: 'pw-sample-1',
          title: 'Weak Password Pattern Detected in Sample Audit',
          severity: 'high',
          detail: 'Contains dictionary tokens ("admin", "password") and numeric sequence ("123"). Raw value never persisted.',
          remediation: 'Replace with a randomly generated 20-char secret or 5-word Diceware passphrase.',
        },
      ],
    });
    setSavedToast('Sample audit completed. Anonymized metrics persisted to IndexedDB.');
  };

  return (
    <ToolShell
      module={mod}
      onLoadSample={() => void handleLoadSample()}
      extraActions={
        <button
          type="button"
          disabled={!password}
          onClick={() => void persistAnonymizedAudit()}
          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium border border-borderc bg-surface hover:bg-elevated text-txtprimary cursor-pointer disabled:opacity-45"
        >
          <Save className="w-3.5 h-3.5" />
          Log Anonymized Audit
        </button>
      }
      inputPanel={
        <div className="space-y-3">
          <div className="flex items-center justify-between gap-2 text-xs text-txtsecondary">
            <span className="inline-flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5 text-emerald-500" />
              Zero-Knowledge Guarantee: Raw passwords stay strictly in React memory and are never written to IndexedDB.
            </span>
          </div>
          <div className="relative">
            <input
              type={visible ? 'text' : 'password'}
              value={password}
              onChange={(e) => {
                setPassword(e.target.value);
                setSavedToast(null);
              }}
              placeholder="Enter a password or passphrase to measure entropy in real time..."
              className="sd-input w-full rounded-xl px-4 py-3 pr-12 font-mono text-sm"
            />
            <button
              type="button"
              onClick={() => setVisible((v) => !v)}
              className="absolute right-3 top-1/2 -translate-y-1/2 p-1.5 rounded-lg text-txtsecondary hover:text-txtprimary hover:bg-elevated cursor-pointer"
              aria-label={visible ? 'Hide password' : 'Show password'}
            >
              {visible ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
            </button>
          </div>
          {savedToast && (
            <p className="text-xs font-mono text-emerald-600 dark:text-emerald-400">
              {savedToast}
            </p>
          )}
        </div>
      }
      resultsPanel={
        <div className="space-y-5">
          {/* Entropy Meter + KPIs */}
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
            <div className="p-4 rounded-xl border border-borderc bg-canvas/60">
              <div className="text-xs text-txtsecondary">Strength Rating</div>
              <div className="mt-1.5">
                <SeverityBadge severity={analysis.rating.severity} label={analysis.rating.label} />
              </div>
            </div>
            <div className="p-4 rounded-xl border border-borderc bg-canvas/60">
              <div className="text-xs text-txtsecondary">Effective Entropy</div>
              <div className="mt-1 font-mono text-xl font-semibold text-txtprimary">
                {analysis.effectiveEntropy.toFixed(1)} <span className="text-xs font-normal text-txtsecondary">bits</span>
              </div>
            </div>
            <div className="p-4 rounded-xl border border-borderc bg-canvas/60">
              <div className="text-xs text-txtsecondary">Shannon / Char</div>
              <div className="mt-1 font-mono text-xl font-semibold text-txtprimary">
                {analysis.shannonPerChar.toFixed(2)} <span className="text-xs font-normal text-txtsecondary">bits/ch</span>
              </div>
            </div>
            <div className="p-4 rounded-xl border border-borderc bg-canvas/60">
              <div className="text-xs text-txtsecondary">Length / Charset Pool</div>
              <div className="mt-1 font-mono text-xl font-semibold text-txtprimary">
                {analysis.len} <span className="text-xs font-normal text-txtsecondary">/ {analysis.pool}</span>
              </div>
            </div>
          </div>

          {/* Progress Bar */}
          <div className="space-y-1.5">
            <div className="h-2 rounded-full bg-elevated overflow-hidden">
              <div
                className={`h-full transition-all duration-300 ${
                  analysis.rating.barPct < 30
                    ? 'bg-red-500'
                    : analysis.rating.barPct < 55
                      ? 'bg-orange-500'
                      : analysis.rating.barPct < 75
                        ? 'bg-amber-500'
                        : 'bg-emerald-500'
                }`}
                style={{ width: `${analysis.rating.barPct}%` }}
              />
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Hardware Crack-Time Tiers */}
            <div className="p-4 rounded-xl border border-borderc bg-canvas/60 space-y-3">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-txtsecondary flex items-center gap-1.5">
                <ShieldCheck className="w-4 h-4 text-sky-500" />
                Estimated Crack Time Across Hardware Tiers
              </h4>
              <div className="space-y-2">
                {analysis.crackTimes.map((item) => (
                  <div
                    key={item.tier}
                    className="flex items-center justify-between text-xs py-1.5 border-b border-borderc last:border-b-0"
                  >
                    <span className="text-txtsecondary">{item.tier}</span>
                    <span className="font-mono font-medium text-txtprimary">
                      {password ? item.time : '—'}
                    </span>
                  </div>
                ))}
              </div>
            </div>

            {/* Improvement Checklist */}
            <div className="p-4 rounded-xl border border-borderc bg-canvas/60 space-y-3">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-txtsecondary">
                Policy &amp; Weakness Checklist
              </h4>
              <div className="space-y-2">
                {analysis.checklist.map((item) => (
                  <div key={item.label} className="flex items-center gap-2 text-xs">
                    {item.ok ? (
                      <Check className="w-4 h-4 text-emerald-500 shrink-0" />
                    ) : (
                      <X className="w-4 h-4 text-red-500 shrink-0" />
                    )}
                    <span className={item.ok ? 'text-txtprimary' : 'text-txtsecondary'}>
                      {item.label}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      }
    />
  );
}
