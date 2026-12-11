import { FileCode2, Upload } from 'lucide-react';
import { useState, type ChangeEvent } from 'react';
import { SeverityBadge } from '../../components/SeverityBadge';
import { ToolShell } from '../../components/ToolShell';
import { MODULE_MAP } from '../../data/modules';
import { SAMPLE_CONFIG_DOCKERFILE_ENV } from '../../data/samples';
import type { ScanFinding, Severity } from '../../db/types';
import { recordToolExecution } from '../../db/vaultService';

interface LintIssue {
  line: number;
  rule: string;
  severity: Severity;
  snippet: string;
  fix: string;
}

const LINT_RULES: Array<{
  name: string;
  pattern: RegExp;
  severity: Severity;
  fix: string;
}> = [
  {
    name: 'Container Running as Root (USER root)',
    pattern: /^\s*USER\s+root\b/i,
    severity: 'high',
    fix: 'Create and switch to a non-root service user (e.g. USER node or USER 10001).',
  },
  {
    name: 'TLS Verification Disabled',
    pattern: /(NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*0|TLS_REJECT_UNAUTHORIZED\s*=\s*0|ssl_verify\s*[:=]\s*false|insecure_skip_verify\s*[:=]\s*true)/i,
    severity: 'critical',
    fix: 'Remove TLS bypass flags and configure trusted CA certificates.',
  },
  {
    name: 'Wildcard CORS Origin (*)',
    pattern: /(CORS_ALLOWED_ORIGINS|Access-Control-Allow-Origin|cors_origins?)\s*[:=]\s*["']?\*["']?/i,
    severity: 'high',
    fix: 'Restrict CORS origins to an explicit allowlist of trusted HTTPS domains.',
  },
  {
    name: 'Debug Mode Enabled',
    pattern: /(DEBUG\s*[:=]\s*true|NODE_ENV\s*[:=]\s*development)/i,
    severity: 'medium',
    fix: 'Set DEBUG=false and NODE_ENV=production before deployment.',
  },
  {
    name: 'Weak / Hardcoded Signing Secret',
    pattern: /(JWT_SECRET|APP_SECRET|SESSION_SECRET)\s*[:=]\s*["']?(secret|secret123|changeme|password|dev|123456)["']?$/i,
    severity: 'critical',
    fix: 'Generate a 256-bit CSPRNG secret and inject via secrets manager.',
  },
  {
    name: 'Unrestricted All-Interface Bind (0.0.0.0)',
    pattern: /(BIND_HOST|HOST|LISTEN)\s*[:=]\s*["']?0\.0\.0\.0["']?/i,
    severity: 'medium',
    fix: 'Bind internal services to 127.0.0.1 or private VPC interface.',
  },
  {
    name: 'Exposed Database / Cache Port in Container',
    pattern: /^\s*EXPOSE\s+.*\b(5432|6379|27017|3306|9200)\b/i,
    severity: 'high',
    fix: 'Avoid exposing database ports publicly; communicate over isolated internal container networks.',
  },
];

export function ConfigurationLinter() {
  const mod = MODULE_MAP['24'];
  const [configText, setConfigText] = useState('');
  const [issues, setIssues] = useState<LintIssue[] | null>(null);

  const lintConfig = async (text: string, label = 'Configuration Input') => {
    const lines = text.split(/\r?\n/);
    const found: LintIssue[] = [];

    lines.forEach((rawLine, idx) => {
      const trimmed = rawLine.trim();
      if (!trimmed || trimmed.startsWith('#')) return;
      for (const rule of LINT_RULES) {
        if (rule.pattern.test(trimmed)) {
          found.push({
            line: idx + 1,
            rule: rule.name,
            severity: rule.severity,
            snippet: trimmed,
            fix: rule.fix,
          });
        }
      }
    });

    setIssues(found);

    const findings: ScanFinding[] = found.map((f, i) => ({
      id: `cfg-${i}-L${f.line}`,
      title: `${f.rule} (Line ${f.line})`,
      severity: f.severity,
      detail: `Line ${f.line}: ${f.snippet}`,
      remediation: f.fix,
    }));

    const topSev: Severity = found.some((f) => f.severity === 'critical')
      ? 'critical'
      : found.some((f) => f.severity === 'high')
        ? 'high'
        : found.length > 0
          ? 'medium'
          : 'info';

    await recordToolExecution({
      toolId: mod.id,
      toolName: mod.title,
      category: mod.pillarLabel,
      severity: topSev,
      summary: `Linted ${lines.length} line(s) of ${label}: flagged ${found.length} security misconfiguration(s).`,
      metrics: {
        linesChecked: lines.length,
        misconfigurations: found.length,
        criticalIssues: found.filter((f) => f.severity === 'critical').length,
      },
      findings,
    });
  };

  const handleUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    if (!f) return;
    const text = await f.text();
    setConfigText(text);
    await lintConfig(text, f.name);
    e.target.value = '';
  };

  return (
    <ToolShell
      module={mod}
      onLoadSample={() => {
        setConfigText(SAMPLE_CONFIG_DOCKERFILE_ENV);
        void lintConfig(SAMPLE_CONFIG_DOCKERFILE_ENV, 'Dockerfile + .env (Sample)');
      }}
      inputPanel={
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs text-txtsecondary">
              Lint <code className="font-mono">.env</code>, <code className="font-mono">Dockerfile</code>, YAML, or JSON configs for insecure defaults.
            </span>
            <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-borderc bg-surface hover:bg-elevated text-txtprimary cursor-pointer">
              <Upload className="w-3.5 h-3.5" />
              Upload Config File
              <input type="file" className="hidden" onChange={(e) => void handleUpload(e)} />
            </label>
          </div>
          <textarea
            rows={7}
            value={configText}
            onChange={(e) => setConfigText(e.target.value)}
            placeholder="Paste Dockerfile, .env, YAML, or JSON configuration..."
            className="sd-input w-full rounded-xl p-3 font-mono text-xs"
          />
          <div className="flex justify-end">
            <button
              type="button"
              disabled={!configText.trim()}
              onClick={() => void lintConfig(configText)}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white cursor-pointer disabled:opacity-50"
            >
              <FileCode2 className="w-3.5 h-3.5" />
              Lint Configuration
            </button>
          </div>
        </div>
      }
      resultsPanel={
        issues ? (
          issues.length > 0 ? (
            <div className="space-y-2.5">
              {issues.map((issue, idx) => (
                <div
                  key={`${idx}-${issue.line}`}
                  className="p-4 rounded-xl border border-borderc bg-canvas/60 space-y-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs px-2 py-0.5 rounded bg-elevated text-txtsecondary">
                        Line {issue.line}
                      </span>
                      <span className="text-xs font-semibold text-txtprimary">{issue.rule}</span>
                    </div>
                    <SeverityBadge severity={issue.severity} />
                  </div>
                  <pre className="p-2 rounded-lg bg-surface border border-borderc font-mono text-xs text-red-600 dark:text-red-400 overflow-x-auto">
                    {issue.snippet}
                  </pre>
                  <p className="text-xs text-txtsecondary">
                    <strong className="text-sky-600 dark:text-sky-400">Guidance:</strong> {issue.fix}
                  </p>
                </div>
              ))}
            </div>
          ) : (
            <div className="p-4 rounded-xl border border-emerald-500/30 bg-emerald-500/10 text-xs text-emerald-700 dark:text-emerald-300 font-medium">
              Zero insecure configuration directives found.
            </div>
          )
        ) : (
          <p className="text-sm text-txtsecondary">
            Paste a Dockerfile / `.env` / YAML config or click <strong>Load Sample Data</strong> to audit misconfigurations.
          </p>
        )
      }
    />
  );
}
