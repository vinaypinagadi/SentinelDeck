import { db, ensureDatabaseReady, SEED_IOC_FEEDS } from './database';
import type {
  FimBaseline,
  IocFeed,
  ScanFinding,
  ScanRun,
  SecurityAlert,
  Severity,
  TimelineEvent,
  TrackedAsset,
} from './types';

export interface TimelineEntryInput {
  timestamp?: string;
  severity: Severity;
  entity: string;
  summary: string;
}

export interface RecordToolExecutionPayload {
  toolId: string;
  toolName: string;
  category: string;
  severity: Severity;
  summary: string;
  metrics: Record<string, string | number | boolean>;
  findings: ScanFinding[];
  extractedIndicators?: string[];
  timelineEntries?: TimelineEntryInput[];
  skipAutoAlert?: boolean;
}

export interface RecordToolExecutionResult {
  runId: number;
  timestamp: string;
  iocMatches: IocFeed[];
  alertsCreated: number;
}

export interface VaultExportPayload {
  app: 'SentinelDeck';
  version: 1;
  exportedAt: string;
  tables: {
    scan_runs: ScanRun[];
    fim_baselines: FimBaseline[];
    ioc_feeds: IocFeed[];
    tracked_assets: TrackedAsset[];
    timeline_events: TimelineEvent[];
    alerts: SecurityAlert[];
  };
}

const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function maxSeverity(a: Severity, b: Severity): Severity {
  return SEVERITY_RANK[a] >= SEVERITY_RANK[b] ? a : b;
}

const IP_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
const SHA256_RE = /\b[a-f0-9]{64}\b/gi;
const URL_RE = /\bhttps?:\/\/[^\s"'<>()]+/gi;
const DOMAIN_RE = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})\b/gi;

export function extractIndicatorsFromStrings(inputs: string[]): string[] {
  const found = new Set<string>();
  for (const raw of inputs) {
    if (!raw) continue;
    const normalized = raw.trim();
    if (!normalized) continue;
    found.add(normalized.toLowerCase());
    for (const m of normalized.match(IP_RE) ?? []) found.add(m.toLowerCase());
    for (const m of normalized.match(SHA256_RE) ?? []) found.add(m.toLowerCase());
    for (const m of normalized.match(URL_RE) ?? []) {
      const cleaned = m.replace(/[.,;!?)]+$/, '').toLowerCase();
      found.add(cleaned);
      try {
        const u = new URL(cleaned);
        found.add(u.hostname.toLowerCase());
      } catch {
        // Ignore invalid URL fragments
      }
    }
    for (const m of normalized.match(DOMAIN_RE) ?? []) found.add(m.toLowerCase());
  }
  return Array.from(found);
}

export async function recordToolExecution(
  payload: RecordToolExecutionPayload
): Promise<RecordToolExecutionResult> {
  await ensureDatabaseReady();
  const timestamp = new Date().toISOString();

  const candidateStrings: string[] = [...(payload.extractedIndicators ?? [])];
  for (const f of payload.findings) {
    if (f.indicator) candidateStrings.push(f.indicator);
    if (f.detail) candidateStrings.push(f.detail);
  }
  const normalizedIndicators = extractIndicatorsFromStrings(candidateStrings);
  const indicatorSet = new Set(normalizedIndicators);

  let runId = 0;
  let alertsCreated = 0;
  const matchedIocs: IocFeed[] = [];

  await db.transaction(
    'rw',
    [db.scan_runs, db.ioc_feeds, db.timeline_events, db.alerts],
    async () => {
      // 1. Insert scan run
      runId = await db.scan_runs.add({
        toolId: payload.toolId,
        toolName: payload.toolName,
        category: payload.category,
        severity: payload.severity,
        timestamp,
        summary: payload.summary,
        metrics: payload.metrics,
        findings: payload.findings,
      });

      // 2. Match against IOC watchlist
      const allIocs = await db.ioc_feeds.toArray();
      const matchedKeys = new Set<string>();
      for (const ioc of allIocs) {
        const val = ioc.value.trim().toLowerCase();
        if (!val) continue;
        const isHit =
          indicatorSet.has(val) ||
          normalizedIndicators.some((ind) => ind === val || (ioc.type === 'domain' && ind.endsWith(`.${val}`)));
        if (isHit && !matchedKeys.has(`${ioc.type}:${val}`)) {
          matchedKeys.add(`${ioc.type}:${val}`);
          matchedIocs.push(ioc);
        }
      }

      for (const ioc of matchedIocs) {
        const alertSeverity = maxSeverity(ioc.severity, 'high');
        await db.alerts.add({
          status: 'open',
          severity: alertSeverity,
          toolId: payload.toolId,
          title: `IOC Watchlist Hit (${ioc.type.toUpperCase()}): ${ioc.value}`,
          details: `Matched during ${payload.toolName} (#${payload.toolId}). Intelligence source: ${ioc.source}.`,
          createdAt: timestamp,
        });
        alertsCreated += 1;

        await db.timeline_events.add({
          timestamp,
          sourceTool: `${payload.toolId} ${payload.toolName}`,
          severity: alertSeverity,
          entity: ioc.value,
          summary: `IOC match [${ioc.type.toUpperCase()}] from ${ioc.source} detected during ${payload.toolName}.`,
        });
      }

      // 3. Write timeline events
      if (payload.timelineEntries && payload.timelineEntries.length > 0) {
        const events: TimelineEvent[] = payload.timelineEntries.map((entry) => ({
          timestamp: entry.timestamp || timestamp,
          sourceTool: `${payload.toolId} ${payload.toolName}`,
          severity: entry.severity,
          entity: entry.entity,
          summary: entry.summary,
        }));
        await db.timeline_events.bulkAdd(events);
      } else {
        await db.timeline_events.add({
          timestamp,
          sourceTool: `${payload.toolId} ${payload.toolName}`,
          severity: payload.severity,
          entity: payload.toolName,
          summary: payload.summary,
        });
      }

      // 4. Create alerts for high/critical findings
      if (!payload.skipAutoAlert) {
        const highFindings = payload.findings.filter(
          (f) => f.severity === 'high' || f.severity === 'critical'
        );
        if (highFindings.length > 0) {
          const seenTitles = new Set<string>();
          for (const finding of highFindings.slice(0, 12)) {
            if (seenTitles.has(finding.title)) continue;
            seenTitles.add(finding.title);
            await db.alerts.add({
              status: 'open',
              severity: finding.severity,
              toolId: payload.toolId,
              title: finding.title,
              details: `${finding.detail}${finding.indicator ? ` [Indicator: ${finding.indicator}]` : ''}`,
              createdAt: timestamp,
            });
            alertsCreated += 1;
          }
        } else if (payload.severity === 'high' || payload.severity === 'critical') {
          await db.alerts.add({
            status: 'open',
            severity: payload.severity,
            toolId: payload.toolId,
            title: `${payload.toolName}: ${payload.severity.toUpperCase()} severity detection`,
            details: payload.summary,
            createdAt: timestamp,
          });
          alertsCreated += 1;
        }
      }
    }
  );

  return {
    runId,
    timestamp,
    iocMatches: matchedIocs,
    alertsCreated,
  };
}

export async function upsertTrackedAsset(asset: Omit<TrackedAsset, 'id'>): Promise<number> {
  await ensureDatabaseReady();
  const existing = await db.tracked_assets
    .where('identifier')
    .equals(asset.identifier)
    .and((item) => item.assetType === asset.assetType)
    .first();

  if (existing?.id) {
    await db.tracked_assets.update(existing.id, {
      ...asset,
      updatedAt: asset.updatedAt || new Date().toISOString(),
    });
    return existing.id;
  }

  return db.tracked_assets.add({
    ...asset,
    updatedAt: asset.updatedAt || new Date().toISOString(),
  });
}

export async function exportVaultToJson(): Promise<string> {
  await ensureDatabaseReady();
  const [scan_runs, fim_baselines, ioc_feeds, tracked_assets, timeline_events, alerts] =
    await Promise.all([
      db.scan_runs.toArray(),
      db.fim_baselines.toArray(),
      db.ioc_feeds.toArray(),
      db.tracked_assets.toArray(),
      db.timeline_events.toArray(),
      db.alerts.toArray(),
    ]);

  const payload: VaultExportPayload = {
    app: 'SentinelDeck',
    version: 1,
    exportedAt: new Date().toISOString(),
    tables: {
      scan_runs,
      fim_baselines,
      ioc_feeds,
      tracked_assets,
      timeline_events,
      alerts,
    },
  };

  return JSON.stringify(payload, null, 2);
}

export async function importVaultFromJson(rawJson: string): Promise<{ importedCounts: Record<string, number> }> {
  await ensureDatabaseReady();
  const parsed = JSON.parse(rawJson) as Partial<VaultExportPayload>;
  if (!parsed || parsed.app !== 'SentinelDeck' || !parsed.tables) {
    throw new Error('Invalid SentinelDeck vault JSON format.');
  }

  const tables = parsed.tables;
  const counts: Record<string, number> = {};

  await db.transaction(
    'rw',
    [db.scan_runs, db.fim_baselines, db.ioc_feeds, db.tracked_assets, db.timeline_events, db.alerts],
    async () => {
      await Promise.all([
        db.scan_runs.clear(),
        db.fim_baselines.clear(),
        db.ioc_feeds.clear(),
        db.tracked_assets.clear(),
        db.timeline_events.clear(),
        db.alerts.clear(),
      ]);

      if (Array.isArray(tables.scan_runs) && tables.scan_runs.length > 0) {
        await db.scan_runs.bulkPut(tables.scan_runs);
      }
      if (Array.isArray(tables.fim_baselines) && tables.fim_baselines.length > 0) {
        await db.fim_baselines.bulkPut(tables.fim_baselines);
      }
      if (Array.isArray(tables.ioc_feeds) && tables.ioc_feeds.length > 0) {
        await db.ioc_feeds.bulkPut(tables.ioc_feeds);
      }
      if (Array.isArray(tables.tracked_assets) && tables.tracked_assets.length > 0) {
        await db.tracked_assets.bulkPut(tables.tracked_assets);
      }
      if (Array.isArray(tables.timeline_events) && tables.timeline_events.length > 0) {
        await db.timeline_events.bulkPut(tables.timeline_events);
      }
      if (Array.isArray(tables.alerts) && tables.alerts.length > 0) {
        await db.alerts.bulkPut(tables.alerts);
      }

      counts.scan_runs = tables.scan_runs?.length ?? 0;
      counts.fim_baselines = tables.fim_baselines?.length ?? 0;
      counts.ioc_feeds = tables.ioc_feeds?.length ?? 0;
      counts.tracked_assets = tables.tracked_assets?.length ?? 0;
      counts.timeline_events = tables.timeline_events?.length ?? 0;
      counts.alerts = tables.alerts?.length ?? 0;
    }
  );

  return { importedCounts: counts };
}

export async function clearVault(reseedDefaultIocs = false): Promise<void> {
  await ensureDatabaseReady();
  await db.transaction(
    'rw',
    [db.scan_runs, db.fim_baselines, db.ioc_feeds, db.tracked_assets, db.timeline_events, db.alerts],
    async () => {
      await Promise.all([
        db.scan_runs.clear(),
        db.fim_baselines.clear(),
        db.ioc_feeds.clear(),
        db.tracked_assets.clear(),
        db.timeline_events.clear(),
        db.alerts.clear(),
      ]);
      if (reseedDefaultIocs) {
        await db.ioc_feeds.bulkAdd(SEED_IOC_FEEDS);
      }
    }
  );
}
