import Dexie, { type Table } from 'dexie';
import type {
  FimBaseline,
  IocFeed,
  ScanRun,
  SecurityAlert,
  TimelineEvent,
  TrackedAsset,
} from './types';

export const SEED_IOC_FEEDS: Omit<IocFeed, 'id'>[] = [
  {
    type: 'ip',
    value: '185.220.101.47',
    severity: 'critical',
    source: 'AbuseIPDB-TorExit-Feed',
    createdAt: '2026-12-01T08:00:00.000Z',
  },
  {
    type: 'ip',
    value: '45.155.205.93',
    severity: 'high',
    source: 'ThreatFox-BruteForce',
    createdAt: '2026-12-02T10:15:00.000Z',
  },
  {
    type: 'ip',
    value: '198.51.100.77',
    severity: 'high',
    source: 'Sentinel-C2-Watchlist',
    createdAt: '2026-12-03T14:30:00.000Z',
  },
  {
    type: 'domain',
    value: 'secure-login-verify-auth.example',
    severity: 'critical',
    source: 'OpenPhish-Sample',
    createdAt: '2026-12-04T09:20:00.000Z',
  },
  {
    type: 'domain',
    value: 'update-cdn-telemetry.invalid',
    severity: 'high',
    source: 'MalwareBazaar-DNS',
    createdAt: '2026-12-05T11:45:00.000Z',
  },
  {
    type: 'url',
    value: 'https://secure-login-verify-auth.example/sso/oauth-token',
    severity: 'critical',
    source: 'PhishTank-Enterprise',
    createdAt: '2026-12-06T16:10:00.000Z',
  },
  {
    type: 'sha256',
    value: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
    severity: 'critical',
    source: 'VirusTotal-Payload-Sample',
    createdAt: '2026-12-07T12:00:00.000Z',
  },
  {
    type: 'sha256',
    value: '4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a',
    severity: 'high',
    source: 'Lab-Dropper-Intel',
    createdAt: '2026-12-08T17:40:00.000Z',
  },
];

export class SentinelDeckDatabase extends Dexie {
  scan_runs!: Table<ScanRun, number>;
  fim_baselines!: Table<FimBaseline, number>;
  ioc_feeds!: Table<IocFeed, number>;
  tracked_assets!: Table<TrackedAsset, number>;
  timeline_events!: Table<TimelineEvent, number>;
  alerts!: Table<SecurityAlert, number>;

  constructor() {
    super('SentinelDeckDB');
    this.version(1).stores({
      scan_runs: '++id, toolId, toolName, category, severity, timestamp',
      fim_baselines: '++id, fileName, sha256, fileSize, updatedAt',
      ioc_feeds: '++id, type, value, severity, source, createdAt',
      tracked_assets: '++id, assetType, identifier, expiryDate, status, updatedAt',
      timeline_events: '++id, timestamp, sourceTool, severity, entity, summary',
      alerts: '++id, status, severity, toolId, title, details, createdAt',
    });

    this.on('populate', () => {
      return this.ioc_feeds.bulkAdd(SEED_IOC_FEEDS);
    });
  }
}

export const db = new SentinelDeckDatabase();

export async function ensureDatabaseReady(): Promise<void> {
  if (!db.isOpen()) {
    await db.open();
  }
}
