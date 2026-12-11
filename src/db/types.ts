export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type AlertStatus = 'open' | 'acknowledged' | 'resolved';

export type ExecutionMode = 'browser' | 'agent';

export type PillarId = 'core' | 'files' | 'network' | 'audit' | 'workflow';

export type IocType = 'ip' | 'domain' | 'url' | 'sha256';

export type TrackedAssetType = 'tls_cert' | 'domain' | 'port' | 'lan_device';

export interface ScanFinding {
  id: string;
  title: string;
  severity: Severity;
  detail: string;
  indicator?: string;
  remediation?: string;
}

export interface ScanRun {
  id?: number;
  toolId: string;
  toolName: string;
  category: string;
  severity: Severity;
  timestamp: string;
  summary: string;
  metrics: Record<string, string | number | boolean>;
  findings: ScanFinding[];
}

export interface FimBaseline {
  id?: number;
  fileName: string;
  sha256: string;
  fileSize: number;
  updatedAt: string;
}

export interface IocFeed {
  id?: number;
  type: IocType;
  value: string;
  severity: Severity;
  source: string;
  createdAt: string;
}

export interface TrackedAsset {
  id?: number;
  assetType: TrackedAssetType;
  identifier: string;
  expiryDate?: string;
  status: string;
  metadata?: Record<string, string | number | boolean>;
  updatedAt: string;
}

export interface TimelineEvent {
  id?: number;
  timestamp: string;
  sourceTool: string;
  severity: Severity;
  entity: string;
  summary: string;
}

export interface SecurityAlert {
  id?: number;
  status: AlertStatus;
  severity: Severity;
  toolId: string;
  title: string;
  details: string;
  createdAt: string;
}

export interface ModuleDefinition {
  id: string;
  number: string;
  title: string;
  purpose: string;
  pillar: PillarId;
  pillarLabel: string;
  mode: ExecutionMode;
  keywords: string[];
}
