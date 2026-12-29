export type Disposable = { dispose(): void };

export type PluginHost = {
  apiVersion: number;
  context?: unknown;
  request<T = unknown>(method: string, params?: Record<string, unknown>): Promise<T>;
  onTheme(listener: (tokens: Record<string, string>) => void): Disposable;
};

export type PluginContext =
  | { kind: "settings-page"; settings: { id: string; page: string } }
  | {
      kind: "workspace-tool";
      visible?: boolean;
      tool: { id: string; kind?: string };
      project?: { projectId?: string };
      session?: { sessionId?: string };
    };

export type ReaToolchainConfig = {
  nodePath?: string;
  npmPath?: string;
  npmRegistry?: string;
  nodeDistBaseUrl?: string;
  pinnedReaVersion?: string;
  ghidraInstallDir?: string;
  javaHome?: string;
  idaPath?: string;
  hopperPath?: string;
  jadxMcpJar?: string;
  timeoutSeconds?: number;
};

export type NodeStatus = {
  available: boolean;
  compatible: boolean;
  source: "configured" | "managed" | "system" | "missing";
  nodePath?: string;
  npmPath?: string;
  version?: string;
  requirement: string;
  error?: string;
};

export type ReaRuntimeStatus = {
  installed: boolean;
  activeVersion?: string;
  previousVersion?: string;
  installedVersions: string[];
  latestVersion?: string;
  updateAvailable: boolean;
  entrypointPath?: string;
  integrity?: string;
  installedAt?: string;
  node: NodeStatus;
  error?: string;
};

export type EvidenceRecordSummary = {
  id: string;
  tool: string;
  target?: string;
  provider?: string;
  reaVersion?: string;
  status: string;
  summary: string;
  evidenceFile: string;
  reaEvidenceId?: string;
  unknownCount?: number;
  createdAt: string;
};

export type DoctorReport = {
  healthy?: boolean;
  native_analysis?: {
    status?: string;
    available_providers?: string[];
    blocking_checks?: string[];
    unknown_providers?: string[];
  };
  checks?: Array<{
    name?: string;
    status?: string;
    detail?: string;
    remediation?: string;
  }>;
  [key: string]: unknown;
};

export type SessionOverview = {
  runtime: ReaRuntimeStatus;
  config: ReaToolchainConfig;
  latestDoctor?: {
    record: EvidenceRecordSummary;
    report: DoctorReport;
  } | null;
  records: EvidenceRecordSummary[];
};

export type UpstreamToolDescriptor = {
  name: string;
  description?: string;
};

export type CatalogResponse = {
  reaVersion: string;
  count: number;
  tools: UpstreamToolDescriptor[];
};

export type EvidenceDetailResponse = {
  record: EvidenceRecordSummary;
  payload?: unknown;
  view?: unknown;
};

export const SETTINGS_CONFIG_KEY = "rea.settings";
