export type Disposable = { dispose(): void };

export type PluginHost = {
  apiVersion: number;
  context?: unknown;
  request<T = unknown>(method: string, params?: Record<string, unknown>): Promise<T>;
  onData(stream: string, listener: (payload: ArrayBuffer) => void): Disposable;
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
  node: NodeStatus;
  error?: string;
};

export type Job = { action?: string; running: boolean; error?: string };

export type Readiness = {
  node: NodeStatus;
  installed: boolean;
  reaVersion?: string;
  reaError?: string;
  job: Job;
  /** null until rea doctor has run. */
  providers: string[] | null;
  engine: EngineStatus;
};

/** The Ghidra and JDK the plugin can install itself. */
export type EngineStatus = {
  /** False where there is nothing to download for this platform. */
  supported: boolean;
  version?: string;
  downloadBytes?: number;
  installed: boolean;
  running: boolean;
  phase?: "download_ghidra" | "download_jdk" | "download_natives" | "unpack";
  done?: number;
  total?: number;
  error?: string;
};

export type StepStatus = "queued" | "running" | "done" | "failed" | "cancelled" | "interrupted";

export type Step = {
  id: string;
  seq: number;
  /** Subagent ID; absent for the main Agent. */
  actor?: string;
  purpose: string;
  tool: string;
  arguments: Record<string, unknown>;
  target?: string;
  status: StepStatus;
  requestedAt: string;
  durationMs?: number;
  progress?: Array<{ atMs: number; message: string }>;
  digest?: { headline?: string; rows?: Array<{ k: string; v: string }>; gaps?: string[] };
  error?: string;
  /** REA could not run it for want of a decompile engine. */
  needsEngine?: boolean;
  resultBytes?: number;
  deliveredAt?: string;
};

export type Investigation = {
  steps: Step[];
  conclusion?: { text: string; steps: number[]; at: string };
};

export type WorkbenchState = { investigation: Investigation; readiness: Readiness };

export type DoctorReport = {
  native_analysis?: { available_providers?: string[] };
  checks?: Array<{ name?: string; status?: string; detail?: string; remediation?: string }>;
};

export const SETTINGS_CONFIG_KEY = "rea.settings";
