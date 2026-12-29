import { loggedAction } from "../logging";
import {
  SETTINGS_CONFIG_KEY,
  type DoctorReport,
  type Job,
  type PluginHost,
  type ReaRuntimeStatus,
  type ReaToolchainConfig,
  type WorkbenchState,
} from "../types";

type RawMCPResult = {
  isError?: boolean;
  structuredContent?: unknown;
  content?: Array<{ type?: string; text?: string }>;
};

/** Unwrap a raw MCP CallToolResult returned by Desktop's frontend MCP bridge. */
export function unwrapMCPResult<T>(raw: unknown): T {
  if (!raw || typeof raw !== "object") {
    throw new Error("MCP 返回内容为空或格式无效");
  }
  const envelope = raw as RawMCPResult;
  const text = (envelope.content ?? [])
    .map((item) => item?.text)
    .filter((t): t is string => Boolean(t && t.trim()))
    .join("\n");
  if (envelope.isError) {
    throw new Error(text || "REA 工具调用返回失败状态");
  }
  if (envelope.structuredContent !== undefined) {
    return envelope.structuredContent as T;
  }
  if (text) return JSON.parse(text) as T;
  return raw as T;
}

async function call<T>(host: PluginHost, method: string, params: Record<string, unknown> = {}): Promise<T> {
  return unwrapMCPResult<T>(await host.request(method, params));
}

export async function loadSavedSettings(host: PluginHost): Promise<ReaToolchainConfig> {
  const res = await host.request<{ value?: unknown }>("host.config.get", { key: SETTINGS_CONFIG_KEY });
  if (!res || res.value === null || res.value === undefined) return {};
  if (typeof res.value !== "object" || Array.isArray(res.value)) {
    throw new Error("插件配置 rea.settings 格式损坏");
  }
  return res.value as ReaToolchainConfig;
}

export async function saveSettings(host: PluginHost, cfg: ReaToolchainConfig): Promise<void> {
  await loggedAction("rea.settings.save", { hasNodePath: Boolean(cfg.nodePath) }, async () => {
    await host.request("host.config.set", { key: SETTINGS_CONFIG_KEY, value: cfg });
  });
}

/** Hand the saved settings to the sidecar. The settings page cannot reach it by itself. */
export async function syncSettings(host: PluginHost): Promise<void> {
  const saved = await loadSavedSettings(host);
  if (Object.keys(saved).length > 0) {
    await call(host, "xsec.rea.config.sync", { config: saved });
  }
}

export function fetchState(host: PluginHost): Promise<WorkbenchState> {
  return call(host, "xsec.rea.workbench.state");
}

export async function cancelStep(host: PluginHost, stepId: string): Promise<void> {
  await loggedAction("rea.step.cancel", { stepId }, async () => {
    await call(host, "xsec.rea.step.cancel", { stepId });
  });
}

export function runtimeStatus(
  host: PluginHost,
  checkLatest: boolean,
): Promise<{ runtime: ReaRuntimeStatus; job: Job }> {
  return call(host, "xsec.rea.runtime.status", { checkLatest });
}

export type RuntimeAction =
  | "install"
  | "upgrade"
  | "switch"
  | "rollback"
  | "install_node"
  | "install_engine"
  | "cancel_engine";

/** Start an install or version change. It runs in the background; the job shows how it goes. */
export function manageRuntime(host: PluginHost, action: RuntimeAction, version?: string): Promise<{ job: Job }> {
  return loggedAction("rea.runtime.manage", { action, version }, () =>
    call(host, "xsec.rea.runtime.manage", version?.trim() ? { action, version: version.trim() } : { action }),
  );
}

export function runDoctor(host: PluginHost): Promise<{ report: DoctorReport }> {
  return loggedAction("rea.doctor", {}, () => call(host, "xsec.rea.doctor"));
}
