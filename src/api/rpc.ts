import { loggedAction } from "../logging";
import {
  SETTINGS_CONFIG_KEY,
  type CatalogResponse,
  type DoctorReport,
  type EvidenceDetailResponse,
  type EvidenceRecordSummary,
  type PluginHost,
  type ReaRuntimeStatus,
  type ReaToolchainConfig,
  type SessionOverview,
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
  if (envelope.isError) {
    throw new Error(extractErrorText(envelope));
  }
  if (envelope.structuredContent !== undefined) {
    return envelope.structuredContent as T;
  }
  if (Array.isArray(envelope.content)) {
    const textItem = envelope.content.find((item) => typeof item?.text === "string");
    if (textItem?.text) {
      return JSON.parse(textItem.text) as T;
    }
  }
  return raw as T;
}

function extractErrorText(envelope: RawMCPResult): string {
  if (Array.isArray(envelope.content)) {
    const msg = envelope.content
      .map((item) => item?.text)
      .filter((t): t is string => Boolean(t && t.trim()))
      .join("\n");
    if (msg) return msg;
  }
  return "REA 工具调用返回失败状态";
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

export async function syncConfigToSidecar(
  host: PluginHost,
  cfg: ReaToolchainConfig,
): Promise<{ config: ReaToolchainConfig }> {
  const raw = await host.request("xsec.rea.config.sync", { config: cfg });
  return unwrapMCPResult<{ config: ReaToolchainConfig }>(raw);
}

export async function fetchOverview(host: PluginHost, limit = 30): Promise<SessionOverview> {
  const raw = await host.request("xsec.rea.session.overview", { limit });
  return unwrapMCPResult<SessionOverview>(raw);
}

export async function checkRuntimeStatus(
  host: PluginHost,
  checkLatest: boolean,
): Promise<{ runtime: ReaRuntimeStatus; config: ReaToolchainConfig }> {
  return loggedAction("rea.runtime.status", { checkLatest }, async () => {
    const raw = await host.request("xsec.rea.runtime.status", { checkLatest });
    return unwrapMCPResult<{ runtime: ReaRuntimeStatus; config: ReaToolchainConfig }>(raw);
  });
}

export async function manageRuntime(
  host: PluginHost,
  action: "install" | "upgrade" | "switch" | "rollback" | "install_node",
  version?: string,
): Promise<{ action: string; runtime: ReaRuntimeStatus }> {
  return loggedAction("rea.runtime.manage", { action, version }, async () => {
    const params: Record<string, unknown> = { action };
    if (version && version.trim()) params.version = version.trim();
    const raw = await host.request("xsec.rea.runtime.manage", params);
    return unwrapMCPResult<{ action: string; runtime: ReaRuntimeStatus }>(raw);
  });
}

export async function runDoctor(
  host: PluginHost,
  provider?: string,
): Promise<{ reaVersion: string; durationMs: number; record: EvidenceRecordSummary; report: DoctorReport }> {
  return loggedAction("rea.doctor", { provider }, async () => {
    const params: Record<string, unknown> = {};
    if (provider && provider.trim()) params.provider = provider.trim();
    const raw = await host.request("xsec.rea.doctor", params);
    return unwrapMCPResult(raw);
  });
}

export async function fetchEvidenceDetail(
  host: PluginHost,
  recordId: string,
): Promise<EvidenceDetailResponse> {
  const raw = await host.request("xsec.rea.evidence.view", { recordId });
  return unwrapMCPResult<EvidenceDetailResponse>(raw);
}

export async function fetchUpstreamCatalog(
  host: PluginHost,
  filter?: string,
): Promise<CatalogResponse> {
  const params: Record<string, unknown> = {};
  if (filter && filter.trim()) params.filter = filter.trim();
  const raw = await host.request("xsec.rea.catalog.list", params);
  return unwrapMCPResult<CatalogResponse>(raw);
}

export async function sendPromptToAgent(host: PluginHost, text: string): Promise<void> {
  const trimmed = text.trim();
  if (!trimmed) throw new Error("逆向任务描述不能为空");
  await loggedAction("rea.composer.launch", { length: trimmed.length }, async () => {
    await host.request("host.workspace.composer.insert", { kind: "text", text: trimmed });
  });
}

export async function togglePanelMaximize(host: PluginHost, maximized: boolean): Promise<void> {
  await host.request("host.workspace.panel.maximize", { maximized });
}
