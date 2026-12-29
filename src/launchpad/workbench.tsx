import { useCallback, useEffect, useState } from "preact/hooks";
import {
  checkRuntimeStatus,
  fetchOverview,
  fetchUpstreamCatalog,
  loadSavedSettings,
  manageRuntime,
  runDoctor,
  sendPromptToAgent,
  syncConfigToSidecar,
  togglePanelMaximize,
} from "../api/rpc";
import { EvidenceExplorer } from "../evidence/evidence-explorer";
import type { CatalogResponse, PluginHost, SessionOverview } from "../types";
import { IntentLaunchpad } from "./intent-launchpad";
import { ReadinessStrip } from "./readiness-strip";
import { RuntimePanel } from "./runtime-panel";

type Props = { host: PluginHost };
type ActiveTab = "launchpad" | "runtime";

export function ReverseWorkbench({ host }: Props) {
  const [overview, setOverview] = useState<SessionOverview | null>(null);
  const [catalog, setCatalog] = useState<CatalogResponse | null>(null);
  const [tab, setTab] = useState<ActiveTab>("launchpad");
  const [busy, setBusy] = useState(true);
  const [maximized, setMaximized] = useState(false);
  const [notice, setNotice] = useState<{ kind: "ok" | "warn" | "error"; text: string } | null>(null);

  const refresh = useCallback(async () => {
    setBusy(true);
    setNotice(null);
    try {
      const saved = await loadSavedSettings(host);
      if (Object.keys(saved).length > 0) {
        await syncConfigToSidecar(host, saved);
      }
      const next = await fetchOverview(host);
      setOverview(next);
      if (!next.runtime.installed) {
        setTab("runtime");
      }
    } catch (err) {
      setNotice({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy(false);
    }
  }, [host]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const withBusy = async (successText: string, action: () => Promise<void>) => {
    setBusy(true);
    setNotice(null);
    try {
      await action();
      setNotice({ kind: "ok", text: successText });
    } catch (err) {
      setNotice({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy(false);
    }
  };

  const handleLaunchPrompt = async (prompt: string) => {
    setNotice(null);
    try {
      await sendPromptToAgent(host, prompt);
      setNotice({ kind: "ok", text: "逆向指令已填入会话输入框，按回车发送即可由 Agent 全权接管逆向分析。" });
    } catch (err) {
      setNotice({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    }
  };

  const handleToggleMax = async () => {
    const next = !maximized;
    try {
      await togglePanelMaximize(host, next);
      setMaximized(next);
    } catch (err) {
      setNotice({ kind: "warn", text: err instanceof Error ? err.message : String(err) });
    }
  };

  const rt = overview?.runtime;
  const doctorReport = overview?.latestDoctor?.report ?? null;

  return (
    <div class="rw-shell">
      <ReadinessStrip
        runtime={rt}
        doctor={doctorReport}
        busy={busy}
        maximized={maximized}
        onRefresh={() => void refresh()}
        onDoctor={() =>
          void withBusy("REA 本地逆向环境诊断已完成。", async () => {
            await runDoctor(host);
            setOverview(await fetchOverview(host));
          })
        }
        onToggleMaximize={() => void handleToggleMax()}
      />
      <nav class="rw-tabs">
        <button
          type="button"
          class={`rw-tab ${tab === "launchpad" ? "is-active" : ""}`}
          onClick={() => setTab("launchpad")}
        >
          快捷发起与证据（{overview?.records.length ?? 0}）
        </button>
        <button
          type="button"
          class={`rw-tab ${tab === "runtime" ? "is-active" : ""}`}
          onClick={() => setTab("runtime")}
        >
          REA 版本与环境
        </button>
      </nav>
      <main class="rw-body">
        {notice ? <div class={`rw-notice is-${notice.kind}`}>{notice.text}</div> : null}
        {tab === "launchpad" ? (
          <>
            <IntentLaunchpad
              activeVersion={rt?.activeVersion}
              disabled={busy}
              onLaunch={handleLaunchPrompt}
            />
            <EvidenceExplorer
              host={host}
              records={overview?.records ?? []}
              onFollowUp={handleLaunchPrompt}
            />
          </>
        ) : (
          <RuntimePanel
            runtime={rt}
            doctor={doctorReport}
            catalog={catalog}
            busy={busy}
            onCheckLatest={() =>
              withBusy("已查询 npm 最新 REA 版本。", async () => {
                const res = await checkRuntimeStatus(host, true);
                setOverview((prev) => (prev ? { ...prev, runtime: res.runtime } : prev));
              })
            }
            onInstallOrUpgrade={(version) =>
              withBusy("REA 运行时安装/更新完成。", async () => {
                await manageRuntime(host, rt?.installed ? "upgrade" : "install", version);
                setOverview(await fetchOverview(host));
              })
            }
            onSwitchVersion={(version) =>
              withBusy(`已切换至 REA v${version}。`, async () => {
                await manageRuntime(host, "switch", version);
                setOverview(await fetchOverview(host));
              })
            }
            onRollback={() =>
              withBusy("已回滚至上一 REA 版本。", async () => {
                await manageRuntime(host, "rollback");
                setOverview(await fetchOverview(host));
              })
            }
            onInstallNode={(version) =>
              withBusy("便携 Node.js 已校验下载并就绪。", async () => {
                await manageRuntime(host, "install_node", version);
                setOverview(await fetchOverview(host));
              })
            }
            onRunDoctor={() =>
              withBusy("REA 本地环境诊断已刷新。", async () => {
                await runDoctor(host);
                setOverview(await fetchOverview(host));
              })
            }
            onLoadCatalog={() =>
              withBusy("已拉取当前 REA 版本的实时上游 MCP 工具目录。", async () => {
                setCatalog(await fetchUpstreamCatalog(host));
              })
            }
          />
        )}
      </main>
    </div>
  );
}
