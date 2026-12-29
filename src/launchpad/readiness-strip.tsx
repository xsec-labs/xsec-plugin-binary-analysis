import type { DoctorReport, ReaRuntimeStatus } from "../types";

type Props = {
  runtime?: ReaRuntimeStatus;
  doctor?: DoctorReport | null;
  busy: boolean;
  maximized: boolean;
  onRefresh: () => void;
  onDoctor: () => void;
  onToggleMaximize: () => void;
};

export function ReadinessStrip({
  runtime,
  doctor,
  busy,
  maximized,
  onRefresh,
  onDoctor,
  onToggleMaximize,
}: Props) {
  const providers = doctor?.native_analysis?.available_providers ?? [];
  const reaBadgeClass = runtime?.installed ? "rw-badge is-ok" : "rw-badge is-warn";
  const nodeBadgeClass = runtime?.node.compatible ? "rw-badge is-ok" : "rw-badge is-err";

  return (
    <header class="rw-header">
      <div class="rw-title-group">
        <h1 class="rw-title">逆向工作台</h1>
        <span class={reaBadgeClass}>
          {runtime?.installed ? `REA v${runtime.activeVersion}` : "REA 未安装"}
        </span>
        {runtime?.updateAvailable && runtime.latestVersion ? (
          <span class="rw-badge is-warn">可更新至 v{runtime.latestVersion}</span>
        ) : null}
        {runtime ? (
          <span class={nodeBadgeClass}>
            {runtime.node.compatible
              ? `Node v${runtime.node.version} (${runtime.node.source})`
              : "Node 不兼容或缺失"}
          </span>
        ) : null}
        {providers.map((name) => (
          <span key={name} class="rw-badge is-ok">{name}</span>
        ))}
      </div>
      <div class="rw-actions">
        <button class="rw-btn" disabled={busy || !runtime?.installed} onClick={onDoctor}>
          环境诊断
        </button>
        <button class="rw-btn" disabled={busy} onClick={onRefresh}>
          刷新
        </button>
        <button class="rw-btn is-ghost" disabled={busy} onClick={onToggleMaximize}>
          {maximized ? "退出专注" : "专注"}
        </button>
      </div>
    </header>
  );
}
