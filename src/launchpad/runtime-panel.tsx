import { useState } from "preact/hooks";
import type { CatalogResponse, DoctorReport, ReaRuntimeStatus } from "../types";

type Props = {
  runtime?: ReaRuntimeStatus;
  doctor?: DoctorReport | null;
  catalog?: CatalogResponse | null;
  busy: boolean;
  onCheckLatest: () => Promise<void>;
  onInstallOrUpgrade: (version?: string) => Promise<void>;
  onSwitchVersion: (version: string) => Promise<void>;
  onRollback: () => Promise<void>;
  onInstallNode: (version?: string) => Promise<void>;
  onRunDoctor: () => Promise<void>;
  onLoadCatalog: () => Promise<void>;
};

export function RuntimePanel({
  runtime,
  doctor,
  catalog,
  busy,
  onCheckLatest,
  onInstallOrUpgrade,
  onSwitchVersion,
  onRollback,
  onInstallNode,
  onRunDoctor,
  onLoadCatalog,
}: Props) {
  const [targetVersion, setTargetVersion] = useState("");
  const node = runtime?.node;
  const checks = doctor?.checks ?? [];

  return (
    <>
      <section class="rw-card">
        <div class="rw-card-title">
          <span>Node.js 运行时（按需检测与便携下载）</span>
          <span class={node?.compatible ? "rw-badge is-ok" : "rw-badge is-err"}>
            {node?.compatible ? `已就绪 v${node.version}` : "需要兼容 Node"}
          </span>
        </div>
        <p class="rw-muted">
          要求：{node?.requirement ?? "^22.23.4 || ^24.22.1 || >=26.12.1"}。优先使用本机已装或设置页指定的 Node；仅在缺失或不兼容时按需下载校验后的便携版至 PLUGIN_DATA。
        </p>
        {node?.nodePath ? <div class="rw-mono">当前路径：{node.nodePath}</div> : null}
        {node?.error ? <div class="rw-notice is-error">{node.error}</div> : null}
        <div class="rw-row">
          <button type="button" class="rw-btn" disabled={busy} onClick={() => onInstallNode()}>
            按需下载便携 Node.js（SHA-256 校验）
          </button>
        </div>
      </section>

      <section class="rw-card">
        <div class="rw-card-title">
          <span>REA 引擎版本管理（rea-agents，独立托管于 PLUGIN_DATA）</span>
          <span class={runtime?.installed ? "rw-badge is-ok" : "rw-badge is-warn"}>
            {runtime?.installed ? `当前 v${runtime.activeVersion}` : "尚未安装"}
          </span>
        </div>
        <p class="rw-muted">
          插件与 REA 完全解耦。升级 REA 后，Agent 通过实时目录透传立即解锁上游新增逆向工具，无需重新打包安装插件。
        </p>
        <div class="rw-row">
          <input
            class="rw-input rw-grow"
            placeholder="留空安装最新版，或指定精确版本如 7.1.0"
            value={targetVersion}
            onInput={(e) => setTargetVersion((e.target as HTMLInputElement).value)}
          />
          <button
            type="button"
            class="rw-btn is-primary"
            disabled={busy || !node?.compatible}
            onClick={() => onInstallOrUpgrade(targetVersion || undefined)}
          >
            {runtime?.installed ? "安装 / 更新 REA" : "一键安装 REA"}
          </button>
          <button type="button" class="rw-btn" disabled={busy} onClick={onCheckLatest}>
            检查最新版
          </button>
          {runtime?.previousVersion ? (
            <button type="button" class="rw-btn" disabled={busy} onClick={onRollback}>
              回滚至 v{runtime.previousVersion}
            </button>
          ) : null}
        </div>
        {runtime?.latestVersion ? (
          <p class="rw-muted">
            npm 最新发布版本：v{runtime.latestVersion}
            {runtime.updateAvailable ? "（发现新版本）" : "（已是最新）"}
          </p>
        ) : null}
        {runtime && runtime.installedVersions.length > 0 ? (
          <div class="rw-row">
            <span class="rw-muted">本地已缓存版本：</span>
            {runtime.installedVersions.map((ver) => (
              <button
                key={ver}
                type="button"
                class={`rw-btn ${ver === runtime.activeVersion ? "is-primary" : ""}`}
                disabled={busy || ver === runtime.activeVersion}
                onClick={() => onSwitchVersion(ver)}
              >
                v{ver}
              </button>
            ))}
          </div>
        ) : null}
      </section>

      <section class="rw-card">
        <div class="rw-card-title">
          <span>本地逆向工具链诊断与上游工具目录</span>
          <div class="rw-actions">
            <button type="button" class="rw-btn" disabled={busy || !runtime?.installed} onClick={onRunDoctor}>
              运行 rea doctor
            </button>
            <button type="button" class="rw-btn" disabled={busy || !runtime?.installed} onClick={onLoadCatalog}>
              查看上游 REA 工具目录
            </button>
          </div>
        </div>
        {checks.length > 0 ? (
          <div class="rw-list">
            {checks.slice(0, 20).map((chk, idx) => (
              <div key={`${chk.name ?? idx}`} class="rw-record">
                <div class="rw-intent-head">
                  <span class="rw-mono">{chk.name ?? "check"}</span>
                  <span class={`rw-badge ${chk.status === "ok" || chk.status === "pass" ? "is-ok" : "is-warn"}`}>
                    {chk.status ?? "unknown"}
                  </span>
                </div>
                {chk.detail ? <span class="rw-muted">{chk.detail}</span> : null}
                {chk.remediation ? <span class="rw-muted">建议：{chk.remediation}</span> : null}
              </div>
            ))}
          </div>
        ) : (
          <p class="rw-muted">点击“运行 rea doctor”检测 Ghidra、IDA、Hopper、JADX、Frida 等本机 Provider 就绪度。</p>
        )}
        {catalog ? (
          <div>
            <p class="rw-muted">
              当前 rea-agents@{catalog.reaVersion} 实时暴露 {catalog.count} 个上游 MCP 工具：
            </p>
            <pre class="rw-pre">
              {catalog.tools.map((t) => `${t.name}${t.description ? ` — ${t.description}` : ""}`).join("\n")}
            </pre>
          </div>
        ) : null}
      </section>
    </>
  );
}
