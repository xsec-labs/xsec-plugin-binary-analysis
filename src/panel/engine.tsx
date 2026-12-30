import type { ComponentChildren } from "preact";
import { useState } from "preact/hooks";
import { manageRuntime, type RuntimeAction } from "../api/rpc";
import type { EngineStatus, PluginHost, Readiness } from "../types";
import { StatusIcon } from "./icons";

/** One line on which decompile engine there is. */
export function engineLine({ providers, engine }: Readiness): string {
  if (engine.installed) return `反编译引擎：Ghidra ${engine.version ?? ""}`;
  if (engine.running) return "正在安装 Ghidra";
  if (providers === null) return engine.supported ? "反编译引擎：插件还没有安装" : "反编译引擎：还没有检测";
  return providers.length ? `反编译引擎：${providers.join("、")}` : "没有找到反编译引擎";
}

const PHASES = {
  download_ghidra: "正在下载 Ghidra",
  download_jdk: "正在下载 JDK",
  download_natives: "正在下载 macOS 反编译组件",
  unpack: "正在解压",
} as const;

const megabytes = (bytes: number) => Math.round(bytes / 1_000_000);

type Props = {
  host: PluginHost;
  readiness: Readiness;
  onChanged: () => void;
  onError: (error: unknown) => void;
  /** A step just failed for want of an engine, whatever the last check said. */
  missing?: boolean;
  children?: ComponentChildren;
};

/** The decompile engine: what there is, and one click to install it. */
export function EngineCheck({ host, readiness, onChanged, onError, missing, children }: Props) {
  const { engine, providers } = readiness;
  const [busy, setBusy] = useState(false);
  const manage = async (action: RuntimeAction) => {
    setBusy(true);
    try {
      await manageRuntime(host, action);
    } catch (error) {
      onError(error);
    } finally {
      setBusy(false);
      onChanged();
    }
  };
  const found = engine.installed || Boolean(providers?.length);
  const offer = engine.supported && !found && !engine.running;

  return (
    <div class="rw-check">
      <StatusIcon status={engine.running ? "running" : found ? "done" : "queued"} />
      <div>
        <strong>{missing && !engine.running && !found ? "没有找到反编译引擎" : engineLine(readiness)}</strong>
        <span class="rw-muted">{describe(engine, found, missing)}</span>
        {engine.running && engine.total ? (
          <progress class="rw-meter" aria-label="安装进度" max={engine.total} value={engine.done ?? 0} />
        ) : null}
        {engine.error ? <span class="rw-error">{engine.error}</span> : null}
      </div>
      {engine.running ? (
        <button type="button" class="rw-btn" disabled={busy} onClick={() => manage("cancel_engine")}>
          取消
        </button>
      ) : null}
      {offer ? (
        <button type="button" class="rw-btn is-primary" disabled={busy} onClick={() => manage("install_engine")}>
          {engine.error ? "继续安装" : "安装 Ghidra"}
        </button>
      ) : null}
      {engine.running ? null : children}
    </div>
  );
}

function describe(engine: EngineStatus, found: boolean, missing?: boolean): string {
  if (engine.running) {
    const step = engine.phase ? PHASES[engine.phase] : "正在安装";
    if (engine.phase === "unpack" || !engine.total) return `${step}，请稍候`;
    return `${step}，已下载 ${megabytes(engine.done ?? 0)} / ${megabytes(engine.total)} MB`;
  }
  if (engine.installed) return "插件安装的版本，连同运行它的 JDK，只给本插件用";
  if (found) return missing ? "使用本机已经装好的引擎。让 Agent 重试这一步" : "使用本机已经装好的引擎";
  if (engine.supported) {
    return `反编译 EXE、ELF、Mach-O 需要它。下载约 ${megabytes(engine.downloadBytes ?? 0)} MB（Ghidra 和 JDK），校验后装在插件目录里。已经装了的话，在插件设置里填写路径`;
  }
  return "反编译 EXE、ELF、Mach-O 需要 Ghidra、IDA 或 Hopper。装好后在插件设置里填写路径";
}
