import { useEffect, useState } from "preact/hooks";
import { manageRuntime, runDoctor, runtimeStatus, type RuntimeAction } from "../api/rpc";
import type { DoctorReport, PluginHost, Readiness, ReaRuntimeStatus } from "../types";
import { StatusIcon } from "./icons";

type Props = {
  host: PluginHost;
  readiness: Readiness;
  /** Reads the state again, for changes this view started. */
  onChanged: () => void;
  onError: (error: unknown) => void;
};

export function engineLine(providers: string[] | null): string {
  if (providers === null) return "反编译引擎：还没有检测";
  return providers.length ? `反编译引擎：${providers.join("、")}` : "没有找到反编译引擎";
}

/** Node.js, REA versions and the decompile engine: what only the user changes. */
export function Environment({ host, readiness, onChanged, onError }: Props) {
  const [status, setStatus] = useState<ReaRuntimeStatus>();
  const [version, setVersion] = useState("");
  const [report, setReport] = useState<DoctorReport>();
  const [busy, setBusy] = useState(false);
  const { node, job } = readiness;

  const attempt = async (action: () => Promise<void>) => {
    setBusy(true);
    try {
      await action();
    } catch (error) {
      onError(error);
    } finally {
      setBusy(false);
      onChanged();
    }
  };

  // Read the installed versions again whenever an install or switch ends.
  useEffect(() => {
    runtimeStatus(host, false)
      .then((next) => setStatus(next.runtime))
      .catch(onError);
  }, [host, job.running, readiness.reaVersion]);

  const manage = (action: RuntimeAction, target?: string) =>
    attempt(async () => {
      await manageRuntime(host, action, target);
    });
  const blocked = busy || job.running;

  return (
    <div class="rw-environment">
      <div class="rw-check">
        <StatusIcon status={node.compatible ? "done" : "queued"} />
        <div>
          <strong>{node.compatible ? `Node.js ${node.version ?? ""}` : "Node.js"}</strong>
          <span class="rw-muted">
            {node.compatible
              ? node.source === "managed"
                ? "插件下载的版本"
                : "使用本机已安装的版本"
              : `需要 ${node.requirement}。下载的版本会校验 SHA-256，只给本插件用`}
          </span>
        </div>
        {node.compatible ? null : (
          <button type="button" class="rw-btn is-primary" disabled={blocked} onClick={() => manage("install_node")}>
            下载 Node.js
          </button>
        )}
      </div>

      <div class="rw-check">
        <StatusIcon status={job.running ? "running" : readiness.installed ? "done" : "queued"} />
        <div>
          <strong>{readiness.installed ? `REA ${readiness.reaVersion}` : "REA 分析引擎"}</strong>
          <span class="rw-muted">
            {job.running
              ? "正在安装，需要联网下载"
              : readiness.installed
                ? status?.latestVersion
                  ? status.updateAvailable
                    ? `最新版是 ${status.latestVersion}`
                    : "已是最新版"
                  : "已安装"
                : "rea-agents，安装在插件自己的目录里"}
          </span>
          {job.error ? <span class="rw-error">{job.error}</span> : null}
          {readiness.reaError ? <span class="rw-error">{readiness.reaError}</span> : null}
        </div>
        {readiness.installed ? null : (
          <button
            type="button"
            class="rw-btn is-primary"
            disabled={blocked || !node.compatible}
            onClick={() => manage("install")}
          >
            安装 REA
          </button>
        )}
      </div>

      <div class="rw-check">
        <StatusIcon status={readiness.providers?.length ? "done" : "queued"} />
        <div>
          <strong>{engineLine(readiness.providers)}</strong>
          <span class="rw-muted">
            反编译 EXE、ELF、Mach-O 需要 Ghidra、IDA 或 Hopper。已经装了的话，在插件设置里填写路径
          </span>
        </div>
        <button
          type="button"
          class="rw-btn"
          disabled={blocked || !readiness.installed}
          onClick={() => attempt(async () => setReport((await runDoctor(host)).report))}
        >
          {busy && !job.running ? "检测中…" : "检测"}
        </button>
      </div>

      {report?.checks?.length ? (
        <dl class="rw-rows">
          {report.checks.slice(0, 20).map((check, i) => (
            <div key={check.name ?? i}>
              <dt>{check.name ?? "check"}</dt>
              <dd>
                {check.status ?? "unknown"}
                {check.detail ? ` · ${check.detail}` : ""}
              </dd>
            </div>
          ))}
        </dl>
      ) : null}

      {readiness.installed ? (
        <section class="rw-versions">
          <h3>REA 版本</h3>
          <div class="rw-row">
            <input
              class="rw-input"
              aria-label="REA 版本号"
              placeholder="留空装最新版，或写版本号如 7.2.0"
              value={version}
              onInput={(e) => setVersion((e.target as HTMLInputElement).value)}
            />
            <button type="button" class="rw-btn" disabled={blocked} onClick={() => manage("upgrade", version)}>
              安装这个版本
            </button>
            <button
              type="button"
              class="rw-btn"
              disabled={blocked}
              onClick={() => attempt(async () => setStatus((await runtimeStatus(host, true)).runtime))}
            >
              检查最新版
            </button>
          </div>
          <div class="rw-row">
            {status?.installedVersions.map((installed) => (
              <button
                key={installed}
                type="button"
                class="rw-btn"
                aria-pressed={installed === status.activeVersion}
                disabled={blocked || installed === status.activeVersion}
                onClick={() => manage("switch", installed)}
              >
                {installed}
                {installed === status.activeVersion ? "（使用中）" : ""}
              </button>
            ))}
            {status?.previousVersion ? (
              <button type="button" class="rw-btn" disabled={blocked} onClick={() => manage("rollback")}>
                回到 {status.previousVersion}
              </button>
            ) : null}
          </div>
        </section>
      ) : null}
    </div>
  );
}
