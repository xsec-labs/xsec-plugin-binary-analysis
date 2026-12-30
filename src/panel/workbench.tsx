import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import { cancelStep, fetchState, runDoctor, syncSettings } from "../api/rpc";
import type { PluginHost, WorkbenchState } from "../types";
import { EngineCheck, engineLine } from "./engine";
import { Environment } from "./environment";
import { isRunning } from "./format";
import { StepDetail } from "./step-detail";
import { StepList } from "./step-list";

const UPDATES = "host.events.resource.updated";

type Props = { host: PluginHost; visible: boolean };

/** What the Agent asked REA for, how it went and what came back. */
export function Workbench({ host, visible }: Props) {
  const [state, setState] = useState<WorkbenchState>();
  const [picked, setPicked] = useState<string>();
  const [managing, setManaging] = useState(false);
  const [error, setError] = useState("");
  const loading = useRef(false);
  const again = useRef(false);

  const fail = useCallback((cause: unknown) => setError(cause instanceof Error ? cause.message : String(cause)), []);

  // One read at a time; updates that arrive meanwhile cause exactly one more.
  const load = useCallback(async () => {
    if (loading.current) {
      again.current = true;
      return;
    }
    loading.current = true;
    try {
      do {
        again.current = false;
        setState(await fetchState(host));
      } while (again.current);
    } catch (cause) {
      fail(cause);
    } finally {
      loading.current = false;
    }
  }, [host, fail]);

  useEffect(() => {
    const updates = host.onData(UPDATES, () => void load());
    return () => updates.dispose();
  }, [host, load]);

  // Another session's sidecar may be the one installing; its progress is not pushed to this panel.
  const installing = state?.readiness.engine.running ?? false;
  useEffect(() => {
    if (!visible || !installing) return;
    const timer = setInterval(() => void load(), 2000);
    return () => clearInterval(timer);
  }, [visible, installing, load]);

  // Which engines REA can use is only known once rea doctor has run; ask once, so a configured
  // engine is not offered a second install.
  const unchecked = Boolean(
    state?.readiness.installed && state.readiness.providers === null && !state.readiness.engine.installed,
  );
  useEffect(() => {
    if (!visible || !unchecked) return;
    runDoctor(host).catch(fail).finally(load);
  }, [visible, unchecked, host, load, fail]);

  useEffect(() => {
    if (!visible) return;
    setError("");
    syncSettings(host).catch(fail).finally(load);
  }, [host, visible, load, fail]);

  if (!state) {
    return <div class="rw-shell">{error ? <p class="rw-banner">{error}</p> : <p class="rw-loading">正在读取…</p>}</div>;
  }

  const { investigation, readiness } = state;
  const { steps, conclusion } = investigation;
  const latest = steps[steps.length - 1];
  const selected = steps.find((step) => step.id === picked) ?? latest;
  const running = selected && isRunning(selected) ? selected : [...steps].reverse().find(isRunning);
  const ready = readiness.node.compatible && readiness.installed;
  const target = [...steps].reverse().find((step) => step.target)?.target;

  const [badge, tone] = !ready
    ? ["需要准备", "warn"]
    : running
      ? ["分析中", "active"]
      : conclusion
        ? ["已完成", "ok"]
        : ["等待 Agent", "idle"];

  return (
    <div class="rw-shell">
      <header class="rw-header">
        <div class="rw-title">
          <h1>逆向工作台</h1>
          <span class={`rw-badge is-${tone}`}>{badge}</span>
        </div>
        <div class="rw-row">
          {picked && latest && picked !== latest.id ? (
            <button type="button" class="rw-btn" onClick={() => setPicked(undefined)}>
              回到最新一步
            </button>
          ) : null}
          {running ? (
            <button type="button" class="rw-btn" onClick={() => cancelStep(host, running.id).catch(fail).finally(load)}>
              停止
            </button>
          ) : null}
          {ready ? (
            <button type="button" class="rw-btn is-ghost" aria-pressed={managing} onClick={() => setManaging(!managing)}>
              {managing ? "返回步骤" : "环境"}
            </button>
          ) : null}
        </div>
      </header>

      {error ? (
        <div class="rw-banner">
          <span>{error}</span>
          <button type="button" class="rw-btn is-ghost" onClick={() => setError("")}>
            关闭
          </button>
        </div>
      ) : null}

      {!ready || managing ? (
        <main class="rw-page">
          {!ready ? (
            <div>
              <h2>需要先装好分析环境</h2>
              <p class="rw-muted">装好以后，在对话里让 Agent 继续即可。</p>
            </div>
          ) : null}
          <Environment host={host} readiness={readiness} onChanged={load} onError={fail} />
        </main>
      ) : !selected ? (
        <>
          <main class="rw-empty">
            <svg width="150" height="40" viewBox="0 0 150 40" aria-hidden="true">
              <circle cx="20" cy="20" r="9" />
              <circle class="rw-accent" cx="75" cy="20" r="9" />
              <circle cx="130" cy="20" r="9" />
              <path d="M33 20h28M88 20h28" />
            </svg>
            <h2>这个会话还没有逆向分析</h2>
            <p>在对话里告诉 Agent 要分析什么。它调用 REA 后，每一步会出现在这里。</p>
          </main>
          <footer class="rw-footer">
            <span>REA {readiness.reaVersion} 已就绪</span>
            <span>{engineLine(readiness)}</span>
          </footer>
        </>
      ) : (
        <>
          <div class="rw-target">
            <strong>{target ?? "未指定文件"}</strong>
            <span>REA {readiness.reaVersion}</span>
          </div>
          <main class="rw-split">
            <StepList
              steps={steps}
              selected={selected.id}
              following={!picked}
              onPick={(id) => setPicked(id === latest.id ? undefined : id)}
            />
            <StepDetail step={selected}>
              {!selected.needsEngine ? null : readiness.engine.installed ? (
                <p class="rw-muted">反编译引擎已装好。让 Agent 重试这一步。</p>
              ) : readiness.engine.supported ? (
                <EngineCheck host={host} readiness={readiness} onChanged={load} onError={fail} missing />
              ) : null}
            </StepDetail>
          </main>
          {conclusion ? (
            <aside class="rw-conclusion">
              <strong>Agent 的结论</strong>
              <p>{conclusion.text}</p>
              <span class="rw-muted">依据第 {conclusion.steps.join("、")} 步。</span>
            </aside>
          ) : null}
        </>
      )}
    </div>
  );
}
