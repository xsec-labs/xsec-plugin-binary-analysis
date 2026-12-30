import type { ComponentChildren } from "preact";
import { useState } from "preact/hooks";
import type { Step, StepStatus } from "../types";
import { argumentRows, clock, duration, isRunning, progressText, stepTime } from "./format";
import { StatusIcon } from "./icons";

/** children is what the user can do about a step that failed. */
export function StepDetail({ step, children }: { step: Step; children?: ComponentChildren }) {
  const running = isRunning(step);
  return (
    <article class="rw-detail">
      <header>
        <h2>{step.purpose}</h2>
        <span class="rw-muted">
          {step.actor ? "子 Agent" : "主 Agent"} 发起，第 {step.seq} 步
        </span>
      </header>

      <div>
        <Hop status="done" title="Agent 请求" aside={clock(step.requestedAt)}>
          <dl class="rw-request">
            <dt>工具</dt>
            <dd>{step.tool}</dd>
            {argumentRows(step.arguments).map(([key, value]) => (
              <>
                <dt>{key}</dt>
                <dd>{value}</dd>
              </>
            ))}
          </dl>
        </Hop>

        <Hop status={step.status} title="REA 执行" aside={stepTime(step)}>
          {step.progress?.length ? (
            <ProgressList key={step.id} entries={step.progress} />
          ) : running ? (
            <p class="rw-muted">{step.status === "queued" ? "等 REA 空出来。" : "REA 正在处理。"}</p>
          ) : null}
          {step.needsEngine ? (
            <p class="rw-error">REA 没有找到能打开这个文件的反编译引擎。</p>
          ) : step.error ? (
            <p class="rw-error">{step.error}</p>
          ) : null}
          {children}
        </Hop>

        <Hop
          status={step.deliveredAt ? "done" : "queued"}
          title="返回 Agent"
          aside={step.deliveredAt ? clock(step.deliveredAt) : running ? "等待中" : "Agent 还没来取"}
          last
        >
          {running ? <p class="rw-muted">完成后结果交给 Agent。</p> : null}
          {step.status === "failed" && step.deliveredAt ? <p class="rw-text">失败原因已交给 Agent。</p> : null}
          {step.status === "done" ? <Result step={step} /> : null}
        </Hop>
      </div>
    </article>
  );
}

/** How many progress lines show before the older ones fold away. */
const SHOWN = 6;

/** The newest lines stay visible while REA works; older ones open on demand. */
function ProgressList({ entries }: { entries: NonNullable<Step["progress"]> }) {
  const [all, setAll] = useState(false);
  const hidden = all ? 0 : Math.max(entries.length - SHOWN, 0);
  return (
    <>
      {hidden ? (
        <button type="button" class="rw-more" onClick={() => setAll(true)}>
          显示前面的 {hidden} 条
        </button>
      ) : null}
      <ol class="rw-progress">
        {entries.slice(hidden).map((entry, i) => (
          <li key={hidden + i}>
            <span>{duration(entry.atMs)}</span>
            <span>{progressText(entry.message)}</span>
          </li>
        ))}
      </ol>
    </>
  );
}

function Result({ step }: { step: Step }) {
  const digest = step.digest;
  const empty = !digest?.headline && !digest?.rows?.length;
  return (
    <>
      {digest?.headline ? <p class="rw-text">{digest.headline}</p> : null}
      {digest?.rows?.length ? (
        <dl class="rw-rows">
          {digest.rows.map((row) => (
            <div key={row.k}>
              <dt>{row.k}</dt>
              <dd>{row.v}</dd>
            </div>
          ))}
        </dl>
      ) : null}
      {empty ? <p class="rw-muted">结果共 {Math.ceil((step.resultBytes ?? 0) / 1024)} KB。</p> : null}
      {digest?.gaps?.length ? (
        <details class="rw-gaps">
          <summary>REA 提示的分析局限</summary>
          {digest.gaps.map((gap) => (
            <p key={gap} class="rw-gap">
              {gap}
            </p>
          ))}
        </details>
      ) : null}
    </>
  );
}

type HopProps = {
  status: StepStatus;
  title: string;
  aside: string;
  last?: boolean;
  children?: ComponentChildren;
};

function Hop({ status, title, aside, last, children }: HopProps) {
  return (
    <section class={last ? "rw-hop is-last" : "rw-hop"}>
      <div class="rw-rail">
        <StatusIcon status={status} />
      </div>
      <div class="rw-hop-body">
        <div class="rw-hop-head">
          <h3>{title}</h3>
          <span class="rw-muted">{aside}</span>
        </div>
        {children}
      </div>
    </section>
  );
}
