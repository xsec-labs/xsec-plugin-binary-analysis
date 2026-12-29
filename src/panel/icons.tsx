import type { StepStatus } from "../types";

const LABELS: Record<StepStatus, string> = {
  queued: "排队中",
  running: "进行中",
  done: "完成",
  failed: "失败",
  cancelled: "已停止",
  interrupted: "中断",
};

export function StatusIcon({ status }: { status: StepStatus }) {
  return (
    <svg class={`rw-icon is-${status}`} width="16" height="16" viewBox="0 0 16 16" role="img" aria-label={LABELS[status]}>
      {status === "done" ? <path d="M3.5 8.5l3 3 6-7" /> : null}
      {status === "failed" ? <path d="M4.5 4.5l7 7M11.5 4.5l-7 7" /> : null}
      {status === "running" ? (
        <>
          <circle class="rw-track" cx="8" cy="8" r="6" />
          <path class="rw-spin" d="M8 2a6 6 0 0 1 6 6" />
        </>
      ) : null}
      {status === "queued" ? <circle class="rw-dashed" cx="8" cy="8" r="5.5" /> : null}
      {status === "cancelled" || status === "interrupted" ? <path d="M4 8h8" /> : null}
    </svg>
  );
}
