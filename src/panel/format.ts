import type { Step } from "../types";

export function duration(ms: number): string {
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} 秒`;
  const seconds = Math.round(ms / 1000);
  return `${Math.floor(seconds / 60)} 分 ${seconds % 60} 秒`;
}

export function clock(iso: string): string {
  return new Date(iso).toLocaleTimeString("zh-CN", { hour12: false });
}

export function isRunning(step: Step): boolean {
  return step.status === "queued" || step.status === "running";
}

export function stepTime(step: Step): string {
  switch (step.status) {
    case "queued":
      return "排队中";
    case "running":
      return "进行中";
    case "failed":
      return step.durationMs ? `${duration(step.durationMs)}，失败` : "失败";
    case "cancelled":
      return "已停止";
    case "interrupted":
      return "中断";
    default:
      return duration(step.durationMs ?? 0);
  }
}

/** One row per argument, long values cut. */
export function argumentRows(args: Record<string, unknown>): Array<[string, string]> {
  return Object.entries(args ?? {}).map(([key, value]) => {
    const text = typeof value === "string" ? value : JSON.stringify(value);
    return [key, text.length > 240 ? `${text.slice(0, 240)}…` : text];
  });
}

/** REA prefixes each progress message with its internal phase name. */
export function progressText(message: string): string {
  return message.replace(/^[a-z0-9_]+: /, "");
}
