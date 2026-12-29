import { useEffect, useRef } from "preact/hooks";
import type { Step } from "../types";
import { stepTime } from "./format";
import { StatusIcon } from "./icons";

type Props = {
  steps: Step[];
  selected: string;
  following: boolean;
  onPick: (id: string) => void;
};

export function StepList({ steps, selected, following, onPick }: Props) {
  const current = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (following) current.current?.scrollIntoView({ block: "nearest" });
  }, [following, selected]);

  return (
    <nav class="rw-steps" aria-label="分析步骤">
      <span class="rw-count">本次调查，共 {steps.length} 步</span>
      {steps.map((step) => (
        <button
          key={step.id}
          ref={step.id === selected ? current : undefined}
          type="button"
          class="rw-step"
          aria-current={step.id === selected ? "step" : undefined}
          onClick={() => onPick(step.id)}
        >
          <StatusIcon status={step.status} />
          <span class="rw-step-text">
            <span class="rw-step-title">{step.purpose}</span>
            <span class="rw-step-tool">{step.tool}</span>
            <span class="rw-step-time">{stepTime(step)}</span>
          </span>
        </button>
      ))}
    </nav>
  );
}
