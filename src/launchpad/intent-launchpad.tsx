import { useState } from "preact/hooks";
import { buildAgentLaunchPrompt, REVERSE_INTENTS, type ReverseIntent } from "./intents";

type Props = {
  activeVersion?: string;
  disabled: boolean;
  onLaunch: (prompt: string) => Promise<void>;
};

export function IntentLaunchpad({ activeVersion, disabled, onLaunch }: Props) {
  const [selectedId, setSelectedId] = useState(REVERSE_INTENTS[0].id);
  const [focus, setFocus] = useState("");
  const [sending, setSending] = useState(false);

  const selected: ReverseIntent =
    REVERSE_INTENTS.find((item) => item.id === selectedId) ?? REVERSE_INTENTS[0];

  const handleSubmit = async () => {
    setSending(true);
    try {
      const prompt = buildAgentLaunchPrompt(selected, focus, activeVersion);
      await onLaunch(prompt);
    } finally {
      setSending(false);
    }
  };

  return (
    <section class="rw-card">
      <div class="rw-card-title">
        <span>快捷发起全栈逆向（由 Agent 全权接管目标定位与执行）</span>
        <span class="rw-badge">无需手动选文件</span>
      </div>
      <p class="rw-muted">
        选择逆向场景并补充自然语言目标，一键填入当前会话输入框；Agent 会自动在工作区或本机定位目标产物并调用 REA 引擎完成分析。
      </p>
      <div class="rw-intent-grid">
        {REVERSE_INTENTS.map((item) => (
          <button
            key={item.id}
            type="button"
            class={`rw-intent-chip ${item.id === selected.id ? "is-selected" : ""}`}
            onClick={() => setSelectedId(item.id)}
          >
            <div class="rw-intent-head">
              <span>{item.label}</span>
              <span class="rw-intent-domain">{item.domain}</span>
            </div>
            <span class="rw-intent-desc">{item.summary}</span>
          </button>
        ))}
      </div>
      <textarea
        class="rw-textarea"
        placeholder={selected.placeholder}
        value={focus}
        onInput={(e) => setFocus((e.target as HTMLTextAreaElement).value)}
      />
      <div class="rw-row">
        <button
          type="button"
          class="rw-btn is-primary"
          disabled={disabled || sending}
          onClick={handleSubmit}
        >
          {sending ? "正在填入会话…" : "发送到 Agent 会话发起逆向"}
        </button>
        <span class="rw-muted">
          已选模板：{selected.label}（{selected.domain}）
        </span>
      </div>
    </section>
  );
}
