import { useEffect, useState } from "preact/hooks";
import { fetchEvidenceDetail } from "../api/rpc";
import { buildEvidenceFollowUpPrompt } from "../launchpad/intents";
import type { EvidenceDetailResponse, EvidenceRecordSummary, PluginHost } from "../types";

type Props = {
  host: PluginHost;
  records: EvidenceRecordSummary[];
  onFollowUp: (prompt: string) => Promise<void>;
};

export function EvidenceExplorer({ host, records, onFollowUp }: Props) {
  const [selectedId, setSelectedId] = useState<string>(records[0]?.id ?? "");
  const [detail, setDetail] = useState<EvidenceDetailResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (records.length === 0) {
      setSelectedId("");
      setDetail(null);
      return;
    }
    if (!records.some((r) => r.id === selectedId)) {
      setSelectedId(records[0].id);
    }
  }, [records, selectedId]);

  useEffect(() => {
    if (!selectedId) return;
    let active = true;
    setLoading(true);
    setError(null);
    fetchEvidenceDetail(host, selectedId)
      .then((res) => {
        if (active) setDetail(res);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [host, selectedId]);

  if (records.length === 0) {
    return (
      <section class="rw-card">
        <div class="rw-card-title">
          <span>Agent 逆向证据与分析记录</span>
        </div>
        <p class="rw-muted">
          暂无分析记录。在上方选择快捷逆向场景发送给 Agent，或直接在对话中让 Agent 使用 REA 执行逆向，产生的结构化 Evidence 会自动汇总于此。
        </p>
      </section>
    );
  }

  const activeRecord = records.find((r) => r.id === selectedId) ?? records[0];

  return (
    <section class="rw-card">
      <div class="rw-card-title">
        <span>Agent 逆向证据与分析记录（{records.length}）</span>
        {activeRecord ? (
          <button
            type="button"
            class="rw-btn"
            onClick={() => onFollowUp(buildEvidenceFollowUpPrompt(activeRecord))}
          >
            基于此证据继续追问 Agent
          </button>
        ) : null}
      </div>
      <div class="rw-split">
        <div class="rw-list">
          {records.map((rec) => (
            <button
              key={rec.id}
              type="button"
              class={`rw-record ${rec.id === selectedId ? "is-selected" : ""}`}
              onClick={() => setSelectedId(rec.id)}
            >
              <div class="rw-intent-head">
                <span class="rw-mono">{rec.tool}</span>
                <span class={`rw-badge ${rec.status === "error" ? "is-err" : "is-ok"}`}>
                  {rec.status}
                </span>
              </div>
              {rec.target ? <span class="rw-mono">{rec.target}</span> : null}
              <span class="rw-muted">{rec.summary}</span>
              <span class="rw-muted">
                {rec.reaVersion ? `REA v${rec.reaVersion} · ` : ""}
                {formatTimestamp(rec.createdAt)}
              </span>
            </button>
          ))}
        </div>
        <div>
          {loading ? <p class="rw-muted">正在加载结构化 Evidence…</p> : null}
          {error ? <div class="rw-notice is-error">{error}</div> : null}
          {!loading && !error && detail ? (
            <pre class="rw-pre">{JSON.stringify(detail.payload ?? detail.view ?? detail, null, 2)}</pre>
          ) : null}
        </div>
      </div>
    </section>
  );
}

function formatTimestamp(raw: string): string {
  const date = new Date(raw);
  if (Number.isNaN(date.getTime())) return raw;
  return date.toLocaleString();
}
