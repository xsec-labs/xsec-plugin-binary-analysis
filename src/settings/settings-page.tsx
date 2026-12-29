import { useEffect, useState } from "preact/hooks";
import { loadSavedSettings, saveSettings } from "../api/rpc";
import type { PluginHost, ReaToolchainConfig } from "../types";

type Props = { host: PluginHost };

type FieldSpec = {
  key: keyof ReaToolchainConfig;
  label: string;
  placeholder: string;
  hint: string;
  numeric?: boolean;
};

const RUNTIME_FIELDS: readonly FieldSpec[] = [
  {
    key: "nodePath",
    label: "自定义 Node.js 路径（可选）",
    placeholder: "留空自动探测本机或 PLUGIN_DATA 便携 Node (>=22.23.4)",
    hint: "保存后对下次打开或刷新逆向工作台生效。",
  },
  {
    key: "npmPath",
    label: "自定义 npm 路径（可选）",
    placeholder: "留空自动随 Node 目录探测",
    hint: "保存后对下次安装或更新 REA 版本生效。",
  },
  {
    key: "npmRegistry",
    label: "npm Registry 镜像地址（可选）",
    placeholder: "默认 https://registry.npmjs.org",
    hint: "国内网络可配置镜像源；保存后对下次安装/检查更新生效。",
  },
  {
    key: "nodeDistBaseUrl",
    label: "Node.js 便携包下载源（可选）",
    placeholder: "默认 https://nodejs.org/dist",
    hint: "仅按需下载便携 Node 时使用，仍执行 SHASUMS256 严格校验。",
  },
  {
    key: "pinnedReaVersion",
    label: "默认锁定 REA 版本（可选）",
    placeholder: "留空默认跟踪 npm latest，如 7.1.0",
    hint: "在工作台未显式输入版本点击安装/更新时生效。",
  },
  {
    key: "timeoutSeconds",
    label: "单次 REA 执行超时（秒）",
    placeholder: "默认 180（范围 15 - 1800）",
    hint: "保存后对下一次 REA CLI/MCP 调用生效。",
    numeric: true,
  },
];

const TOOLCHAIN_FIELDS: readonly FieldSpec[] = [
  {
    key: "ghidraInstallDir",
    label: "GHIDRA_INSTALL_DIR（可选）",
    placeholder: "例如 /Applications/ghidra_12.2_PUBLIC",
    hint: "供 REA 桥接本机 Ghidra，保存后对下次分析生效。",
  },
  {
    key: "javaHome",
    label: "JAVA_HOME（可选）",
    placeholder: "供 Ghidra / JADX / Apktool 使用的 JDK 根目录",
    hint: "保存后对下次分析生效。",
  },
  {
    key: "idaPath",
    label: "REA_IDA_MCP_CONFIG（可选）",
    placeholder: "本机合法授权 IDA MCP 注册 JSON 文件路径",
    hint: "保存后对下次 IDA 原生反编译生效。",
  },
  {
    key: "hopperPath",
    label: "HOPPER_LAUNCHER_PATH（可选）",
    placeholder: "例如 /Applications/Hopper Disassembler v5.app/Contents/MacOS/hopper",
    hint: "保存后对下次 Hopper 反编译生效。",
  },
  {
    key: "jadxMcpJar",
    label: "REA_JADX_MCP_JAR（可选）",
    placeholder: "Android JADX MCP 桥接 JAR 绝对路径",
    hint: "保存后对下次 Android APK 分析生效。",
  },
];

export function SettingsPage({ host }: Props) {
  const [form, setForm] = useState<ReaToolchainConfig>({});
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState<{ kind: "ok" | "error"; text: string } | null>(null);

  useEffect(() => {
    let active = true;
    loadSavedSettings(host)
      .then((cfg) => {
        if (active) setForm(cfg);
      })
      .catch((err) => {
        if (active) setNotice({ kind: "error", text: err instanceof Error ? err.message : String(err) });
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [host]);

  const updateField = (spec: FieldSpec, raw: string) => {
    if (spec.numeric) {
      const trimmed = raw.trim();
      setForm((prev) => ({
        ...prev,
        [spec.key]: trimmed === "" ? undefined : Number(trimmed),
      }));
      return;
    }
    setForm((prev) => ({ ...prev, [spec.key]: raw }));
  };

  const handleSave = async () => {
    setSaving(true);
    setNotice(null);
    try {
      await saveSettings(host, form);
      setNotice({ kind: "ok", text: "配置已保存，打开或刷新「逆向工作台」时将自动同步至 REA Bridge。" });
    } catch (err) {
      setNotice({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    } finally {
      setSaving(false);
    }
  };

  if (loading) {
    return <div class="rw-body"><p class="rw-muted">正在读取逆向工作台配置…</p></div>;
  }

  return (
    <div class="rw-shell">
      <div class="rw-body">
        {notice ? <div class={`rw-notice is-${notice.kind}`}>{notice.text}</div> : null}
        <section class="rw-card">
          <div class="rw-card-title"><span>运行时与软件源配置</span></div>
          <p class="rw-muted">
            用于控制 REA（rea-agents）与按需便携 Node.js 的安装源和超时参数；版本安装与更新请在「逆向工作台 → REA 版本与环境」中执行。
          </p>
          <div class="rw-field-grid">
            {RUNTIME_FIELDS.map((spec) => renderField(spec, form, updateField))}
          </div>
        </section>

        <section class="rw-card">
          <div class="rw-card-title"><span>本机专业逆向工具链路径（可选）</span></div>
          <p class="rw-muted">
            在 xSec 隔离环境中显式透传给 REA 使用；仅配置你本机已合法授权并安装的逆向引擎路径。
          </p>
          <div class="rw-field-grid">
            {TOOLCHAIN_FIELDS.map((spec) => renderField(spec, form, updateField))}
          </div>
        </section>

        <div class="rw-row">
          <button type="button" class="rw-btn is-primary" disabled={saving} onClick={handleSave}>
            {saving ? "保存中…" : "保存配置"}
          </button>
        </div>
      </div>
    </div>
  );
}

function renderField(
  spec: FieldSpec,
  form: ReaToolchainConfig,
  onChange: (spec: FieldSpec, value: string) => void,
) {
  const rawVal = form[spec.key];
  const strVal = rawVal === undefined || rawVal === null ? "" : String(rawVal);
  return (
    <div key={spec.key} class="rw-field">
      <label>{spec.label}</label>
      <input
        class="rw-input"
        type={spec.numeric ? "number" : "text"}
        placeholder={spec.placeholder}
        value={strVal}
        onInput={(e) => onChange(spec, (e.target as HTMLInputElement).value)}
      />
      <small>{spec.hint}</small>
    </div>
  );
}
