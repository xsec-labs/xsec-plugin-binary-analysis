import type { EvidenceRecordSummary } from "../types";

export type ReverseIntent = {
  id: string;
  label: string;
  domain: string;
  summary: string;
  placeholder: string;
  instruction: string;
};

export const REVERSE_INTENTS: readonly ReverseIntent[] = [
  {
    id: "fullstack-feature",
    label: "全栈功能与算法还原",
    domain: "全栈通用",
    summary: "自动发现工作区或指定路径中的目标产物，还原核心功能逻辑与证据链",
    placeholder: "例如：分析当前项目里的客户端应用，找出登录鉴权与请求签名的完整实现",
    instruction:
      "请自主定位需要逆向的目标产物（无需让我手动上传/选文件），先确认 REA 环境与可用 Provider，再使用 rea_target_triage 与 rea_tool_call 分步还原核心功能实现，并输出带函数/模块位置与分析边界的 Evidence 结论。",
  },
  {
    id: "web-electron",
    label: "Electron / Web JS 解包溯源",
    domain: "桌面 / Web",
    summary: "自动定位 ASAR / Webpack / Vite / Rollup 产物，恢复源码结构与隐藏 API",
    placeholder: "例如：拆解目标 Electron 应用的 app.asar，列出主进程 IPC 接口与所有后端 API",
    instruction:
      "请自主查找目标 Electron 应用、ASAR 或前端 JS Bundle，使用 REA 的 JavaScript/Electron 分析工作流重建模块结构、提取 IPC/HTTP API 端点并梳理认证与敏感逻辑。",
  },
  {
    id: "mobile-app",
    label: "移动端 APK / IPA / 鸿蒙分析",
    domain: "Android / Apple / 鸿蒙",
    summary: "自动解析应用包、权限与证书清单，并追踪跨层 Native .so / Mach-O 边界",
    placeholder: "例如：分析目标 APK 的加固壳、权限清单以及加密相关的 JNI native 函数",
    instruction:
      "请自主定位目标 APK/IPA/App Bundle 或 HAP 包，利用 REA 梳理应用图谱、签名与清单权限，并追踪上层业务代码到 Native 动态库的调用边界。",
  },
  {
    id: "native-binary",
    label: "Native 二进制反编译与协议分析",
    domain: "PE / ELF / Mach-O",
    summary: "自动调用本机就绪的 IDA / Ghidra / Hopper 反编译目标并追踪关键函数",
    placeholder: "例如：反编译目标二进制文件，定位核心校验函数与网络通信协议格式",
    instruction:
      "请先检查 rea_doctor 中的可用原生反编译 Provider（优先使用本机已就绪的 IDA/Ghidra/Hopper），自动定位目标原生二进制，通过 rea_catalog_list 与 rea_tool_call 进行函数定位、反编译与交叉引用追踪。",
  },
  {
    id: "version-diff",
    label: "新旧版本补丁差异对比",
    domain: "Diff / 1-Day",
    summary: "对比两个构建版本的导出符号、函数行为或接口变更，快速定位补丁点",
    placeholder: "例如：对比 v1.2 和 v1.3 两个版本的核心模块，找出本次安全补丁修复的逻辑",
    instruction:
      "请自主定位待对比的两个版本产物，使用 rea_compare_targets 或 REA 对比工具生成结构化差异 Evidence，重点解释行为变化、安全修补点与潜在绕过面。",
  },
  {
    id: "env-diagnose",
    label: "本机逆向环境巡检与修复",
    domain: "环境诊断",
    summary: "检查 REA、Ghidra、IDA、Hopper、JADX、Frida 就绪状态并给出修复指引",
    placeholder: "例如：检查当前机器能不能分析 Android APK 和 macOS arm64 原生程序",
    instruction:
      "请调用 rea_runtime_status 与 rea_doctor 检查本机逆向工具链状态，汇总当前已就绪的逆向域与缺失项，并给出具体可执行的配置或安装建议。",
  },
];

/** Compose a structured natural-language prompt handed directly to the xSec Agent composer. */
export function buildAgentLaunchPrompt(intent: ReverseIntent, userFocus: string, activeVersion?: string): string {
  const focus = userFocus.trim();
  const header = `[逆向工作台 · ${intent.label}]`;
  const lines = [header, intent.instruction];
  if (focus) {
    lines.push(`本次重点目标：${focus}`);
  }
  if (activeVersion) {
    lines.push(`当前托管 REA 版本：rea-agents@${activeVersion}（请全程通过 REA 工具链执行并将结构化结果归档到逆向工作台）。`);
  } else {
    lines.push("如 REA 运行时尚未安装，请先提示我在逆向工作台完成一键安装。");
  }
  return lines.join("\n");
}

/** Compose a follow-up Agent prompt referencing an archived Evidence record. */
export function buildEvidenceFollowUpPrompt(record: EvidenceRecordSummary): string {
  const parts = [
    `[逆向工作台 · 基于证据深入分析]`,
    `请基于已归档的逆向记录 \`${record.id}\`（工具：\`${record.tool}\`${record.target ? `，目标：\`${record.target}\`` : ""}）继续深入分析。`,
  ];
  if (record.reaEvidenceId) {
    parts.push(`关联 REA evidence_id：\`${record.reaEvidenceId}\`，可直接使用 rea_evidence_view 分页查看详情或进一步调用 rea_tool_call 追查关键函数与调用链。`);
  } else {
    parts.push("请先调用 rea_evidence_view 读取该记录的完整内容，再继续定位关键逻辑与潜在风险点。");
  }
  return parts.join("\n");
}
