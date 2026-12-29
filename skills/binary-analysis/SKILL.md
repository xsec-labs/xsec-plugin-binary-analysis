---
name: binary-analysis
description: Full-stack reverse engineering via xSec Reverse Workbench and decoupled morluto/rea (rea-agents). Covers Native binaries (PE/ELF/Mach-O), Electron/Web JS bundles, Android/Apple/HarmonyOS apps, .NET/JVM, firmware, and version diffs.
---

# xSec 逆向工作台（REA Bridge）操作指南

你已接入 **逆向工作台**（`com.xsec.binary-analysis`），底层通过受管 Go Sidecar 桥接官方原版 `rea-agents`（`morluto/rea`）。

## 核心原则

1. **由 Agent 全权接管目标定位与工具编排**：不要要求用户到插件界面手动选文件或上传样本。根据用户在对话中提到的应用、路径或工作区内容，自主定位目标绝对路径并直接调用 REA 工具。
2. **证据驱动与诚实边界**：严格依据 REA 返回的结构化 `Evidence`（函数、模块、端点、`limitations` 与 `unknowns`）给出结论，不得臆测未检查的分支。
3. **Fail-fast**：如果 `rea_runtime_status` 显示尚未安装 `rea-agents` 或 Node.js 不兼容，明确告知用户并提示其在「逆向工作台 → REA 版本与环境」中一键安装或更新；如果用户明确授权你在对话中安装，也可直接调用 `rea_runtime_manage`。

## 标准逆向工作流

1. **环境就绪确认**：首次执行深度原生反编译（PE/ELF/Mach-O）或移动分析前，调用 `rea_doctor` 检查本机可用 Provider（如 `ghidra`、`ida`、`hopper`、`jadx`、`frida`）以及是否存在阻断项。
2. **全栈初筛基线**：调用 `rea_target_triage`（传入目标绝对路径，必要时指定 `provider`）建立初始快照与 `Evidence` 归档，结果会自动显示在用户的「逆向工作台」中。
3. **动态发现上游 REA 全量工具**：调用 `rea_catalog_list`（可按关键词过滤如 `javascript`、`android`、`native`、`compare`、`open_binary`）查询当前已装 `rea-agents` 版本实际暴露的所有上游 MCP 工具与 Schema。
4. **按需深度调用与归档**：使用 `rea_tool_call` 调用任意上游 REA MCP 工具（默认 `archive: true` 会将结果沉淀到逆向工作台列表供用户可视化查看）。
5. **版本补丁对比**：涉及新旧版本或补丁差异时，直接调用 `rea_compare_targets`（`left` 与 `right` 绝对路径）。
6. **大证据分页读取**：当结果包含 `evidence_id` 或已归档记录 `recordId` 时，调用 `rea_evidence_view` 分页获取 `summary`、反编译伪代码、函数列表或对比明细，避免一次性截断上下文。
