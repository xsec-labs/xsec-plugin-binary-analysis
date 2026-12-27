// Test fixture, not shipped with the plugin. It mounts the frontend the way the
// Desktop WebView host does: host theme variables on the root element, one
// <main data-xsec-plugin-root>, then activate(host) and mount(root). It walks one
// view with a fake host and writes what it reached into <pre id="report">.
import { activate } from "../../com.xsec.desktop/frontend/index.js";

const params = new URLSearchParams(location.search);
const themeName = params.get("theme") === "dark" ? "dark" : "light";
const view = params.get("view") ?? "samples";
const report = { theme: themeName, view, error: null, calls: [] };

const settle = async () => {
  for (let i = 0; i < 20; i += 1) await new Promise((resolve) => setTimeout(resolve, 15));
};

const sample = {
  sampleId: "sample-1",
  displayName: "demo.elf",
  format: "ELF",
  architecture: "x86_64",
  sampleSha256: "9f2c4e1d7a3b8c60d5e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c0",
};
const functions = [
  { name: "main", address: { value: "0x401000" } },
  { name: "sub_401020", address: { value: "0x401020" } },
];
let samplesFailOnce = view === "samples-error";
const responses = {
  "xsec.binary.samples.list": () => {
    if (samplesFailOnce) {
      samplesFailOnce = false;
      throw new Error("模拟样本列表读取失败");
    }
    return { items: [sample], nextCursor: null, truncated: false };
  },
  "xsec.binary.analysis.start": () => ({ jobId: "job-1" }),
  "xsec.binary.jobs.get": () => ({ state: "completed", revisionId: "rev-1" }),
  "xsec.binary.functions.list": () => ({
    items: functions,
    nextCursor: null,
    truncated: false,
    coverage: { detail: "已分析 2 个函数" },
  }),
};
const host = {
  apiVersion: 2,
  async request(method) {
    report.calls.push(method);
    const respond = responses[method];
    if (!respond) throw new Error(`unexpected host method ${method}`);
    return { content: [{ type: "text", text: JSON.stringify(respond()) }] };
  },
  getState: () => undefined,
  setState() {},
  onContext() {},
  onTheme() {},
  onData() {},
};

const themes = await (await fetch("./host-theme.json")).json();
for (const [name, value] of Object.entries(themes[themeName])) {
  document.documentElement.style.setProperty(`--xsec-${name}`, value);
}
document.documentElement.lang = "zh-CN";

const root = document.createElement("main");
root.setAttribute("data-xsec-plugin-root", "");
document.body.replaceChildren(root);

const buttons = () => [...root.querySelectorAll("button")];
const press = async (label) => {
  const node = buttons().find((item) => item.textContent.trim() === label);
  if (!node) throw new Error(`missing control: ${label}`);
  node.click();
  await settle();
};

try {
  const controller = await activate(host);
  await controller.mount(root, {});
  await settle();
  if (view === "samples-error") {
    report.initialStatus = root.querySelector(".ba-status")?.textContent ?? null;
    report.initialButtons = buttons().map((node) => node.textContent.trim());
    await press("重试读取样本");
  }
  if (view !== "samples" && view !== "samples-error") await press("开始分析");
  if (view === "debug") await press("调试");
  if (view === "advanced") await press("证据 / 补丁 / 签名");

  const ba = root.querySelector(".ba");
  const primary = root.querySelector("button.primary");
  const chip = root.querySelector(".ba-chip.accent");
  const token = (name) => (ba ? getComputedStyle(ba).getPropertyValue(name).trim() : null);
  Object.assign(report, {
    title: root.querySelector(".ba-title")?.textContent ?? null,
    status: root.querySelector(".ba-status")?.textContent ?? null,
    mains: document.querySelectorAll("main").length,
    buttons: buttons().map((node) => node.textContent.trim()),
    rows: root.querySelectorAll(".ba-row").length,
    samples: root.querySelectorAll(".ba-sample").length,
    accentVar: token("--accent"),
    focusVar: token("--focus"),
    primaryBackground: primary ? getComputedStyle(primary).backgroundColor : null,
    primaryColor: primary ? getComputedStyle(primary).color : null,
    accentTextColor: chip ? getComputedStyle(chip).color : null,
  });
} catch (error) {
  report.error = String(error?.message ?? error);
}

const pre = document.createElement("pre");
pre.id = "report";
pre.hidden = true;
pre.textContent = JSON.stringify(report);
document.body.append(pre);
