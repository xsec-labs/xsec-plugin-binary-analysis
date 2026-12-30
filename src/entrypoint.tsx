import { render } from "preact";
import { Workbench } from "./panel/workbench";
import { SettingsPage } from "./settings/settings-page";
import styles from "./styles/workbench.css";
import type { Disposable, PluginContext, PluginHost } from "./types";

const THEME_TOKEN_NAME = /^[a-z0-9-]+$/iu;

type Controller = {
  mount(root: HTMLElement, context: unknown): void;
  update(context: unknown): void;
  dispose(): void;
};

function applyTheme(tokens: Record<string, string>): void {
  for (const [name, value] of Object.entries(tokens)) {
    if (THEME_TOKEN_NAME.test(name)) {
      document.documentElement.style.setProperty(`--xsec-${name}`, value);
    }
  }
  const mode = tokens["color-mode"];
  if (mode === "light" || mode === "dark") {
    document.documentElement.style.colorScheme = mode;
  }
}

function parseContext(raw: unknown): PluginContext {
  if (!raw || typeof raw !== "object") {
    throw new Error("无效的插件上下文");
  }
  const ctx = raw as Record<string, unknown>;
  if (ctx.kind === "settings-page") {
    return ctx as PluginContext;
  }
  if (ctx.kind === "workspace-tool") {
    return ctx as PluginContext;
  }
  throw new Error(`不支持的插件上下文类型：${String(ctx.kind)}`);
}

function installStyles(root: HTMLElement): HTMLStyleElement {
  const style = document.createElement("style");
  style.dataset.xsecReverseWorkbenchStyles = "";
  style.textContent = styles;
  root.before(style);
  return style;
}

/** Activate the Reverse Workbench plugin frontend against Desktop Host API v2. */
export function activate(host: PluginHost): Controller {
  if (host.apiVersion !== 2) {
    throw new Error(`不支持的 Frontend API：${host.apiVersion}`);
  }
  console.debug("reverse-workbench.frontend.activate", { apiVersion: host.apiVersion });
  let root: HTMLElement | undefined;
  let current: PluginContext | undefined;
  let themeSub: Disposable | undefined;
  let styleEl: HTMLStyleElement | undefined;

  const draw = () => {
    if (!root || !current) return;
    const view =
      current.kind === "settings-page" ? (
        <SettingsPage host={host} />
      ) : (
        // A new session starts from an empty view.
        <Workbench key={current.session?.sessionId ?? ""} host={host} visible={current.visible !== false} />
      );
    render(view, root);
  };

  return {
    mount(nextRoot, context) {
      root = nextRoot;
      current = parseContext(context);
      console.info("reverse-workbench.frontend.mount", { contextKind: current.kind });
      styleEl = installStyles(root);
      themeSub = host.onTheme(applyTheme);
      draw();
    },
    update(context) {
      current = parseContext(context);
      console.debug("reverse-workbench.frontend.update", { contextKind: current.kind });
      draw();
    },
    dispose() {
      console.debug("reverse-workbench.frontend.dispose");
      themeSub?.dispose();
      themeSub = undefined;
      if (root) render(null, root);
      styleEl?.remove();
      styleEl = undefined;
      root = undefined;
      current = undefined;
    },
  };
}
