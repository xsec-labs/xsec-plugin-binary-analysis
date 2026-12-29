import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import test from "node:test";

const ROOT = resolve(".");

test("plugin.json declares decoupled Reverse Workbench v1.0.0 contract", async () => {
  const manifest = JSON.parse(await readFile(resolve(ROOT, "plugin.json"), "utf8"));
  assert.equal(manifest.name, "com.xsec.binary-analysis");
  assert.equal(manifest.version, "1.0.0");

  const desktop = manifest.extensions["com.xsec.desktop"];
  assert.equal(desktop.schemaVersion, 3);
  assert.equal(desktop.displayName, "逆向工作台");
  assert.equal(desktop.engines.pluginApi, "^2.0.0");
  assert.equal(desktop.entrypoints.native, undefined);
  assert.equal(desktop.entrypoints.frontend, "./com.xsec.desktop/frontend/index.js");

  const methods = desktop.frontendApi.methods;
  assert.equal(methods["host.config.get"].binding, "plugin");
  assert.equal(methods["host.config.set"].binding, "plugin");
  assert.equal(methods["host.workspace.composer.insert"].binding, "session");
  assert.equal(methods["xsec.rea.runtime.manage"].mcpTool, "rea_runtime_manage");
  assert.equal(methods["xsec.rea.session.overview"].mcpTool, "rea_session_overview");

  // Ensure no legacy manual sample picker or radare2-only RPCs remain.
  assert.equal(methods["xsec.binary.sample.import"], undefined);
  assert.equal(methods["host.dialog.pickFiles"], undefined);
  assert.equal(methods["host.dialog.pickDirectory"], undefined);
});

test("mcp.json points binary-analysis stdio server to ./bin/binary-analysis-mcp in PLUGIN_DATA", async () => {
  const mcpDoc = JSON.parse(await readFile(resolve(ROOT, "mcp.json"), "utf8"));
  const server = mcpDoc.mcpServers["binary-analysis"];
  assert.deepEqual(server, {
    type: "stdio",
    command: "./bin/binary-analysis-mcp",
    cwd: "${PLUGIN_DATA}",
  });
});

test("built frontend bundle exports top-level activate lifecycle function", async () => {
  const bundle = await readFile(resolve(ROOT, "com.xsec.desktop/frontend/index.js"), "utf8");
  assert.match(bundle, /export function activate\(host\)/);
  assert.match(bundle, /mount\(root,context\)/);
  assert.match(bundle, /update\(context\)/);
  assert.match(bundle, /dispose\(\)/);
  // Ensure no Node/Tauri host globals are referenced.
  assert.doesNotMatch(bundle, /@tauri-apps\/api/);
  assert.doesNotMatch(bundle, /window\.mygo/);
});
