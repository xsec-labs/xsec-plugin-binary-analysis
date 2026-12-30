import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import test from "node:test";

const ROOT = resolve(".");
const json = async (name) => JSON.parse(await readFile(resolve(ROOT, name), "utf8"));

test("the Agent gets analysis tools only, and the panel cannot write to the conversation", async () => {
  const desktop = (await json("plugin.json")).extensions["com.xsec.desktop"];
  assert.equal(desktop.engines.pluginApi, "^2.4.0");
  assert.equal(desktop.entrypoints.native, undefined);

  const agentTools = Object.values(desktop.contributes.agentTools).map((tool) => tool.mcpTool);
  assert.deepEqual(agentTools.sort(), [
    "rea_cancel",
    "rea_catalog",
    "rea_conclude",
    "rea_result",
    "rea_run",
    "rea_wait",
  ]);
  for (const permission of Object.keys(desktop.permissions)) {
    assert.doesNotMatch(permission, /^workspace\.composer\./);
  }
});

test("the panel is told when a step changes, and calls only declared methods", async () => {
  const desktop = (await json("plugin.json")).extensions["com.xsec.desktop"];
  assert.deepEqual(desktop.contributes.workspaceTools["binary-analysis"].subscriptions, ["resource.updated"]);

  const source = await readFile(resolve(ROOT, "src/api/rpc.ts"), "utf8");
  const called = new Set([...source.matchAll(/"((?:host|xsec)\.[a-z]+\.[a-z.]+)"/g)].map((match) => match[1]));
  assert.deepEqual([...called].sort(), Object.keys(desktop.frontendApi.methods).sort());
});

test("mcp.json points binary-analysis stdio server to ./bin/binary-analysis-mcp in PLUGIN_DATA", async () => {
  const server = (await json("mcp.json")).mcpServers["binary-analysis"];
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
