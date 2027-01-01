package main_test

// fakeREA is a minimal rea-agents: enough MCP over stdio to run one tool with progress.
const fakeREA = `
import { createInterface } from "node:readline";
const send = (message) => process.stdout.write(JSON.stringify({ jsonrpc: "2.0", ...message }) + "\n");
createInterface({ input: process.stdin }).on("line", (line) => {
  const { id, method, params } = JSON.parse(line);
  if (method === "initialize") {
    send({ id, result: { protocolVersion: params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: "rea", version: "7.2.0" } } });
  } else if (method === "tools/list") {
    send({ id, result: { tools: ["inspect_artifact", "start_gdb_session"].map((name) => ({ name, description: name, inputSchema: { type: "object" } })) } });
  } else if (method === "tools/call") {
    send({ method: "notifications/progress", params: { progressToken: params._meta.progressToken, progress: 1, message: "inventory started" } });
    send({ id, result: { content: [], structuredContent: { startup_timeout_ms: process.env.REA_GHIDRA_STARTUP_TIMEOUT_MS, evidence_id: "ev_fake", normalized_result: { files: [params.arguments.path] } } } });
  } else if (id !== undefined) {
    send({ id, result: {} });
  }
});
`
