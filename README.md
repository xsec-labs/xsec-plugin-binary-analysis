# XSEC Reverse Workbench (`com.xsec.binary-analysis`)

`com.xsec.binary-analysis` v1.0.0 is XSEC Desktop's decoupled **Reverse Workbench**
(**逆向工作台**). It bridges upstream [morluto/rea](https://github.com/morluto/rea)
(`rea-agents`) into XSEC without forking REA or coupling custom host RPCs into Desktop.

## Decoupled Architecture

- **Plugin ↔ Desktop decoupling**: uses only generic Plugin API `^2.0.0` Host SDK methods
  (`host.config.*`, `host.workspace.composer.insert`, `host.workspace.panel.maximize`) and
  standard stdio MCP (`mcp.json` → `./bin/binary-analysis-mcp`).
- **Plugin ↔ REA decoupling**: `PLUGIN_ROOT` remains immutable and lightweight (~5 MB static Go
  sidecar + 50 KB single-ESM frontend). Official `rea-agents` packages and optional on-demand
  portable Node.js runtimes are installed, verified, upgraded, and rolled back independently
  inside `${PLUGIN_DATA}`.
- **Agent-driven target ownership**: users launch full-stack reverse-engineering tasks in natural
  language or via quick-intent templates; the xSec Agent locates targets, selects local providers
  via `rea_doctor`, executes REA tools (`rea_target_triage`, `rea_catalog_list`, `rea_tool_call`,
  `rea_compare_targets`), and archives structured `Evidence` for visualization in the workbench.

## Development & Verification

```sh
# Sidecar (Go)
cd sidecar && go vet ./... && go test -v -race ./...
CGO_ENABLED=0 go build -trimpath -o ../bin/binary-analysis-mcp ./cmd/binary-analysis-mcp

# Frontend (Preact + TypeScript single-ESM)
pnpm install --frozen-lockfile
pnpm verify
```
