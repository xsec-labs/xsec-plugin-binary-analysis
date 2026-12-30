# XSEC Reverse Workbench (`com.xsec.binary-analysis`)

XSEC Desktop's **逆向工作台**. The Agent runs [REA](https://github.com/morluto/rea) (`rea-agents`)
static analysis through it; the panel shows each step and the result goes back to the Agent. The user
asks in the chat and does not have to click anything in the panel.

## How a step runs

1. The Agent calls `rea_run` with a purpose, a REA tool and its arguments.
2. The sidecar records the step for the caller's project and assignment (identity comes from the
   Host, never from the arguments) and runs the tool in the background. A plugin call is limited to
   20 seconds, so `rea_run` and `rea_wait` answer within 15 and a long step is read later.
3. REA's progress goes into the step, and `notifications/resources/updated` makes the panel read again.
4. The panel shows the request, the run and what went back. `rea_conclude` puts the Agent's
   conclusion under the steps it rests on.

Each Agent (main or sub) has its own REA process, at most 4 at once, closed after 10 idle minutes.

## Permissions

`sidecar/internal/policy` lists the REA tools the workbench runs: static analysis only. A tool a new
REA release adds stays closed until it is added to the list. Debuggers, Frida, device and process
control, screen recording and REA's own settings are not offered, and arguments that choose a
program, a working directory or an output path are refused. Installing or switching REA and Node.js
is done by the user in the panel and is not an Agent tool.

## Requirements

- XSEC Desktop with Plugin API `^2.4.0`.
- Node.js `^22.23.4 || ^24.22.1 || >=26.12.1`; the panel can download a portable copy.
- Decompiling PE/ELF/Mach-O needs Ghidra, IDA or Hopper; REA does not bundle one. The panel can
  install Ghidra for you (below), or set the path of an installed engine in the plugin settings.

`rea-agents` and the portable Node.js are installed, upgraded and rolled back under `${PLUGIN_DATA}`,
separate from the plugin package.
Installing without naming a version takes `rea-agents` 7.2.0, the release the tool list was checked
against; `latest` or another exact version has to be asked for.

## The decompile engine

"安装 Ghidra" downloads Ghidra and a Temurin JDK 25 into `${PLUGIN_DATA}/engine`, about 700 MB. The
versions, URLs and SHA-256 are pinned in `sidecar/internal/ghidra/release.json`; a partial download
resumes. A path set in the plugin settings wins over the installed one.

Official Ghidra has no macOS decompiler. `.github/workflows/ghidra-natives.yml` builds it on a macOS
runner, decompiles a function with it, and publishes it once as the prerelease named by
`natives.tag`. To move to a new Ghidra, update `ghidra`, `gradle` and `natives.tag` in
`release.json`, let the workflow publish, then pin the new asset's SHA-256 and size.

## Development & Verification

```sh
# Sidecar (Go)
cd sidecar && go vet ./... && go test -v -race ./...
CGO_ENABLED=0 go build -trimpath -o ../bin/binary-analysis-mcp ./cmd/binary-analysis-mcp

# Frontend (Preact + TypeScript single-ESM)
pnpm install --frozen-lockfile
pnpm verify
```
