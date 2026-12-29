package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/config"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/evidence"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/runtime"
)

type runtimeStatusInput struct {
	CheckLatest bool `json:"checkLatest,omitempty" jsonschema:"Query npm registry for the latest rea-agents release"`
}

type runtimeManageInput struct {
	Action  string `json:"action" jsonschema:"One of install, upgrade, switch, rollback, install_node"`
	Version string `json:"version,omitempty" jsonschema:"Optional exact SemVer or latest"`
}

type configSyncInput struct {
	Config config.Config `json:"config" jsonschema:"Toolchain paths and registry settings"`
}

type doctorInput struct {
	Provider string `json:"provider,omitempty" jsonschema:"Optional provider scope such as ghidra, ida, hopper, jadx"`
	Target   string `json:"target,omitempty" jsonschema:"Optional target file or bundle path to check readiness for"`
}

func registerRuntimeTools(server *mcp.Server, deps Dependencies) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "rea_runtime_status",
		Description: "Inspect Node.js compatibility and managed rea-agents runtime version in PLUGIN_DATA.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in runtimeStatusInput) (*mcp.CallToolResult, any, error) {
		return handleRuntimeStatus(ctx, deps, in)
	})

	mcp.AddTool(server, &mcp.Tool{
		Name:        "rea_runtime_manage",
		Description: "Explicitly install, upgrade, switch, or rollback rea-agents or install on-demand portable Node.js in PLUGIN_DATA.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in runtimeManageInput) (*mcp.CallToolResult, any, error) {
		return handleRuntimeManage(ctx, deps, in)
	})

	mcp.AddTool(server, &mcp.Tool{
		Name:        "rea_config_sync",
		Description: "Persist validated reverse-engineering toolchain paths and registry settings into PLUGIN_DATA.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, in configSyncInput) (*mcp.CallToolResult, any, error) {
		return handleConfigSync(deps, in)
	})

	mcp.AddTool(server, &mcp.Tool{
		Name:        "rea_doctor",
		Description: "Run rea doctor --json to inspect available local reverse-engineering providers and blocking checks.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in doctorInput) (*mcp.CallToolResult, any, error) {
		return handleDoctor(ctx, deps, in)
	})
}

func handleRuntimeStatus(ctx context.Context, deps Dependencies, in runtimeStatusInput) (*mcp.CallToolResult, any, error) {
	cfg, err := deps.Config.Load()
	if err != nil {
		return nil, nil, err
	}
	status, err := deps.Runtime.Status(ctx, cfg, in.CheckLatest)
	if err != nil {
		return nil, nil, err
	}
	return jsonToolResult(map[string]any{
		"runtime": status,
		"config":  cfg,
	})
}

func handleRuntimeManage(ctx context.Context, deps Dependencies, in runtimeManageInput) (*mcp.CallToolResult, any, error) {
	cfg, err := deps.Config.Load()
	if err != nil {
		return nil, nil, err
	}
	action := strings.ToLower(strings.TrimSpace(in.Action))
	logToolEvent("runtime_manage.started", fmt.Sprintf("action=%s version=%s", action, in.Version))
	if action == "install_node" {
		node, installErr := runtime.InstallPortableNode(ctx, deps.DataDir, cfg, in.Version)
		if installErr != nil {
			return nil, nil, installErr
		}
		_ = deps.Supervisor.Reset()
		status, err := deps.Runtime.Status(ctx, cfg, false)
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(map[string]any{"action": action, "node": node, "runtime": status})
	}
	status, err := runREARuntimeAction(ctx, deps, cfg, action, in.Version)
	if err != nil {
		return nil, nil, err
	}
	_ = deps.Supervisor.Reset()
	logToolEvent("runtime_manage.completed", fmt.Sprintf("action=%s active=%s", action, status.ActiveVersion))
	return jsonToolResult(map[string]any{"action": action, "runtime": status})
}

func runREARuntimeAction(ctx context.Context, deps Dependencies, cfg config.Config, action, ver string) (runtime.REAStatus, error) {
	switch action {
	case "install", "upgrade":
		target := strings.TrimSpace(ver)
		if target == "" {
			target = cfg.PinnedREAVersion
		}
		return deps.Runtime.InstallOrUpgrade(ctx, cfg, target)
	case "switch":
		return deps.Runtime.SwitchVersion(ctx, cfg, ver)
	case "rollback":
		return deps.Runtime.Rollback(ctx, cfg)
	default:
		return runtime.REAStatus{}, fmt.Errorf("unsupported action %q: expected install, upgrade, switch, rollback, or install_node", action)
	}
}

func handleConfigSync(deps Dependencies, in configSyncInput) (*mcp.CallToolResult, any, error) {
	saved, err := deps.Config.Save(in.Config)
	if err != nil {
		return nil, nil, err
	}
	_ = deps.Supervisor.Reset()
	logToolEvent("config_sync.completed", fmt.Sprintf("timeout=%d", saved.EffectiveTimeout()))
	return jsonToolResult(map[string]any{"config": saved})
}

func handleDoctor(ctx context.Context, deps Dependencies, in doctorInput) (*mcp.CallToolResult, any, error) {
	cfg, err := deps.Config.Load()
	if err != nil {
		return nil, nil, err
	}
	args := []string{"doctor", "--json"}
	if p := strings.TrimSpace(in.Provider); p != "" {
		args = append(args, "--provider", p)
	}
	if t := strings.TrimSpace(in.Target); t != "" {
		args = append(args, "--target", t)
	}
	res, runErr := deps.Supervisor.RunCLI(ctx, cfg, args)
	// rea doctor exits non-zero when an unconfigured optional check is unhealthy while still emitting valid JSON.
	if len(res.Stdout) == 0 || !json.Valid(res.Stdout) {
		if runErr != nil {
			return nil, nil, runErr
		}
		return nil, nil, errors.New("rea doctor returned empty or non-JSON output")
	}
	var report map[string]any
	if err := json.Unmarshal(res.Stdout, &report); err != nil {
		return nil, nil, fmt.Errorf("decode rea doctor report: %w", err)
	}
	rec, err := deps.Evidence.Save(evidence.SaveInput{
		Tool:       "rea_doctor",
		Target:     in.Target,
		Provider:   in.Provider,
		REAVersion: res.Version,
		Status:     doctorStatusLabel(report),
		Summary:    summarizeDoctor(report),
		Payload:    json.RawMessage(res.Stdout),
	})
	if err != nil {
		return nil, nil, err
	}
	return jsonToolResult(map[string]any{
		"reaVersion": res.Version,
		"durationMs": res.DurationMS,
		"record":     rec,
		"report":     report,
	})
}

func doctorStatusLabel(report map[string]any) string {
	if healthy, ok := report["healthy"].(bool); ok && healthy {
		return "healthy"
	}
	return "degraded"
}

func summarizeDoctor(report map[string]any) string {
	native, ok := report["native_analysis"].(map[string]any)
	if !ok {
		return "已完成 REA 本地环境诊断"
	}
	providers, _ := native["available_providers"].([]any)
	names := make([]string, 0, len(providers))
	for _, p := range providers {
		if s, ok := p.(string); ok {
			names = append(names, s)
		}
	}
	if len(names) == 0 {
		return "内置静态/JS 分析可用；未检测到可用原生反编译 Provider"
	}
	return "可用原生 Provider: " + strings.Join(names, ", ")
}
