package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/caller"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/config"
)

type noInput struct{}

type runtimeStatusInput struct {
	CheckLatest bool `json:"checkLatest,omitempty" jsonschema:"Query npm registry for the latest rea-agents release"`
}

type runtimeManageInput struct {
	Action  string `json:"action" jsonschema:"One of install, upgrade, switch, rollback, install_node, install_engine, cancel_engine"`
	Version string `json:"version,omitempty" jsonschema:"Optional exact SemVer or latest"`
}

type configSyncInput struct {
	Config config.Config `json:"config" jsonschema:"Toolchain paths and registry settings"`
}

// registerPanelTools serves the panel and the settings page. None of these is an Agent tool.
func registerPanelTools(server *mcp.Server, deps Dependencies) {
	addScoped(server, deps, &mcp.Tool{
		Name:        "rea_workbench_state",
		Description: "The panel's view of this assignment's investigation and whether REA is ready.",
		Annotations: readOnly,
	}, func(ctx context.Context, who caller.Identity, _ noInput) (any, error) {
		investigation, err := deps.Workbench.Investigation(who)
		if err != nil {
			return nil, err
		}
		readiness, err := deps.Setup.Readiness(ctx)
		if err != nil {
			return nil, err
		}
		return map[string]any{"investigation": investigation, "readiness": readiness}, nil
	})

	add(server, &mcp.Tool{
		Name:        "rea_runtime_status",
		Description: "Node.js compatibility, installed rea-agents versions and the saved settings.",
		Annotations: readOnly,
	}, func(ctx context.Context, _ map[string]any, in runtimeStatusInput) (any, error) {
		cfg, err := deps.Config.Load()
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, setupCallLimit)
		defer cancel()
		status, err := deps.Runtime.Status(ctx, cfg, in.CheckLatest)
		if err != nil {
			return nil, err
		}
		return map[string]any{"runtime": status, "config": cfg, "job": deps.Setup.Job()}, nil
	})
	add(server, &mcp.Tool{
		Name:        "rea_runtime_manage",
		Description: "Start installing, switching or rolling back REA or a portable Node.js, or install the Ghidra engine. It runs in the background.",
	}, func(_ context.Context, _ map[string]any, in runtimeManageInput) (any, error) {
		job, err := deps.Setup.Start(strings.ToLower(strings.TrimSpace(in.Action)), in.Version)
		if err != nil {
			return nil, err
		}
		return map[string]any{"job": job}, nil
	})
	add(server, &mcp.Tool{
		Name:        "rea_config_sync",
		Description: "Save the toolchain paths and download settings.",
	}, func(_ context.Context, _ map[string]any, in configSyncInput) (any, error) {
		saved, err := deps.Setup.SaveConfig(in.Config)
		if err != nil {
			return nil, err
		}
		return map[string]any{"config": saved}, nil
	})
	add(server, &mcp.Tool{
		Name:        "rea_doctor",
		Description: "Run rea doctor and keep its report.",
	}, func(ctx context.Context, _ map[string]any, _ noInput) (any, error) {
		ctx, cancel := context.WithTimeout(ctx, setupCallLimit)
		defer cancel()
		report, err := deps.Setup.Doctor(ctx)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return nil, fmt.Errorf("诊断超过 %s 没有完成", setupCallLimit)
			}
			return nil, err
		}
		return map[string]any{"report": json.RawMessage(report)}, nil
	})
}
