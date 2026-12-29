package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/evidence"
)

type catalogListInput struct {
	Filter string `json:"filter,omitempty" jsonschema:"Optional case-insensitive substring filter for upstream REA tool names or descriptions"`
}

type toolCallInput struct {
	Tool      string         `json:"tool" jsonschema:"Exact upstream REA MCP tool name discovered from rea_catalog_list"`
	Arguments map[string]any `json:"arguments,omitempty" jsonschema:"JSON argument object passed directly to upstream REA MCP"`
	Target    string         `json:"target,omitempty" jsonschema:"Optional target label recorded in Workbench evidence history"`
	Archive   *bool          `json:"archive,omitempty" jsonschema:"Whether to archive the structured output for the Workbench UI (default true)"`
}

func registerProxyTools(server *mcp.Server, deps Dependencies) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "rea_catalog_list",
		Description: "Discover all live MCP tools exposed by the currently installed rea-agents runtime version.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in catalogListInput) (*mcp.CallToolResult, any, error) {
		return handleCatalogList(ctx, deps, in)
	})

	mcp.AddTool(server, &mcp.Tool{
		Name:        "rea_tool_call",
		Description: "Invoke any upstream REA MCP tool on the managed rea-agents engine and archive its structured Evidence for Workbench display.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in toolCallInput) (*mcp.CallToolResult, any, error) {
		return handleToolCall(ctx, deps, in)
	})
}

func handleCatalogList(ctx context.Context, deps Dependencies, in catalogListInput) (*mcp.CallToolResult, any, error) {
	cfg, err := deps.Config.Load()
	if err != nil {
		return nil, nil, err
	}
	version, list, err := deps.Supervisor.ListMCPTools(ctx, cfg, in.Filter)
	if err != nil {
		return nil, nil, err
	}
	return jsonToolResult(map[string]any{
		"reaVersion": version,
		"count":      len(list),
		"tools":      list,
	})
}

func handleToolCall(ctx context.Context, deps Dependencies, in toolCallInput) (*mcp.CallToolResult, any, error) {
	toolName := strings.TrimSpace(in.Tool)
	if toolName == "" {
		return nil, nil, errors.New("tool is required")
	}
	cfg, err := deps.Config.Load()
	if err != nil {
		return nil, nil, err
	}
	args := in.Arguments
	if args == nil {
		args = map[string]any{}
	}
	res, err := deps.Supervisor.CallMCPTool(ctx, cfg, toolName, args)
	if err != nil {
		return nil, nil, err
	}
	shouldArchive := in.Archive == nil || *in.Archive
	var archived *evidence.RecordSummary
	if shouldArchive && len(res.Result) > 0 {
		target := resolveTargetLabel(in.Target, args)
		evID, summary, unknowns := extractEvidenceMetadata(res.Result, toolName, target)
		status := "completed"
		if res.IsError {
			status = "error"
		}
		rec, saveErr := deps.Evidence.Save(evidence.SaveInput{
			Tool:          toolName,
			Target:        target,
			REAVersion:    res.Version,
			Status:        status,
			Summary:       summary,
			REAEvidenceID: evID,
			UnknownCount:  unknowns,
			Payload:       res.Result,
		})
		if saveErr != nil {
			return nil, nil, fmt.Errorf("archive REA tool result: %w", saveErr)
		}
		archived = &rec
	}
	var decoded any
	_ = json.Unmarshal(res.Result, &decoded)
	return jsonToolResult(map[string]any{
		"reaVersion": res.Version,
		"tool":       res.Tool,
		"isError":    res.IsError,
		"record":     archived,
		"result":     decoded,
	})
}

func resolveTargetLabel(explicit string, args map[string]any) string {
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		return trimmed
	}
	for _, key := range []string{"path", "target", "binary_path", "app_path", "file_path", "evidence_id"} {
		if val, ok := args[key].(string); ok && strings.TrimSpace(val) != "" {
			return strings.TrimSpace(val)
		}
	}
	return ""
}
