// Package tools exposes the workbench over MCP: six tools for the Agent, and the calls the panel and
// the settings page make. plugin.json decides which of them the Agent sees.
package tools

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/caller"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/config"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/runtime"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/workbench"
)

const (
	serverName    = "xsec-reverse-workbench"
	serverVersion = "1.0.2"
)

// Dependencies wires the sidecar services into the tool handlers.
type Dependencies struct {
	DataDir   string
	Config    *config.Store
	Runtime   *runtime.Manager
	Workbench *workbench.Service
	Callers   caller.Resolver
	Setup     *Setup
}

// NewServer returns the MCP server with every workbench tool.
func NewServer(deps Dependencies) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: serverName, Version: serverVersion}, nil)
	registerAgentTools(server, deps)
	registerPanelTools(server, deps)
	return server
}

var readOnly = &mcp.ToolAnnotations{ReadOnlyHint: true}

// add registers a tool whose result is one JSON value.
func add[In any](server *mcp.Server, tool *mcp.Tool, handle func(context.Context, map[string]any, In) (any, error)) {
	mcp.AddTool(server, tool, func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, any, error) {
		value, err := handle(ctx, req.Params.Meta, in)
		if err != nil {
			return nil, nil, err
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			return nil, nil, fmt.Errorf("encode tool result: %w", err)
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(encoded)}}}, nil, nil
	})
}

// addScoped is add for tools that read or change one assignment's records.
func addScoped[In any](server *mcp.Server, deps Dependencies, tool *mcp.Tool, handle func(context.Context, caller.Identity, In) (any, error)) {
	add(server, tool, func(ctx context.Context, meta map[string]any, in In) (any, error) {
		who, err := deps.Callers.Resolve(ctx, meta)
		if err != nil {
			return nil, err
		}
		return handle(ctx, who, in)
	})
}
