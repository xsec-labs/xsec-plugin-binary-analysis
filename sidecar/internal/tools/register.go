package tools

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/config"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/evidence"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/reaclient"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/runtime"
)

const (
	serverName    = "xsec-reverse-workbench"
	serverVersion = "1.0.0"
)

// Dependencies wires all sidecar services into the MCP tool handlers.
type Dependencies struct {
	DataDir    string
	Config     *config.Store
	Runtime    *runtime.Manager
	Evidence   *evidence.Store
	Supervisor *reaclient.Supervisor
}

// NewServer creates and populates the MCP server with all Reverse Workbench tools.
func NewServer(deps Dependencies) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: serverName, Version: serverVersion}, nil)
	registerRuntimeTools(server, deps)
	registerAnalysisTools(server, deps)
	registerProxyTools(server, deps)
	return server
}

func jsonToolResult(v any) (*mcp.CallToolResult, any, error) {
	encoded, err := json.Marshal(v)
	if err != nil {
		return nil, nil, fmt.Errorf("encode tool result: %w", err)
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: string(encoded)}},
	}, v, nil
}

func logToolEvent(event, detail string) {
	fmt.Fprintf(os.Stderr, "rea_tool.%s %s\n", event, detail)
}
