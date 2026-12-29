package main_test

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const testTimeout = 30 * time.Second

func TestSidecarStdioMCPUnderClearedEnv(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "binary-analysis-mcp")
	build := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build sidecar failed: %v\n%s", err, string(out))
	}

	dataDir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	cmd := exec.Command(binPath)
	cmd.Dir = dataDir
	// Mirror xSec Desktop's env_clear stdio isolation (only PLUGIN_DATA + PATH).
	cmd.Env = []string{
		"PLUGIN_DATA=" + dataDir,
		"PATH=" + os.Getenv("PATH"),
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "test-host", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatalf("MCP initialize failed under cleared env: %v", err)
	}
	defer session.Close()

	toolsRes, err := session.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil {
		t.Fatalf("tools/list failed: %v", err)
	}
	gotNames := map[string]bool{}
	for _, tool := range toolsRes.Tools {
		gotNames[tool.Name] = true
	}
	expected := []string{
		"rea_runtime_status", "rea_runtime_manage", "rea_config_sync",
		"rea_doctor", "rea_target_triage", "rea_session_overview",
		"rea_evidence_view", "rea_compare_targets", "rea_catalog_list", "rea_tool_call",
	}
	for _, name := range expected {
		if !gotNames[name] {
			t.Errorf("missing expected MCP tool %q in tools/list", name)
		}
	}

	statusRes, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "rea_runtime_status", Arguments: map[string]any{}})
	if err != nil || statusRes.IsError {
		t.Fatalf("rea_runtime_status failed: err=%v res=%+v", err, statusRes)
	}
	statusObj := decodeFirstTextJSON(t, statusRes)
	rtObj, _ := statusObj["runtime"].(map[string]any)
	if rtObj["installed"] != false {
		t.Fatalf("expected installed=false on fresh PLUGIN_DATA, got %v", rtObj["installed"])
	}

	// Verify fail-fast when REA is not installed yet.
	triageRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "rea_target_triage",
		Arguments: map[string]any{"target": "/bin/sh"},
	})
	if err == nil && !triageRes.IsError {
		t.Fatalf("expected fail-fast error when REA is not installed, got success: %+v", triageRes)
	}

	// Verify config sync roundtrip persists into PLUGIN_DATA/config.json.
	syncRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "rea_config_sync",
		Arguments: map[string]any{
			"config": map[string]any{
				"npmRegistry":    "https://registry.npmmirror.com",
				"timeoutSeconds": 240,
			},
		},
	})
	if err != nil || syncRes.IsError {
		t.Fatalf("rea_config_sync failed: err=%v res=%+v", err, syncRes)
	}
	rawCfg, err := os.ReadFile(filepath.Join(dataDir, "config.json"))
	if err != nil || !strings.Contains(string(rawCfg), "registry.npmmirror.com") {
		t.Fatalf("expected config.json to persist registry, err=%v body=%s", err, string(rawCfg))
	}
}

func decodeFirstTextJSON(t *testing.T, res *mcp.CallToolResult) map[string]any {
	t.Helper()
	for _, item := range res.Content {
		if txt, ok := item.(*mcp.TextContent); ok {
			var out map[string]any
			if err := json.Unmarshal([]byte(txt.Text), &out); err != nil {
				t.Fatalf("decode tool JSON %q: %v", txt.Text, err)
			}
			return out
		}
	}
	t.Fatalf("no text content in tool result: %+v", res)
	return nil
}
