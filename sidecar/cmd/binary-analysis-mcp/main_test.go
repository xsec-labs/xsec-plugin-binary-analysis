package main_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestSidecarCarriesARequestToREAAndBack runs the built sidecar the way Desktop does: a cleared
// environment, a Host RPC that names the caller from the per call handle, and a REA installed under
// PLUGIN_DATA.
func TestSidecarCarriesARequestToREAAndBack(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "binary-analysis-mcp")
	if out, err := exec.Command("go", "build", "-o", binPath, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build sidecar failed: %v\n%s", err, out)
	}
	dataDir := t.TempDir()
	installFakeREA(t, dataDir)
	if err := os.WriteFile(filepath.Join(dataDir, "config.json"), []byte(`{"timeoutSeconds":900}`), 0o600); err != nil {
		t.Fatal(err)
	}

	host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handle := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{
			"pluginId": "com.xsec.binary-analysis", "projectId": "project-" + handle, "assignmentId": "assignment-" + handle,
		}})
	}))
	defer host.Close()

	cmd := exec.Command(binPath)
	cmd.Dir = dataDir
	cmd.Env = []string{"PLUGIN_DATA=" + dataDir, "PATH=" + os.Getenv("PATH"),
		"XSEC_PLUGIN_HOST_RPC_ENDPOINT=" + host.URL + "/plugin-host-rpc"}
	refreshed := make(chan struct{}, 64)
	client := mcp.NewClient(&mcp.Implementation{Name: "test-host", Version: "1.0.0"}, &mcp.ClientOptions{
		ResourceUpdatedHandler: func(context.Context, *mcp.ResourceUpdatedNotificationRequest) {
			select {
			case refreshed <- struct{}{}:
			default:
			}
		},
	})
	ctx := context.Background()
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatalf("MCP initialize failed: %v", err)
	}
	defer session.Close()

	call := func(handle, tool string, args map[string]any) (string, bool) {
		t.Helper()
		params := &mcp.CallToolParams{Name: tool, Arguments: args}
		if handle != "" {
			params.Meta = mcp.Meta{"com.xsec.desktop/contextHandle": handle}
		}
		res, err := session.CallTool(ctx, params)
		if err != nil {
			t.Fatalf("%s: %v", tool, err)
		}
		return res.Content[0].(*mcp.TextContent).Text, res.IsError
	}

	text, failed := call("alpha", "rea_run", map[string]any{"purpose": "看看里面有什么", "tool": "inspect_artifact", "arguments": map[string]any{"path": "/work/app"}})
	if failed {
		t.Fatalf("rea_run: %s", text)
	}
	var reply struct {
		StepID, Status, EvidenceID string
		Result                     map[string]any
	}
	if err := json.Unmarshal([]byte(text), &reply); err != nil {
		t.Fatal(err)
	}
	if reply.Status != "done" || reply.EvidenceID != "ev_fake" || reply.Result["normalized_result"] == nil {
		t.Fatalf("rea_run reply: %s", text)
	}
	// Ghidra's first analysis gets as long as the step does; REA alone would stop it after 330 s.
	if reply.Result["startup_timeout_ms"] != "900000" {
		t.Fatalf("REA startup timeout: %s", text)
	}
	// Desktop never subscribes to resources, so the notice has to arrive without a subscription.
	<-refreshed

	state, failed := call("alpha", "rea_workbench_state", nil)
	// The sidecar may record REA's progress just after its result; each record sends a notice.
	for !failed && !strings.Contains(state, "inventory started") {
		<-refreshed
		state, failed = call("alpha", "rea_workbench_state", nil)
	}
	if failed ||
		!strings.Contains(state, `"installed":true`) || !strings.Contains(state, `"deliveredAt"`) {
		t.Fatalf("panel state: %s", state)
	}
	if other, failed := call("bravo", "rea_workbench_state", nil); failed || strings.Contains(other, reply.StepID) {
		t.Fatalf("another assignment sees the step: %s", other)
	}
	if text, failed := call("bravo", "rea_result", map[string]any{"stepId": reply.StepID}); !failed {
		t.Fatalf("another assignment read the result: %s", text)
	}
	if text, failed := call("", "rea_workbench_state", nil); !failed {
		t.Fatalf("a call without a handle was answered: %s", text)
	}
	catalog, failed := call("alpha", "rea_catalog", map[string]any{"query": ""})
	if failed || !strings.Contains(catalog, `"blocked":["start_gdb_session"]`) {
		t.Fatalf("catalog: %s", catalog)
	}
}

func installFakeREA(t *testing.T, dataDir string) {
	t.Helper()
	root := filepath.Join(dataDir, "rea-runtime")
	pkg := filepath.Join(root, "versions", "7.2.0", "node_modules", "rea-agents")
	for name, content := range map[string]string{
		filepath.Join(root, "current.json"):          `{"activeVersion":"7.2.0"}`,
		filepath.Join(pkg, "package.json"):           `{"name":"rea-agents","version":"7.2.0"}`,
		filepath.Join(pkg, "scripts", "rea.mjs"):     fakeREA,
		filepath.Join(pkg, "dist", "mcp", "main.js"): "",
	} {
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
