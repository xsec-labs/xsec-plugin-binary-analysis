// Temporary: a one-off trial of the one-click install on a clean Windows runner. Removed after it ran.
package main_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestRealWindowsTrial(t *testing.T) {
	root := os.Getenv("TRIAL_ROOT")
	if root == "" {
		t.Skip("TRIAL_ROOT is not set")
	}
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(root, "binary-analysis-mcp.exe")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	smoke := filepath.Join(root, "smoke.exe")
	if out, err := exec.Command("gcc", "-O1", "-o", smoke, "../../../.github/ghidra-natives/smoke.c").CombinedOutput(); err != nil {
		t.Fatalf("gcc: %v\n%s", err, out)
	}
	host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{
			"pluginId": "com.xsec.binary-analysis", "projectId": "trial", "assignmentId": "trial",
		}})
	}))
	defer host.Close()

	cmd := exec.Command(bin)
	cmd.Dir = dataDir
	cmd.Stderr = os.Stderr
	// A clean desktop machine: no Node.js, Java or developer tools on PATH.
	system := os.Getenv("SystemRoot")
	cmd.Env = []string{"PLUGIN_DATA=" + dataDir, "PATH=" + system + `\System32;` + system,
		"XSEC_PLUGIN_HOST_RPC_ENDPOINT=" + host.URL + "/plugin-host-rpc"}
	for _, name := range []string{"SystemRoot", "SystemDrive", "ComSpec", "PATHEXT", "TEMP", "TMP", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA", "ProgramData", "ProgramFiles", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE"} {
		cmd.Env = append(cmd.Env, name+"="+os.Getenv(name))
	}
	refreshed := make(chan struct{}, 1)
	client := mcp.NewClient(&mcp.Implementation{Name: "trial", Version: "1"}, &mcp.ClientOptions{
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
		t.Fatal(err)
	}
	defer session.Close()
	call := func(tool string, args map[string]any) string {
		t.Helper()
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args,
			Meta: mcp.Meta{"com.xsec.desktop/contextHandle": "trial"}})
		if err != nil {
			t.Fatalf("%s: %v", tool, err)
		}
		text := res.Content[0].(*mcp.TextContent).Text
		if res.IsError {
			t.Fatalf("%s failed: %s", tool, text)
		}
		return text
	}
	type readiness struct {
		Node      struct{ Compatible bool; Version, Source string }
		Installed bool
		Job       struct {
			Action, Error string
			Running       bool
		}
		Providers []string
		Engine    struct {
			Supported, Installed, Running bool
			Phase, Error, Version         string
			Done, Total, DownloadBytes    int64
		}
	}
	state := func() readiness {
		var s struct{ Readiness readiness }
		if err := json.Unmarshal([]byte(call("rea_workbench_state", nil)), &s); err != nil {
			t.Fatal(err)
		}
		return s.Readiness
	}
	manage := func(action string) {
		t.Helper()
		call("rea_runtime_manage", map[string]any{"action": action})
		last := ""
		for {
			r := state()
			now := r.Job.Action + " " + r.Engine.Phase + " " + r.Engine.Error
			if r.Engine.Total > 0 {
				now += fmt.Sprintf(" %d0%%", 10*r.Engine.Done/r.Engine.Total)
			}
			if now != last {
				last = now
				t.Logf("%s: job=%+v engine=%+v", action, r.Job, r.Engine)
			}
			if !r.Job.Running && !r.Engine.Running {
				if r.Job.Error != "" || r.Engine.Error != "" {
					t.Fatalf("%s: %q %q", action, r.Job.Error, r.Engine.Error)
				}
				return
			}
			<-refreshed
		}
	}

	first := state()
	t.Logf("start: %+v", first)
	if !first.Node.Compatible {
		manage("install_node")
	}
	manage("install")
	manage("install_engine")
	t.Logf("after install: %+v", state())
	t.Logf("doctor: %.6000s", call("rea_doctor", nil))
	t.Logf("after doctor: providers=%v", state().Providers)

	run := func(tool string, args map[string]any) string {
		t.Helper()
		out := call("rea_run", map[string]any{"purpose": tool, "tool": tool, "arguments": args})
		for {
			var reply struct{ StepID, Status string }
			if err := json.Unmarshal([]byte(out), &reply); err != nil {
				t.Fatal(err)
			}
			if reply.Status != "queued" && reply.Status != "running" {
				t.Logf("%s: %.5000s", tool, out)
				if reply.Status != "done" {
					t.Fatalf("%s: %s", tool, reply.Status)
				}
				return out
			}
			out = call("rea_wait", map[string]any{"stepId": reply.StepID})
		}
	}
	run("open_binary", map[string]any{"path": smoke})
	out := run("procedure_pseudo_code", map[string]any{"procedure": "xsec_smoke"})
	if !strings.Contains(out, "0x539") {
		t.Fatalf("the constant is not in the decompiled text")
	}
	t.Log("TRIAL OK")
}
