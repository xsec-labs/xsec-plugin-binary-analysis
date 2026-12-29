package workbench

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/caller"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/journal"
)

// heldEngine reports one phase, then waits until release is closed or the step is cancelled.
type heldEngine struct {
	release chan struct{}
	calls   atomic.Int32
}

func (e *heldEngine) Call(ctx context.Context, _, _, _ string, _ map[string]any, started func(), progress func(string)) (*mcp.CallToolResult, error) {
	e.calls.Add(1)
	started()
	progress("reading sources")
	select {
	case <-e.release:
		return &mcp.CallToolResult{StructuredContent: map[string]any{
			"evidence_id":       "ev_1",
			"normalized_result": map[string]any{"endpoints": []any{"/login"}},
			"unknowns":          []any{"dynamic imports"},
		}}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (e *heldEngine) List(context.Context, string) ([]*mcp.Tool, error) { return nil, nil }

var (
	alpha = caller.Identity{ProjectID: "p-alpha", AssignmentID: "a-1"}
	bravo = caller.Identity{ProjectID: "p-bravo", AssignmentID: "a-2"}
)

func newService(t *testing.T, dir string) (*Service, *heldEngine) {
	t.Helper()
	engine := &heldEngine{release: make(chan struct{})}
	service := New(journal.New(dir), engine, func() {}, func() time.Duration { return time.Hour })
	t.Cleanup(service.Close)
	return service, engine
}

func TestStepRunsInBackgroundAndIsPrivateToItsAssignment(t *testing.T) {
	service, engine := newService(t, t.TempDir())
	step, err := service.Run(alpha, "找出登录接口", "inspect_artifact", map[string]any{"path": "/work/client.asar"})
	if err != nil {
		t.Fatal(err)
	}
	if step.Finished() || step.Target != "client.asar" {
		t.Fatalf("Run did not return a pending step: %+v", step)
	}
	close(engine.release)
	done, err := service.Wait(context.Background(), alpha, step.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if done.Status != journal.StatusDone || done.EvidenceID != "ev_1" || len(done.Progress) != 1 {
		t.Fatalf("finished step: %+v", done)
	}
	if len(done.Digest.Rows) != 1 || done.Digest.Rows[0].Value != "1 项" || done.Digest.Gaps[0] != "dynamic imports" {
		t.Fatalf("digest: %+v", done.Digest)
	}
	page, err := service.ResultPage(alpha, step.ID, "/normalized_result/endpoints", 0, 10)
	if err != nil || page.Total != 1 {
		t.Fatalf("page = %+v, %v", page, err)
	}

	for name, call := range map[string]func() error{
		"wait":     func() error { _, err := service.Wait(context.Background(), bravo, step.ID, time.Hour); return err },
		"result":   func() error { _, err := service.ResultPage(bravo, step.ID, "", 0, 0); return err },
		"cancel":   func() error { _, err := service.Cancel(bravo, step.ID); return err },
		"conclude": func() error { return service.Conclude(bravo, "x", []int{done.Seq}) },
	} {
		if call() == nil {
			t.Errorf("another project could %s this step", name)
		}
	}
	other, err := service.Investigation(bravo)
	if err != nil || len(other.Steps) != 0 {
		t.Fatalf("another project sees %+v, %v", other.Steps, err)
	}
	if err := service.Conclude(alpha, "签名在 client.asar", []int{done.Seq}); err != nil {
		t.Fatal(err)
	}
}

func TestRefusedToolIsRecordedButNeverRun(t *testing.T) {
	service, engine := newService(t, t.TempDir())
	_, err := service.Run(alpha, "运行它", "capture_process_scenario", map[string]any{"executable": "/bin/sh"})
	if err == nil {
		t.Fatal("an executing tool was accepted")
	}
	investigation, err := service.Investigation(alpha)
	if err != nil {
		t.Fatal(err)
	}
	if len(investigation.Steps) != 1 || investigation.Steps[0].Status != journal.StatusFailed || engine.calls.Load() != 0 {
		t.Fatalf("steps %+v, engine calls %d", investigation.Steps, engine.calls.Load())
	}
}

func TestCancelStopsAStep(t *testing.T) {
	service, _ := newService(t, t.TempDir())
	step, err := service.Run(alpha, "反编译", "inspect_artifact", map[string]any{"path": "/a"})
	if err != nil {
		t.Fatal(err)
	}
	cancelled, err := service.Cancel(alpha, step.ID)
	if err != nil || cancelled.Status != journal.StatusCancelled {
		t.Fatalf("cancel = %+v, %v", cancelled, err)
	}
	service.Close() // returns only once the step's goroutine ended
	after, err := service.Journal.Step(scopeOf(alpha), step.ID)
	if err != nil || after.Status != journal.StatusCancelled {
		t.Fatalf("the late result overwrote the cancellation: %+v, %v", after, err)
	}
}

func TestStepCutOffByARestartReadsAsInterrupted(t *testing.T) {
	dir := t.TempDir()
	first, _ := newService(t, dir)
	step, err := first.Run(alpha, "反编译", "inspect_artifact", map[string]any{"path": "/a"})
	if err != nil {
		t.Fatal(err)
	}
	second, _ := newService(t, dir)
	got, err := second.Journal.Step(scopeOf(alpha), step.ID)
	if err != nil || got.Status != journal.StatusInterrupted || !strings.Contains(got.Error, "没有做完") {
		t.Fatalf("after restart: %+v, %v", got, err)
	}
}
