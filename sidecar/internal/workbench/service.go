// Package workbench carries the Agent's requests to REA and records each one for the panel.
package workbench

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/caller"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/journal"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/policy"
)

const (
	// WaitLimit is how long one call may wait for a step. The Host fails a plugin call after 20s.
	WaitLimit      = 15 * time.Second
	maxPurpose     = 80
	maxConclusion  = 4000
	maxResultBytes = 8 << 20
)

// Engine runs upstream tools. *engine.Pool implements it.
type Engine interface {
	Call(ctx context.Context, actor, token, tool string, arguments map[string]any, started func(), progress func(string)) (*mcp.CallToolResult, error)
	List(ctx context.Context, actor string) ([]*mcp.Tool, error)
}

// Service is the workbench.
type Service struct {
	Journal *journal.Journal
	Engine  Engine
	// Changed tells the panel to read again.
	Changed func()
	// Timeout is how long one step may run.
	Timeout func() time.Duration

	base context.Context
	stop context.CancelFunc

	mu      sync.Mutex
	running map[string]*run
	wait    sync.WaitGroup
}

type run struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// New returns a workbench.
func New(records *journal.Journal, engine Engine, changed func(), timeout func() time.Duration) *Service {
	base, stop := context.WithCancel(context.Background())
	return &Service{Journal: records, Engine: engine, Changed: changed, Timeout: timeout,
		base: base, stop: stop, running: map[string]*run{}}
}

// Close stops every running step and waits for them to be recorded.
func (s *Service) Close() {
	s.stop()
	s.wait.Wait()
}

func scopeOf(who caller.Identity) journal.Scope {
	return journal.Scope{ProjectID: who.ProjectID, AssignmentID: who.AssignmentID}
}

// Investigation is what the panel shows.
func (s *Service) Investigation(who caller.Identity) (journal.Investigation, error) {
	return s.Journal.Read(scopeOf(who))
}

// Run starts one step and returns at once. The step is recorded even when it is refused, so the panel
// shows what the Agent asked for.
func (s *Service) Run(who caller.Identity, purpose, tool string, arguments map[string]any) (journal.Step, error) {
	purpose, tool = strings.TrimSpace(purpose), strings.TrimSpace(tool)
	if purpose == "" || len([]rune(purpose)) > maxPurpose {
		return journal.Step{}, fmt.Errorf("purpose 必填，用一句话写这一步要弄清什么（%d 字以内），它是面板上的步骤标题", maxPurpose)
	}
	if arguments == nil {
		arguments = map[string]any{}
	}
	encoded, err := json.Marshal(arguments)
	if err != nil {
		return journal.Step{}, err
	}
	scope := scopeOf(who)
	now := time.Now().UTC()
	step := journal.Step{
		Actor: who.SubagentID, Purpose: purpose, Tool: tool, Arguments: encoded,
		Target: target(arguments), Status: journal.StatusQueued, RequestedAt: now, StartedAt: now,
	}
	if err := policy.Check(tool, arguments); err != nil {
		// The refusal goes back to the Agent as this call's error.
		step.Status, step.Error, step.DeliveredAt = journal.StatusFailed, err.Error(), &now
		if _, addErr := s.Journal.Add(scope, step); addErr != nil {
			return journal.Step{}, addErr
		}
		s.Changed()
		return journal.Step{}, err
	}
	step, err = s.Journal.Add(scope, step)
	if err != nil {
		return journal.Step{}, err
	}
	ctx, cancel := context.WithTimeout(s.base, s.Timeout())
	current := &run{cancel: cancel, done: make(chan struct{})}
	s.mu.Lock()
	s.running[step.ID] = current
	s.mu.Unlock()
	s.wait.Add(1)
	go func() {
		defer s.wait.Done()
		defer cancel()
		s.execute(ctx, who, step.ID, tool, arguments)
		s.mu.Lock()
		delete(s.running, step.ID)
		s.mu.Unlock()
		close(current.done)
		s.Changed()
	}()
	s.Changed()
	return step, nil
}

func (s *Service) execute(ctx context.Context, who caller.Identity, id, tool string, arguments map[string]any) {
	scope := scopeOf(who)
	start := time.Now()
	var begun sync.Once
	update := func(change func(*journal.Step)) {
		if _, err := s.Journal.Update(scope, id, change); err != nil && !errors.Is(err, journal.ErrNoStep) {
			fmt.Fprintf(os.Stderr, "reverse_workbench.record_failed step=%s error=%v\n", id, err)
		}
	}
	result, err := s.Engine.Call(ctx, who.Actor(), id, tool, arguments,
		func() {
			begun.Do(func() {
				start = time.Now()
				update(func(step *journal.Step) {
					if !step.Finished() {
						step.Status, step.StartedAt = journal.StatusRunning, start.UTC()
					}
				})
				s.Changed()
			})
		},
		func(message string) {
			at := time.Since(start).Milliseconds()
			update(func(step *journal.Step) {
				// REA's last lines can be handled just after its result. A stopped step stays as it is.
				if step.Status != journal.StatusCancelled && step.Status != journal.StatusInterrupted {
					step.Progress = append(step.Progress, journal.Progress{AtMs: at, Message: clip(message)})
				}
			})
			s.Changed()
		})
	duration := time.Since(start).Milliseconds()
	update(func(step *journal.Step) {
		// Cancel records the step itself; a late result does not overwrite that.
		if step.Finished() {
			return
		}
		step.DurationMs = duration
		switch {
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			step.Status, step.Error = journal.StatusFailed, "超过单步时间上限，已停止。可以在插件设置里调大超时时间"
		case s.base.Err() != nil:
			step.Status, step.Error = journal.StatusInterrupted, "逆向工作台关闭，这一步没有做完"
		case err != nil:
			step.Status, step.Error = journal.StatusFailed, err.Error()
		default:
			s.record(scope, step, result)
		}
	})
}

func (s *Service) record(scope journal.Scope, step *journal.Step, result *mcp.CallToolResult) {
	raw, err := payload(result)
	if err == nil && len(raw) > maxResultBytes {
		err = fmt.Errorf("结果有 %d 字节，超过 %d 的上限", len(raw), maxResultBytes)
	}
	if err == nil {
		err = s.Journal.SaveResult(scope, step.ID, raw)
	}
	if err != nil {
		step.Status, step.Error = journal.StatusFailed, "保存结果失败: "+err.Error()
		return
	}
	env := parseEnvelope(raw)
	step.ResultSize, step.EvidenceID = len(raw), env.EvidenceID
	step.Status, step.Digest = journal.StatusDone, digest(step.Tool, env)
	if result.IsError {
		step.Status, step.Digest = journal.StatusFailed, nil
		if env.Error != nil {
			step.Error = clip(env.Error.Code + ": " + env.Error.Message)
			// REA names the providers that could open the file; Ghidra is the one installed here.
			step.NeedsEngine = env.Error.Code == "provider_unavailable" && bytes.Contains(raw, []byte("ghidra"))
		} else {
			step.Error = clip(string(raw))
		}
	}
}

// Wait returns the step once it finishes, or as it is after limit.
func (s *Service) Wait(ctx context.Context, who caller.Identity, id string, limit time.Duration) (journal.Step, error) {
	step, err := s.Journal.Step(scopeOf(who), id)
	if err != nil || step.Finished() {
		return step, err
	}
	s.mu.Lock()
	current := s.running[id]
	s.mu.Unlock()
	if current != nil {
		timer := time.NewTimer(limit)
		defer timer.Stop()
		select {
		case <-current.done:
		case <-timer.C:
		case <-ctx.Done():
			return journal.Step{}, ctx.Err()
		}
	}
	return s.Journal.Step(scopeOf(who), id)
}

// Delivered records that the Agent has the finished step, so the panel can say so.
func (s *Service) Delivered(who caller.Identity, step journal.Step) error {
	if !step.Finished() || step.DeliveredAt != nil {
		return nil
	}
	now := time.Now().UTC()
	if _, err := s.Journal.Update(scopeOf(who), step.ID, func(step *journal.Step) { step.DeliveredAt = &now }); err != nil {
		return err
	}
	s.Changed()
	return nil
}

// Cancel stops a step of this investigation. Cancelling a finished step changes nothing.
func (s *Service) Cancel(who caller.Identity, id string) (journal.Step, error) {
	scope := scopeOf(who)
	step, err := s.Journal.Step(scope, id)
	if err != nil || step.Finished() {
		return step, err
	}
	step, err = s.Journal.Update(scope, id, func(step *journal.Step) {
		if step.Finished() {
			return
		}
		if step.Status == journal.StatusRunning {
			step.DurationMs = time.Since(step.StartedAt).Milliseconds()
		}
		step.Status, step.Error = journal.StatusCancelled, "已停止"
	})
	if err != nil {
		return journal.Step{}, err
	}
	s.mu.Lock()
	current := s.running[id]
	s.mu.Unlock()
	if current != nil {
		current.cancel()
	}
	s.Changed()
	return step, nil
}

// Result returns the stored result of a step.
func (s *Service) Result(who caller.Identity, id string) (json.RawMessage, error) {
	scope := scopeOf(who)
	if _, err := s.Journal.Step(scope, id); err != nil {
		return nil, err
	}
	return s.Journal.Result(scope, id)
}

// ResultPage reads part of a step's result.
func (s *Service) ResultPage(who caller.Identity, id, pointer string, offset, limit int) (Page, error) {
	raw, err := s.Result(who, id)
	if err != nil {
		return Page{}, err
	}
	return page(raw, pointer, offset, limit)
}

// Conclude records what the Agent found and which steps show it.
func (s *Service) Conclude(who caller.Identity, text string, steps []int) error {
	text = strings.TrimSpace(text)
	if text == "" || len([]rune(text)) > maxConclusion {
		return fmt.Errorf("conclusion 必填，%d 字以内", maxConclusion)
	}
	if len(steps) == 0 {
		return errors.New("steps 必填：写出结论依据的步骤序号")
	}
	steps = slices.Compact(slices.Sorted(slices.Values(steps)))
	if err := s.Journal.Conclude(scopeOf(who), text, steps, time.Now().UTC()); err != nil {
		return err
	}
	s.Changed()
	return nil
}

// CatalogTool is one upstream tool the Agent may or may not run.
type CatalogTool struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	InputSchema any    `json:"inputSchema,omitempty"`
}

// Catalog is the answer to a tool search.
type Catalog struct {
	Matched int           `json:"matched"`
	Tools   []CatalogTool `json:"tools"`
	// Blocked names matching tools the workbench does not run.
	Blocked []string `json:"blocked,omitempty"`
}

// Search lists the installed REA's tools whose name or description contains every word of query.
// Input schemas are included once the matches are few enough to fit.
func (s *Service) Search(ctx context.Context, who caller.Identity, query string) (Catalog, error) {
	tools, err := s.Engine.List(ctx, who.Actor())
	if err != nil {
		return Catalog{}, err
	}
	words := strings.Fields(strings.ToLower(query))
	out := Catalog{Tools: []CatalogTool{}}
	for _, tool := range tools {
		text := strings.ToLower(tool.Name + " " + tool.Description)
		if slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(text, w) }) {
			continue
		}
		if !policy.Allowed(tool.Name) {
			out.Blocked = append(out.Blocked, tool.Name)
			continue
		}
		out.Tools = append(out.Tools, CatalogTool{Name: tool.Name, Description: clip(tool.Description), InputSchema: tool.InputSchema})
	}
	out.Matched = len(out.Tools)
	if out.Matched > 8 {
		for i := range out.Tools {
			out.Tools[i].InputSchema = nil
		}
		out.Tools = out.Tools[:min(out.Matched, 60)]
	}
	if len(out.Blocked) > 20 {
		out.Blocked = out.Blocked[:20]
	}
	return out, nil
}

// target is the file a request is about, when its arguments name one.
func target(arguments map[string]any) string {
	for _, key := range []string{"path", "input_path", "left", "apk_path", "capture_path", "mft_path"} {
		if value, ok := arguments[key].(string); ok && strings.TrimSpace(value) != "" {
			return filepath.Base(strings.TrimSpace(value))
		}
	}
	return ""
}

// payload is the JSON a tool result carries.
func payload(result *mcp.CallToolResult) (json.RawMessage, error) {
	if result.StructuredContent != nil {
		return json.Marshal(result.StructuredContent)
	}
	for _, item := range result.Content {
		if text, ok := item.(*mcp.TextContent); ok {
			trimmed := strings.TrimSpace(text.Text)
			if json.Valid([]byte(trimmed)) {
				return json.RawMessage(trimmed), nil
			}
			return json.Marshal(map[string]string{"text": text.Text})
		}
	}
	return json.Marshal(result)
}
