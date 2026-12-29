package reaclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/config"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/envbuilder"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/runtime"
)

const (
	mcpConnectTimeout = 45 * time.Second
	maxStderrTail     = 600
	clientName        = "xsec-reverse-workbench-bridge"
	clientVersion     = "1.0.0"
)

// CLIResult captures stdout/stderr from a direct REA CLI invocation.
type CLIResult struct {
	Version    string
	Stdout     []byte
	Stderr     string
	DurationMS int64
}

// ToolDescriptor summarizes an upstream REA MCP tool from live tools/list.
type ToolDescriptor struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
}

// CallResult wraps a structured upstream REA MCP tools/call result.
type CallResult struct {
	Version string          `json:"reaVersion"`
	Tool    string          `json:"tool"`
	IsError bool            `json:"isError"`
	Result  json.RawMessage `json:"result"`
}

// Supervisor owns child REA CLI invocations and a reusable stdio MCP connection.
type Supervisor struct {
	dataDir string
	runtime *runtime.Manager

	mu          sync.Mutex
	session     *mcp.ClientSession
	sessionCmd  *exec.Cmd
	sessionKey  string
	sessionVer  string
	stderrBuf   *bytes.Buffer
}

// NewSupervisor creates a Supervisor bound to PLUGIN_DATA and the runtime Manager.
func NewSupervisor(dataDir string, mgr *runtime.Manager) *Supervisor {
	return &Supervisor{dataDir: dataDir, runtime: mgr}
}

// Close terminates any active child REA MCP process tree.
func (s *Supervisor) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closeSessionLocked()
}

// Reset tears down the active child REA MCP session so the next call picks up new config or version.
func (s *Supervisor) Reset() error {
	return s.Close()
}

// RunCLI executes one non-interactive REA CLI command and returns its stdout bytes.
func (s *Supervisor) RunCLI(ctx context.Context, cfg config.Config, args []string) (CLIResult, error) {
	active, err := s.runtime.ResolveActive(ctx, cfg)
	if err != nil {
		return CLIResult{}, err
	}
	env, err := envbuilder.Build(envbuilder.Options{
		DataDir: s.dataDir,
		NodeBin: active.NodePath,
		Config:  cfg,
	})
	if err != nil {
		return CLIResult{}, err
	}
	timeout := time.Duration(cfg.EffectiveTimeout()) * time.Second
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	fullArgs := append([]string{active.ReaScript}, args...)
	cmd := exec.Command(active.NodePath, fullArgs...)
	cmd.Dir = s.dataDir
	cmd.Env = env
	configureProcessGroup(cmd)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	started := time.Now()
	if err := cmd.Start(); err != nil {
		return CLIResult{}, fmt.Errorf("start rea CLI: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case waitErr := <-done:
		res := CLIResult{
			Version:    active.Version,
			Stdout:     bytes.TrimSpace(stdout.Bytes()),
			Stderr:     trimStderr(stderr.String()),
			DurationMS: time.Since(started).Milliseconds(),
		}
		if waitErr != nil {
			detail := res.Stderr
			if detail == "" {
				detail = extractCLIJSONError(res.Stdout)
			}
			return res, fmt.Errorf("rea %s exited with error: %w (%s)", firstArg(args), waitErr, detail)
		}
		return res, nil
	case <-runCtx.Done():
		killProcessTree(cmd)
		<-done
		return CLIResult{}, fmt.Errorf("rea %s cancelled or timed out: %w", firstArg(args), runCtx.Err())
	}
}

// ListMCPTools queries live tools/list from the active rea-agents MCP server.
func (s *Supervisor) ListMCPTools(ctx context.Context, cfg config.Config, filter string) (string, []ToolDescriptor, error) {
	session, version, err := s.ensureSession(ctx, cfg)
	if err != nil {
		return "", nil, err
	}
	callCtx, cancel := context.WithTimeout(ctx, time.Duration(cfg.EffectiveTimeout())*time.Second)
	defer cancel()
	res, err := session.ListTools(callCtx, &mcp.ListToolsParams{})
	if err != nil {
		_ = s.Reset()
		return "", nil, fmt.Errorf("upstream rea mcp tools/list failed: %w", err)
	}
	needle := strings.ToLower(strings.TrimSpace(filter))
	tools := make([]ToolDescriptor, 0, len(res.Tools))
	for _, t := range res.Tools {
		if needle != "" && !matchesToolFilter(t.Name, t.Description, needle) {
			continue
		}
		schema, _ := json.Marshal(t.InputSchema)
		tools = append(tools, ToolDescriptor{
			Name:        t.Name,
			Description: t.Description,
			InputSchema: schema,
		})
	}
	return version, tools, nil
}

// CallMCPTool forwards one tools/call invocation to the active rea-agents MCP server.
func (s *Supervisor) CallMCPTool(ctx context.Context, cfg config.Config, tool string, args map[string]any) (CallResult, error) {
	trimmed := strings.TrimSpace(tool)
	if trimmed == "" {
		return CallResult{}, errors.New("tool name is required")
	}
	session, version, err := s.ensureSession(ctx, cfg)
	if err != nil {
		return CallResult{}, err
	}
	callCtx, cancel := context.WithTimeout(ctx, time.Duration(cfg.EffectiveTimeout())*time.Second)
	defer cancel()
	res, err := session.CallTool(callCtx, &mcp.CallToolParams{Name: trimmed, Arguments: args})
	if err != nil {
		_ = s.Reset()
		return CallResult{}, fmt.Errorf("upstream rea mcp tool %q failed: %w", trimmed, err)
	}
	payload, err := extractMCPPayload(res)
	if err != nil {
		return CallResult{}, err
	}
	return CallResult{Version: version, Tool: trimmed, IsError: res.IsError, Result: payload}, nil
}

func (s *Supervisor) ensureSession(ctx context.Context, cfg config.Config) (*mcp.ClientSession, string, error) {
	active, err := s.runtime.ResolveActive(ctx, cfg)
	if err != nil {
		return nil, "", err
	}
	key := sessionSignature(active, cfg)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.session != nil && s.sessionKey == key {
		return s.session, s.sessionVer, nil
	}
	_ = s.closeSessionLocked()
	env, err := envbuilder.Build(envbuilder.Options{DataDir: s.dataDir, NodeBin: active.NodePath, Config: cfg})
	if err != nil {
		return nil, "", err
	}
	cmd := exec.Command(active.NodePath, active.ReaScript, "mcp")
	cmd.Dir = s.dataDir
	cmd.Env = env
	configureProcessGroup(cmd)
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf
	client := mcp.NewClient(&mcp.Implementation{Name: clientName, Version: clientVersion}, nil)
	connCtx, cancel := context.WithTimeout(ctx, mcpConnectTimeout)
	defer cancel()
	session, err := client.Connect(connCtx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		killProcessTree(cmd)
		return nil, "", fmt.Errorf("connect upstream rea mcp (%s): %w (%s)", active.Version, err, trimStderr(stderrBuf.String()))
	}
	fmt.Fprintf(os.Stderr, "rea_bridge.mcp_connected version=%s\n", active.Version)
	s.session = session
	s.sessionCmd = cmd
	s.sessionKey = key
	s.sessionVer = active.Version
	s.stderrBuf = &stderrBuf
	return session, active.Version, nil
}

func (s *Supervisor) closeSessionLocked() error {
	if s.session == nil {
		return nil
	}
	killProcessTree(s.sessionCmd)
	err := s.session.Close()
	s.session = nil
	s.sessionCmd = nil
	s.sessionKey = ""
	s.sessionVer = ""
	s.stderrBuf = nil
	return err
}

func sessionSignature(active runtime.ActiveRuntime, cfg config.Config) string {
	raw, _ := json.Marshal(struct {
		Active runtime.ActiveRuntime
		Config config.Config
	}{Active: active, Config: cfg})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
