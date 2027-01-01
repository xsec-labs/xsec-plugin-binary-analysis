package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/config"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/envbuilder"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/ghidra"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/runtime"
)

const (
	connectTimeout = 45 * time.Second
	maxStderrTail  = 600
)

// Managed starts the REA version installed under PLUGIN_DATA with the saved toolchain settings.
type Managed struct {
	DataDir string
	Runtime *runtime.Manager
	Config  *config.Store
	// Engine is the Ghidra and JDK the plugin installed, used where the settings name none.
	Engine *ghidra.Installer
}

func (m Managed) resolve(ctx context.Context) (runtime.ActiveRuntime, config.Config, error) {
	cfg, err := m.Config.Load()
	if err != nil {
		return runtime.ActiveRuntime{}, cfg, err
	}
	if m.Engine != nil {
		cfg.GhidraInstallDir, cfg.JavaHome = m.Engine.Defaults(cfg.GhidraInstallDir, cfg.JavaHome)
	}
	active, err := m.Runtime.ResolveActive(ctx, cfg)
	return active, cfg, err
}

// Signature implements Launcher: a new REA version or changed settings start a new process.
func (m Managed) Signature(ctx context.Context) (string, error) {
	active, cfg, err := m.resolve(ctx)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal([]any{active, cfg})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// analysisEnv gives Ghidra as long as a step may run. REA stops the first import and analysis after
// 330 s by default, which a binary of a few tens of MB exceeds, whatever the step timeout says.
func analysisEnv(cfg config.Config) map[string]string {
	timeout := time.Duration(cfg.EffectiveTimeout()) * time.Second
	return map[string]string{"REA_GHIDRA_STARTUP_TIMEOUT_MS": strconv.FormatInt(timeout.Milliseconds(), 10)}
}

// Connect implements Launcher.
func (m Managed) Connect(ctx context.Context, options *mcp.ClientOptions) (*mcp.ClientSession, func(), error) {
	active, cfg, err := m.resolve(ctx)
	if err != nil {
		return nil, nil, err
	}
	env, err := envbuilder.Build(envbuilder.Options{DataDir: m.DataDir, NodeBin: active.NodePath, Config: cfg,
		Extra: analysisEnv(cfg)})
	if err != nil {
		return nil, nil, err
	}
	cmd := exec.Command(active.NodePath, active.ReaScript, "mcp")
	cmd.Dir = m.DataDir
	cmd.Env = env
	configureProcessGroup(cmd)
	stderr := &tail{}
	cmd.Stderr = stderr
	client := mcp.NewClient(&mcp.Implementation{Name: "xsec-reverse-workbench", Version: "1.0.2"}, options)
	connectCtx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	session, err := client.Connect(connectCtx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		killProcessTree(cmd)
		return nil, nil, fmt.Errorf("连接 REA %s: %w (%s)", active.Version, err, stderr.String())
	}
	return session, func() {
		killProcessTree(cmd)
		_ = session.Close()
	}, nil
}

// tail keeps the end of what a long running process writes.
type tail struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf.Write(p)
	if extra := t.buf.Len() - maxStderrTail; extra > 0 {
		t.buf.Next(extra)
	}
	return len(p), nil
}

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.TrimSpace(t.buf.String())
}

// CLI runs one REA command and returns its standard output, which rea doctor writes even when it
// exits non-zero.
func (m Managed) CLI(ctx context.Context, args ...string) ([]byte, string, error) {
	active, cfg, err := m.resolve(ctx)
	if err != nil {
		return nil, "", err
	}
	env, err := envbuilder.Build(envbuilder.Options{DataDir: m.DataDir, NodeBin: active.NodePath, Config: cfg})
	if err != nil {
		return nil, "", err
	}
	cmd := exec.Command(active.NodePath, append([]string{active.ReaScript}, args...)...)
	cmd.Dir = m.DataDir
	cmd.Env = env
	configureProcessGroup(cmd)
	var stdout bytes.Buffer
	stderr := &tail{}
	cmd.Stdout, cmd.Stderr = &stdout, stderr
	if err := cmd.Start(); err != nil {
		return nil, active.Version, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err = <-done:
		if err != nil {
			err = fmt.Errorf("rea: %w (%s)", err, stderr.String())
		}
		return bytes.TrimSpace(stdout.Bytes()), active.Version, err
	case <-ctx.Done():
		killProcessTree(cmd)
		<-done
		return nil, active.Version, ctx.Err()
	}
}
