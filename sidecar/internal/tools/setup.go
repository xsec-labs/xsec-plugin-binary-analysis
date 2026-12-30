package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/config"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/ghidra"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/runtime"
)

const (
	// setupCallLimit keeps one settings call under the Host's 20s limit.
	setupCallLimit = 18 * time.Second
	installLimit   = 10 * time.Minute
	doctorFile     = "doctor.json"
)

// Job is the install or version change running now, or how the last one ended.
type Job struct {
	Action  string `json:"action,omitempty"`
	Running bool   `json:"running"`
	Error   string `json:"error,omitempty"`
}

// Readiness is what the panel needs to say whether the Agent can analyse.
type Readiness struct {
	Node       runtime.NodeStatus `json:"node"`
	Installed  bool               `json:"installed"`
	REAVersion string             `json:"reaVersion,omitempty"`
	REAError   string             `json:"reaError,omitempty"`
	Job        Job                `json:"job"`
	// Providers is nil until rea doctor has run.
	Providers []string `json:"providers"`
	// Engine is the plugin's own Ghidra install.
	Engine ghidra.Status `json:"engine"`
}

// CLI runs one REA command.
type CLI interface {
	CLI(ctx context.Context, args ...string) (stdout []byte, version string, err error)
}

// Setup installs and checks the toolchain. Installs run in the background: they take longer than the
// Host lets a call run.
type Setup struct {
	DataDir string
	Config  *config.Store
	Runtime *runtime.Manager
	REA     CLI
	Engine  *ghidra.Installer
	Changed func()

	mu   sync.Mutex
	job  Job
	wait sync.WaitGroup
}

// Job returns the current or last job.
func (s *Setup) Job() Job {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.job
}

// Readiness reads the current state without changing anything.
func (s *Setup) Readiness(ctx context.Context) (Readiness, error) {
	cfg, err := s.Config.Load()
	if err != nil {
		return Readiness{}, err
	}
	status, err := s.Runtime.Status(ctx, cfg, false)
	if err != nil {
		return Readiness{}, err
	}
	out := Readiness{Node: status.Node, Installed: status.Installed, REAVersion: status.ActiveVersion, REAError: status.Error, Job: s.Job(), Engine: s.Engine.Status()}
	if raw, err := os.ReadFile(filepath.Join(s.DataDir, doctorFile)); err == nil {
		if providers, err := decompilers(raw); err == nil {
			out.Providers = providers
		}
	}
	return out, nil
}

// decompilers lists the engines a rea doctor report says can decompile a native program.
func decompilers(report []byte) ([]string, error) {
	var parsed struct {
		Providers []struct {
			ID        string `json:"id"`
			Available bool   `json:"available"`
		} `json:"providerInspections"`
		Checks []struct {
			Name string `json:"name"`
			OK   bool   `json:"ok"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(report, &parsed); err != nil {
		return nil, err
	}
	out := []string{}
	for _, provider := range parsed.Providers {
		// jadx reads Android packages, not native programs.
		if provider.Available && provider.ID != "jadx" {
			out = append(out, provider.ID)
		}
	}
	// REA reports Hopper among the checks only.
	for _, check := range parsed.Checks {
		if check.OK && check.Name == "hopper" {
			out = append(out, check.Name)
		}
	}
	return out, nil
}

// SaveConfig saves the settings and forgets a report made with other ones.
func (s *Setup) SaveConfig(cfg config.Config) (config.Config, error) {
	before, loadErr := s.Config.Load()
	saved, err := s.Config.Save(cfg)
	if err == nil && (loadErr != nil || before != saved) {
		_ = os.Remove(filepath.Join(s.DataDir, doctorFile))
	}
	return saved, err
}

// Start begins one install or version change.
func (s *Setup) Start(action, version string) (Job, error) {
	switch action {
	// The engine keeps its own progress and lock, and does not queue behind a REA install.
	case "install_engine":
		return s.Job(), s.Engine.Start()
	case "cancel_engine":
		return s.Job(), s.Engine.Cancel()
	case "install", "upgrade", "switch", "rollback", "install_node":
	default:
		return Job{}, fmt.Errorf("unsupported action %q: expected install, upgrade, switch, rollback, or install_node", action)
	}
	cfg, err := s.Config.Load()
	if err != nil {
		return Job{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.job.Running {
		return s.job, errors.New("上一个安装任务还在进行")
	}
	s.job = Job{Action: action, Running: true}
	s.wait.Add(1)
	go func() {
		defer s.wait.Done()
		ctx, cancel := context.WithTimeout(context.Background(), installLimit)
		defer cancel()
		err := s.apply(ctx, cfg, action, version)
		if err == nil && action != "install_node" {
			// A report from before the change no longer describes this REA.
			_ = os.Remove(filepath.Join(s.DataDir, doctorFile))
		}
		s.mu.Lock()
		s.job.Running = false
		if err != nil {
			s.job.Error = err.Error()
		}
		s.mu.Unlock()
		s.Changed()
	}()
	return s.job, nil
}

func (s *Setup) apply(ctx context.Context, cfg config.Config, action, version string) error {
	var err error
	switch action {
	case "install_node":
		_, err = runtime.InstallPortableNode(ctx, s.DataDir, cfg, version)
	case "switch":
		_, err = s.Runtime.SwitchVersion(ctx, cfg, version)
	case "rollback":
		_, err = s.Runtime.Rollback(ctx, cfg)
	default:
		if version == "" {
			version = cfg.PinnedREAVersion
		}
		_, err = s.Runtime.InstallOrUpgrade(ctx, cfg, version)
	}
	return err
}

// EngineInstalled checks the new engine, so the panel shows it without being asked.
func (s *Setup) EngineInstalled(ctx context.Context) {
	// The last report predates the engine.
	_ = os.Remove(filepath.Join(s.DataDir, doctorFile))
	ctx, cancel := context.WithTimeout(ctx, setupCallLimit)
	defer cancel()
	// Without REA there is nothing to ask yet; the panel says to install it.
	_, _ = s.Doctor(ctx)
}

// Doctor runs rea doctor and keeps its report.
func (s *Setup) Doctor(ctx context.Context) ([]byte, error) {
	stdout, _, err := s.REA.CLI(ctx, "doctor", "--json")
	// rea doctor exits non-zero when an optional check is unhealthy, and still writes the report.
	if !json.Valid(stdout) {
		if err == nil {
			err = errors.New("rea doctor returned no JSON report")
		}
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(s.DataDir, doctorFile), stdout, 0o600); err != nil {
		return nil, err
	}
	s.Changed()
	return stdout, nil
}
