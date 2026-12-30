package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/config"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/envbuilder"
)

const (
	reaPackageName     = "rea-agents"
	reaRuntimeDirName  = "rea-runtime"
	reaVersionsDirName = "versions"
	// DefaultREAVersion installs when the user names no version. The workbench's tool list and
	// the Desktop's approval-free rule were checked against this release, so a newer one is
	// taken only when the user asks for it.
	DefaultREAVersion  = "7.2.0"
	reaStagingDirName  = "staging"
	reaCurrentFileName = "current.json"
	registryTimeout    = 20 * time.Second
	npmInstallTimeout  = 8 * time.Minute
	maxRegistryBytes   = 2 * 1024 * 1024
)

// REAStatus describes the managed rea-agents installation under PLUGIN_DATA.
type REAStatus struct {
	Installed         bool       `json:"installed"`
	ActiveVersion     string     `json:"activeVersion,omitempty"`
	PreviousVersion   string     `json:"previousVersion,omitempty"`
	InstalledVersions []string   `json:"installedVersions"`
	LatestVersion     string     `json:"latestVersion,omitempty"`
	UpdateAvailable   bool       `json:"updateAvailable"`
	EntrypointPath    string     `json:"entrypointPath,omitempty"`
	Integrity         string     `json:"integrity,omitempty"`
	InstalledAt       string     `json:"installedAt,omitempty"`
	Node              NodeStatus `json:"node"`
	Error             string     `json:"error,omitempty"`
}

// ActiveRuntime holds verified paths needed to launch REA.
type ActiveRuntime struct {
	Version    string
	NodePath   string
	ReaScript  string
	PackageDir string
}

type reaCurrentRecord struct {
	ActiveVersion   string `json:"activeVersion"`
	PreviousVersion string `json:"previousVersion,omitempty"`
	Integrity       string `json:"integrity,omitempty"`
	InstalledAt     string `json:"installedAt"`
}

// Manager coordinates Node.js detection and rea-agents version lifecycle inside PLUGIN_DATA.
type Manager struct {
	opMu    sync.Mutex // one install, switch or rollback at a time
	mu      sync.Mutex // guards the current-version record
	dataDir string
}

// NewManager binds a runtime Manager to PLUGIN_DATA.
func NewManager(dataDir string) (*Manager, error) {
	trimmed := strings.TrimSpace(dataDir)
	if trimmed == "" {
		return nil, errors.New("runtime: PLUGIN_DATA is required")
	}
	return &Manager{dataDir: trimmed}, nil
}

// Status reports Node and rea-agents readiness, optionally querying npm for the latest version.
func (m *Manager) Status(ctx context.Context, cfg config.Config, checkLatest bool) (REAStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	node := DetectNode(ctx, m.dataDir, cfg)
	status := REAStatus{InstalledVersions: m.listInstalledVersionsLocked(), Node: node}
	rec, ok, err := m.readCurrentLocked()
	if err != nil {
		return REAStatus{}, err
	}
	if ok {
		entry := m.reaScriptPath(rec.ActiveVersion)
		status.ActiveVersion = rec.ActiveVersion
		status.PreviousVersion = rec.PreviousVersion
		status.Integrity = rec.Integrity
		status.InstalledAt = rec.InstalledAt
		status.EntrypointPath = entry
		status.Installed = fileExists(entry)
		if !status.Installed {
			status.Error = fmt.Sprintf("REA %s 入口文件缺失，请重新安装", rec.ActiveVersion)
		}
	}
	if checkLatest {
		meta, fetchErr := fetchRegistryVersion(ctx, cfg.EffectiveNpmRegistry(), "latest")
		if fetchErr != nil {
			return status, fetchErr
		}
		status.LatestVersion = meta.Version
		status.UpdateAvailable = status.ActiveVersion != "" && status.ActiveVersion != meta.Version
	}
	return status, nil
}

// ResolveActive validates Node and active rea-agents and returns executable paths.
func (m *Manager) ResolveActive(ctx context.Context, cfg config.Config) (ActiveRuntime, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	node := DetectNode(ctx, m.dataDir, cfg)
	if !node.Compatible {
		return ActiveRuntime{}, errors.New(node.Error)
	}
	rec, ok, err := m.readCurrentLocked()
	if err != nil {
		return ActiveRuntime{}, err
	}
	if !ok {
		return ActiveRuntime{}, errors.New("尚未安装 REA 运行时（rea-agents），请先在逆向工作台点击安装 REA")
	}
	pkgDir := m.reaPackageDir(rec.ActiveVersion)
	if err := verifyInstalledREAPackage(pkgDir, rec.ActiveVersion); err != nil {
		return ActiveRuntime{}, err
	}
	return ActiveRuntime{
		Version:    rec.ActiveVersion,
		NodePath:   node.NodePath,
		ReaScript:  m.reaScriptPath(rec.ActiveVersion),
		PackageDir: pkgDir,
	}, nil
}

// InstallOrUpgrade installs the requested rea-agents version (or "latest") into PLUGIN_DATA.
func (m *Manager) InstallOrUpgrade(ctx context.Context, cfg config.Config, requested string) (REAStatus, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	node := DetectNode(ctx, m.dataDir, cfg)
	if !node.Compatible {
		return REAStatus{}, errors.New(node.Error)
	}
	if node.NpmPath == "" {
		return REAStatus{}, errors.New("未找到 npm 可执行文件，请在设置页配置 npm 路径或下载便携 Node.js")
	}
	spec, err := normalizeRequestedSpec(requested)
	if err != nil {
		return REAStatus{}, err
	}
	meta, err := fetchRegistryVersion(ctx, cfg.EffectiveNpmRegistry(), spec)
	if err != nil {
		return REAStatus{}, err
	}
	if err := m.installVersion(ctx, cfg, node, meta); err != nil {
		return REAStatus{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.buildStatusAfterChangeLocked(node, meta.Version)
}

// SwitchVersion activates an already-installed version under PLUGIN_DATA/rea-runtime/versions.
func (m *Manager) SwitchVersion(ctx context.Context, cfg config.Config, version string) (REAStatus, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	exact, err := ValidateExactPackageVersion(version)
	if err != nil {
		return REAStatus{}, err
	}
	if err := verifyInstalledREAPackage(m.reaPackageDir(exact), exact); err != nil {
		return REAStatus{}, err
	}
	if err := m.commitActiveLocked(exact, ""); err != nil {
		return REAStatus{}, err
	}
	return m.buildStatusAfterChangeLocked(DetectNode(ctx, m.dataDir, cfg), "")
}

// Rollback switches back to the previously active rea-agents version.
func (m *Manager) Rollback(ctx context.Context, cfg config.Config) (REAStatus, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok, err := m.readCurrentLocked()
	if err != nil {
		return REAStatus{}, err
	}
	if !ok || rec.PreviousVersion == "" {
		return REAStatus{}, errors.New("没有可回滚的历史 REA 版本")
	}
	if err := verifyInstalledREAPackage(m.reaPackageDir(rec.PreviousVersion), rec.PreviousVersion); err != nil {
		return REAStatus{}, err
	}
	if err := m.commitActiveLocked(rec.PreviousVersion, ""); err != nil {
		return REAStatus{}, err
	}
	return m.buildStatusAfterChangeLocked(DetectNode(ctx, m.dataDir, cfg), "")
}

func (m *Manager) installVersion(ctx context.Context, cfg config.Config, node NodeStatus, meta registryVersionMeta) error {
	targetDir := m.versionDir(meta.Version)
	commit := func() error {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.commitActiveLocked(meta.Version, meta.Dist.Integrity)
	}
	if verifyInstalledREAPackage(m.reaPackageDir(meta.Version), meta.Version) == nil {
		return commit()
	}
	stagingDir := filepath.Join(m.runtimeRoot(), reaStagingDirName, fmt.Sprintf("%s-%d", meta.Version, time.Now().UnixNano()))
	if err := os.MkdirAll(stagingDir, runtimeDirPerm); err != nil {
		return fmt.Errorf("create staging dir: %w", err)
	}
	defer os.RemoveAll(stagingDir)
	env, err := envbuilder.Build(envbuilder.Options{DataDir: m.dataDir, NodeBin: node.NodePath, Config: cfg})
	if err != nil {
		return err
	}
	installCtx, cancel := context.WithTimeout(ctx, npmInstallTimeout)
	defer cancel()
	args := []string{
		"install", "--prefix", stagingDir, "--no-audit", "--no-fund",
		"--ignore-scripts", "--registry=" + cfg.EffectiveNpmRegistry(),
		fmt.Sprintf("%s@%s", reaPackageName, meta.Version),
	}
	cmd := npmCommand(installCtx, node, args)
	cmd.Env = env
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("npm install %s@%s failed: %w (%s)", reaPackageName, meta.Version, err, trimTail(string(output)))
	}
	if err := verifyInstalledREAPackage(filepath.Join(stagingDir, "node_modules", reaPackageName), meta.Version); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(targetDir), runtimeDirPerm); err != nil {
		return err
	}
	_ = os.RemoveAll(targetDir)
	if err := os.Rename(stagingDir, targetDir); err != nil {
		return fmt.Errorf("commit rea-agents@%s: %w", meta.Version, err)
	}
	return commit()
}

func (m *Manager) commitActiveLocked(version, integrity string) error {
	prev, ok, err := m.readCurrentLocked()
	if err != nil {
		return err
	}
	next := reaCurrentRecord{
		ActiveVersion: version,
		Integrity:     integrity,
		InstalledAt:   time.Now().UTC().Format(time.RFC3339),
	}
	if ok && prev.ActiveVersion != "" && prev.ActiveVersion != version {
		next.PreviousVersion = prev.ActiveVersion
	} else if ok {
		next.PreviousVersion = prev.PreviousVersion
	}
	raw, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(m.runtimeRoot(), runtimeDirPerm); err != nil {
		return err
	}
	path := filepath.Join(m.runtimeRoot(), reaCurrentFileName)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), runtimeFilePerm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (m *Manager) buildStatusAfterChangeLocked(node NodeStatus, latest string) (REAStatus, error) {
	rec, ok, err := m.readCurrentLocked()
	if err != nil {
		return REAStatus{}, err
	}
	status := REAStatus{InstalledVersions: m.listInstalledVersionsLocked(), LatestVersion: latest, Node: node}
	if ok {
		status.Installed = true
		status.ActiveVersion = rec.ActiveVersion
		status.PreviousVersion = rec.PreviousVersion
		status.Integrity = rec.Integrity
		status.InstalledAt = rec.InstalledAt
		status.EntrypointPath = m.reaScriptPath(rec.ActiveVersion)
	}
	return status, nil
}

// npmCommand runs npm's own script with Node on Windows, so arguments never pass through cmd.exe.
func npmCommand(ctx context.Context, node NodeStatus, args []string) *exec.Cmd {
	if strings.EqualFold(filepath.Ext(node.NpmPath), ".cmd") {
		cli := filepath.Join(filepath.Dir(node.NpmPath), "node_modules", "npm", "bin", "npm-cli.js")
		if fileExists(cli) {
			return exec.CommandContext(ctx, node.NodePath, append([]string{cli}, args...)...)
		}
	}
	return exec.CommandContext(ctx, node.NpmPath, args...)
}
