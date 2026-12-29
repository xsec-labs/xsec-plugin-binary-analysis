package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/config"
)

const (
	DefaultPortableNodeVersion = "24.24.0"
	nodeRuntimeDirName         = "node-runtime"
	nodeCurrentFileName        = "current.json"
	probeTimeout               = 10 * time.Second
	downloadTimeout            = 5 * time.Minute
	runtimeDirPerm             = 0o700
	runtimeFilePerm            = 0o600
)

// NodeStatus reports resolved Node.js and npm readiness.
type NodeStatus struct {
	Available   bool   `json:"available"`
	Compatible  bool   `json:"compatible"`
	Source      string `json:"source"` // "configured" | "managed" | "system" | "missing"
	NodePath    string `json:"nodePath,omitempty"`
	NpmPath     string `json:"npmPath,omitempty"`
	Version     string `json:"version,omitempty"`
	Requirement string `json:"requirement"`
	Error       string `json:"error,omitempty"`
}

type managedNodeRecord struct {
	Version     string `json:"version"`
	NodePath    string `json:"nodePath"`
	NpmPath     string `json:"npmPath"`
	InstalledAt string `json:"installedAt"`
	SHA256      string `json:"sha256"`
}

// DetectNode resolves Node.js in strict order: configured path -> managed portable -> system PATH.
func DetectNode(ctx context.Context, dataDir string, cfg config.Config) NodeStatus {
	if cfg.NodePath != "" {
		return inspectNodeBinary(ctx, cfg.NodePath, cfg.NpmPath, "configured")
	}
	if rec, ok := loadManagedNode(dataDir); ok {
		return inspectNodeBinary(ctx, rec.NodePath, rec.NpmPath, "managed")
	}
	var lastIncompatible *NodeStatus
	for _, candidate := range systemNodeCandidates() {
		if !fileExists(candidate) {
			continue
		}
		status := inspectNodeBinary(ctx, candidate, cfg.NpmPath, "system")
		if status.Compatible {
			return status
		}
		copyStatus := status
		lastIncompatible = &copyStatus
	}
	if lastIncompatible != nil {
		return *lastIncompatible
	}
	return NodeStatus{
		Available:   false,
		Compatible:  false,
		Source:      "missing",
		Requirement: NodeRequirementText(),
		Error:       "未检测到 Node.js，请安装或按需下载便携 Node.js（要求 " + NodeRequirementText() + "）",
	}
}

func inspectNodeBinary(ctx context.Context, nodePath, npmOverride, source string) NodeStatus {
	status := NodeStatus{Source: source, NodePath: nodePath, Requirement: NodeRequirementText()}
	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	out, err := exec.CommandContext(probeCtx, nodePath, "-v").CombinedOutput()
	if err != nil {
		status.Error = fmt.Sprintf("执行 Node (%s) 失败: %v", nodePath, err)
		return status
	}
	verText := strings.TrimSpace(string(out))
	parsed, err := ParseSemVer(verText)
	if err != nil {
		status.Error = fmt.Sprintf("无法解析 Node 版本 %q: %v", verText, err)
		return status
	}
	status.Available = true
	status.Version = parsed.Raw
	status.Compatible = IsCompatibleNodeVersion(parsed)
	status.NpmPath = resolveNpmNearNode(nodePath, npmOverride)
	if !status.Compatible {
		status.Error = fmt.Sprintf("Node %s 不满足 REA 要求 (%s)", parsed.Raw, NodeRequirementText())
	}
	return status
}

func resolveNpmNearNode(nodePath, override string) string {
	if strings.TrimSpace(override) != "" {
		return strings.TrimSpace(override)
	}
	dir := filepath.Dir(nodePath)
	names := []string{"npm"}
	if runtime.GOOS == "windows" {
		names = []string{"npm.cmd", "npm.exe", "npm"}
	}
	for _, name := range names {
		candidate := filepath.Join(dir, name)
		if fileExists(candidate) {
			return candidate
		}
	}
	if found, err := exec.LookPath("npm"); err == nil {
		return found
	}
	return ""
}

func systemNodeCandidates() []string {
	var out []string
	if found, err := exec.LookPath("node"); err == nil {
		out = append(out, found)
	}
	switch runtime.GOOS {
	case "darwin":
		out = append(out, "/opt/homebrew/bin/node", "/usr/local/bin/node")
	case "linux":
		out = append(out, "/usr/local/bin/node", "/usr/bin/node")
	case "windows":
		out = append(out, `C:\Program Files\nodejs\node.exe`)
	}
	return out
}

func managedNodeExecutables(destDir string) (string, string) {
	if runtime.GOOS == "windows" {
		return filepath.Join(destDir, "node.exe"), filepath.Join(destDir, "npm.cmd")
	}
	return filepath.Join(destDir, "bin", "node"), filepath.Join(destDir, "bin", "npm")
}

func loadManagedNode(dataDir string) (managedNodeRecord, bool) {
	raw, err := os.ReadFile(filepath.Join(dataDir, nodeRuntimeDirName, nodeCurrentFileName))
	if err != nil {
		return managedNodeRecord{}, false
	}
	var rec managedNodeRecord
	if err := json.Unmarshal(raw, &rec); err != nil || !fileExists(rec.NodePath) {
		return managedNodeRecord{}, false
	}
	return rec, true
}

func saveManagedNode(dataDir string, rec managedNodeRecord) error {
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(dataDir, nodeRuntimeDirName, nodeCurrentFileName)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), runtimeFilePerm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
