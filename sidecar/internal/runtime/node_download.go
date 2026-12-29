package runtime

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/config"
)

const checksumFetchTimeout = 30 * time.Second

// InstallPortableNode downloads an official Node.js archive with SHA-256 verification into PLUGIN_DATA.
func InstallPortableNode(ctx context.Context, dataDir string, cfg config.Config, version string) (NodeStatus, error) {
	ver := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(version), "v"))
	if ver == "" {
		ver = DefaultPortableNodeVersion
	}
	parsed, err := ParseSemVer(ver)
	if err != nil || !IsCompatibleNodeVersion(parsed) {
		return NodeStatus{}, fmt.Errorf("node version %q does not satisfy REA requirement %s", ver, NodeRequirementText())
	}
	archiveName, isZip, err := nodeArchiveForHost(ver)
	if err != nil {
		return NodeStatus{}, err
	}
	baseURL := cfg.EffectiveNodeDistBaseURL()
	expectedHash, err := fetchNodeExpectedSHA256(ctx, baseURL, ver, archiveName)
	if err != nil {
		return NodeStatus{}, err
	}
	rootDir := filepath.Join(dataDir, nodeRuntimeDirName)
	if err := os.MkdirAll(rootDir, runtimeDirPerm); err != nil {
		return NodeStatus{}, fmt.Errorf("create node runtime dir: %w", err)
	}
	archivePath, err := downloadToTemp(ctx, rootDir, fmt.Sprintf("%s/v%s/%s", baseURL, ver, archiveName))
	if err != nil {
		return NodeStatus{}, err
	}
	defer os.Remove(archivePath)
	if err := VerifyFileSHA256(archivePath, expectedHash); err != nil {
		return NodeStatus{}, err
	}
	destDir := filepath.Join(rootDir, "v"+ver)
	if err := unpackNodeArchive(archivePath, destDir, isZip); err != nil {
		return NodeStatus{}, err
	}
	nodeBin, npmBin := managedNodeExecutables(destDir)
	status := inspectNodeBinary(ctx, nodeBin, npmBin, "managed")
	if !status.Compatible {
		return status, fmt.Errorf("installed portable Node is incompatible: %s", status.Error)
	}
	rec := managedNodeRecord{
		Version:     ver,
		NodePath:    nodeBin,
		NpmPath:     npmBin,
		InstalledAt: time.Now().UTC().Format(time.RFC3339),
		SHA256:      expectedHash,
	}
	if err := saveManagedNode(dataDir, rec); err != nil {
		return NodeStatus{}, err
	}
	return status, nil
}

func nodeArchiveForHost(ver string) (string, bool, error) {
	switch {
	case runtime.GOOS == "darwin" && runtime.GOARCH == "arm64":
		return fmt.Sprintf("node-v%s-darwin-arm64.tar.gz", ver), false, nil
	case runtime.GOOS == "darwin" && runtime.GOARCH == "amd64":
		return fmt.Sprintf("node-v%s-darwin-x64.tar.gz", ver), false, nil
	case runtime.GOOS == "linux" && runtime.GOARCH == "amd64":
		return fmt.Sprintf("node-v%s-linux-x64.tar.gz", ver), false, nil
	case runtime.GOOS == "windows" && runtime.GOARCH == "amd64":
		return fmt.Sprintf("node-v%s-win-x64.zip", ver), true, nil
	default:
		return "", false, fmt.Errorf("unsupported platform for portable Node: %s/%s", runtime.GOOS, runtime.GOARCH)
	}
}

func fetchNodeExpectedSHA256(ctx context.Context, baseURL, ver, archiveName string) (string, error) {
	url := fmt.Sprintf("%s/v%s/SHASUMS256.txt", baseURL, ver)
	reqCtx, cancel := context.WithTimeout(ctx, checksumFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch SHASUMS256.txt: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("fetch SHASUMS256.txt: HTTP %d", resp.StatusCode)
	}
	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 2 && fields[1] == archiveName {
			return fields[0], nil
		}
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("checksum for %s not found in SHASUMS256.txt", archiveName)
}

func downloadToTemp(ctx context.Context, dir, rawURL string) (string, error) {
	dlCtx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(dlCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("download %s: %w", rawURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s: HTTP %d", rawURL, resp.StatusCode)
	}
	tmp, err := os.CreateTemp(dir, "node-dl-*")
	if err != nil {
		return "", err
	}
	_, copyErr := io.Copy(tmp, resp.Body)
	closeErr := tmp.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(tmp.Name())
		return "", errors.Join(copyErr, closeErr)
	}
	return tmp.Name(), nil
}

func unpackNodeArchive(archivePath, destDir string, isZip bool) error {
	staging := destDir + ".staging"
	_ = os.RemoveAll(staging)
	if err := os.MkdirAll(staging, runtimeDirPerm); err != nil {
		return err
	}
	var err error
	if isZip {
		err = ExtractZip(archivePath, staging)
	} else {
		err = ExtractTarGz(archivePath, staging)
	}
	if err != nil {
		_ = os.RemoveAll(staging)
		return err
	}
	_ = os.RemoveAll(destDir)
	return os.Rename(staging, destDir)
}
