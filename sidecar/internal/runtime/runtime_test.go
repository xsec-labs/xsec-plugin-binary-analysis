package runtime_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"testing"

	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/config"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/runtime"
)

func TestNodeSemVerCompatibility(t *testing.T) {
	cases := []struct {
		raw  string
		want bool
	}{
		{"v22.23.3", false},
		{"v22.23.4", true},
		{"v22.24.0", true},
		{"v23.11.0", false},
		{"v24.22.0", false},
		{"v24.22.1", true},
		{"v24.24.0", true},
		{"v25.1.0", false},
		{"v26.12.0", false},
		{"v26.12.1", true},
		{"v26.15.1", true},
		{"v27.0.0", true},
	}
	for _, tc := range cases {
		parsed, err := runtime.ParseSemVer(tc.raw)
		if err != nil {
			t.Fatalf("ParseSemVer(%q) failed: %v", tc.raw, err)
		}
		if got := runtime.IsCompatibleNodeVersion(parsed); got != tc.want {
			t.Errorf("IsCompatibleNodeVersion(%s) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestInstallPortableNodeVerifiesSHA256OverLoopback(t *testing.T) {
	hostNode, err := exec.LookPath("node")
	if err != nil {
		t.Fatalf("real host node is required for test: %v", err)
	}
	archiveName, archiveBytes := buildHostNodeArchive(t, "24.24.0", hostNode)
	sum := sha256.Sum256(archiveBytes)
	expectedHex := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v24.24.0/SHASUMS256.txt":
			fmt.Fprintf(w, "%s  %s\n", expectedHex, archiveName)
		case "/v24.24.0/" + archiveName:
			_, _ = w.Write(archiveBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dataDir := t.TempDir()
	cfg := config.Config{NodeDistBaseURL: srv.URL}
	status, err := runtime.InstallPortableNode(context.Background(), dataDir, cfg, "24.24.0")
	if err != nil {
		t.Fatalf("InstallPortableNode failed: %v", err)
	}
	if !status.Compatible || status.Source != "managed" {
		t.Fatalf("unexpected managed node status: %+v", status)
	}
	detected := runtime.DetectNode(context.Background(), dataDir, config.Config{})
	if detected.Source != "managed" || !detected.Compatible {
		t.Fatalf("DetectNode did not pick installed managed node: %+v", detected)
	}
}

func TestInstallPortableNodeFailsOnChecksumMismatch(t *testing.T) {
	archiveName := expectedArchiveName("24.24.0")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v24.24.0/SHASUMS256.txt":
			fmt.Fprintf(w, "%s  %s\n", "0000000000000000000000000000000000000000000000000000000000000000", archiveName)
		case "/v24.24.0/" + archiveName:
			_, _ = w.Write([]byte("corrupted"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	_, err := runtime.InstallPortableNode(context.Background(), t.TempDir(), config.Config{NodeDistBaseURL: srv.URL}, "24.24.0")
	if err == nil {
		t.Fatal("expected SHA-256 mismatch error, got nil")
	}
}

func TestManagerSwitchAndRollbackRealFilesystem(t *testing.T) {
	dataDir := t.TempDir()
	seedInstalledVersion(t, dataDir, "7.0.0")
	seedInstalledVersion(t, dataDir, "7.1.0")
	mgr, err := runtime.NewManager(dataDir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	s1, err := mgr.SwitchVersion(context.Background(), config.Config{}, "7.0.0")
	if err != nil || s1.ActiveVersion != "7.0.0" {
		t.Fatalf("SwitchVersion 7.0.0 failed: %+v err=%v", s1, err)
	}
	s2, err := mgr.SwitchVersion(context.Background(), config.Config{}, "7.1.0")
	if err != nil || s2.ActiveVersion != "7.1.0" || s2.PreviousVersion != "7.0.0" {
		t.Fatalf("SwitchVersion 7.1.0 failed: %+v err=%v", s2, err)
	}
	s3, err := mgr.Rollback(context.Background(), config.Config{})
	if err != nil || s3.ActiveVersion != "7.0.0" {
		t.Fatalf("Rollback failed: %+v err=%v", s3, err)
	}
}

func expectedArchiveName(ver string) string {
	if goruntime.GOOS == "windows" {
		return fmt.Sprintf("node-v%s-win-x64.zip", ver)
	}
	return fmt.Sprintf("node-v%s-%s-%s.tar.gz", ver, mapGOOS(), mapGOARCH())
}

func buildHostNodeArchive(t *testing.T, ver, realNode string) (string, []byte) {
	t.Helper()
	name := expectedArchiveName(ver)
	if goruntime.GOOS == "windows" {
		return name, buildWindowsZip(t, ver, realNode)
	}
	return name, buildUnixTarGz(t, ver, realNode)
}

func buildWindowsZip(t *testing.T, ver, realNode string) []byte {
	t.Helper()
	nodeBytes, err := os.ReadFile(realNode)
	if err != nil {
		t.Fatalf("read host node.exe: %v", err)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	top := fmt.Sprintf("node-v%s-win-x64", ver)
	w, err := zw.Create(top + "/node.exe")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(nodeBytes); err != nil {
		t.Fatal(err)
	}
	nw, err := zw.Create(top + "/npm.cmd")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = nw.Write([]byte("@echo off\r\necho 11.0.0\r\n"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func buildUnixTarGz(t *testing.T, ver, realNode string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	wrapper := fmt.Sprintf("#!/bin/sh\nexec %q \"$@\"\n", realNode)
	top := fmt.Sprintf("node-v%s-%s-%s", ver, mapGOOS(), mapGOARCH())
	for _, entry := range []struct {
		name string
		body string
	}{
		{top + "/bin/node", wrapper},
		{top + "/bin/npm", "#!/bin/sh\necho 11.0.0\n"},
	} {
		hdr := &tar.Header{Name: entry.name, Mode: 0o755, Size: int64(len(entry.body))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(entry.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func mapGOOS() string {
	if goruntime.GOOS == "darwin" {
		return "darwin"
	}
	return goruntime.GOOS
}

func mapGOARCH() string {
	if goruntime.GOARCH == "amd64" {
		return "x64"
	}
	return goruntime.GOARCH
}

func seedInstalledVersion(t *testing.T, dataDir, ver string) {
	t.Helper()
	pkgDir := filepath.Join(dataDir, "rea-runtime", "versions", ver, "node_modules", "rea-agents")
	if err := os.MkdirAll(filepath.Join(pkgDir, "scripts"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(pkgDir, "dist", "mcp"), 0o700); err != nil {
		t.Fatal(err)
	}
	pkgJSON := fmt.Sprintf(`{"name":"rea-agents","version":%q}`, ver)
	if err := os.WriteFile(filepath.Join(pkgDir, "package.json"), []byte(pkgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "scripts", "rea.mjs"), []byte("console.log('{}');\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "dist", "mcp", "main.js"), []byte("export {};\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}
