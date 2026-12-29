package ghidra

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func zipOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for name, body := range files {
		header := &zip.FileHeader{Name: name, Method: zip.Store}
		header.SetMode(0o755)
		f, err := w.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.Write([]byte(body))
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func tarGzOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	w := tar.NewWriter(gz)
	for name, body := range files {
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(body))
	}
	if err := errors.Join(w.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// origin serves the three archives. stall holds the response of one of them after half of it.
type origin struct {
	files  map[string][]byte
	server *httptest.Server

	mu     sync.Mutex
	ranges []string
	stall  string
	// held is closed once the stalled half has been sent.
	held chan struct{}
}

func newOrigin(t *testing.T) *origin {
	o := &origin{held: make(chan struct{}), files: map[string][]byte{
		"ghidra.zip":  zipOf(t, map[string]string{"ghidra_x/support/analyzeHeadless": "run", "ghidra_x/README": strings.Repeat("g", 4096)}),
		"jdk.tar.gz":  tarGzOf(t, map[string]string{"jdk-x/Contents/Home/bin/java": "java"}),
		"natives.zip": zipOf(t, map[string]string{"natives/Ghidra/Features/Decompiler/build/os/mac_arm_64/decompile": "native"}),
	}}
	o.server = httptest.NewServer(http.HandlerFunc(o.serve))
	t.Cleanup(o.server.Close)
	return o
}

func (o *origin) serve(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/")
	o.mu.Lock()
	o.ranges = append(o.ranges, name+" "+r.Header.Get("Range"))
	stall := o.stall == name
	o.mu.Unlock()
	if stall {
		body := o.files[name]
		_, _ = w.Write(body[:len(body)/2])
		w.(http.Flusher).Flush()
		close(o.held)
		<-r.Context().Done()
		return
	}
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(o.files[name]))
}

func (o *origin) asset(name string) Asset {
	sum := sha256.Sum256(o.files[name])
	return Asset{URL: o.server.URL + "/" + name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(o.files[name]))}
}

func (o *origin) plan() Plan {
	jdk, natives := o.asset("jdk.tar.gz"), o.asset("natives.zip")
	jdk.Home = "Contents/Home"
	return Plan{GhidraVersion: "1.0", Ghidra: o.asset("ghidra.zip"), JDKVersion: "2", JDK: jdk, Natives: &natives}
}

func installer(dir string, plan Plan) *Installer {
	return &Installer{DataDir: dir, Plan: func() (Plan, error) { return plan, nil }}
}

func finish(t *testing.T, i *Installer) Status {
	t.Helper()
	if err := i.Start(); err != nil {
		t.Fatal(err)
	}
	i.wait.Wait()
	return i.Status()
}

func TestInstallUnpacksGhidraTheJDKAndTheNatives(t *testing.T) {
	o := newOrigin(t)
	i := installer(t.TempDir(), o.plan())
	var checked int
	i.Installed = func(context.Context) { checked++ }

	status := finish(t, i)
	if !status.Installed || status.Running || status.Error != "" || checked != 1 {
		t.Fatalf("status %+v, checked %d", status, checked)
	}
	current, ok := i.Current()
	if !ok {
		t.Fatal("no installation recorded")
	}
	for _, file := range []string{
		filepath.Join(current.GhidraDir, "support", "analyzeHeadless"),
		filepath.Join(current.GhidraDir, "Ghidra", "Features", "Decompiler", "build", "os", "mac_arm_64", "decompile"),
		filepath.Join(current.JavaHome, "bin", "java"),
	} {
		if _, err := os.Stat(file); err != nil {
			t.Error(err)
		}
	}
	if _, err := os.Stat(i.dir("downloads")); !os.IsNotExist(err) {
		t.Errorf("downloads were kept: %v", err)
	}
	// The user's own paths win over the installed ones.
	if ghidraDir, javaHome := i.Defaults("/mine", ""); ghidraDir != "/mine" || javaHome != current.JavaHome {
		t.Errorf("defaults %q %q", ghidraDir, javaHome)
	}
}

func TestInstallResumesAPartialDownload(t *testing.T) {
	o := newOrigin(t)
	i := installer(t.TempDir(), o.plan())
	part := i.dir("downloads", "ghidra.zip.part")
	if err := os.MkdirAll(filepath.Dir(part), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(part, o.files["ghidra.zip"][:100], 0o600); err != nil {
		t.Fatal(err)
	}

	if status := finish(t, i); !status.Installed {
		t.Fatalf("status %+v", status)
	}
	if o.ranges[0] != "ghidra.zip bytes=100-" {
		t.Fatalf("requests %q", o.ranges)
	}
}

func TestInstallRefusesAFileThatIsNotThePinnedOne(t *testing.T) {
	o := newOrigin(t)
	plan := o.plan()
	plan.JDK.SHA256 = strings.Repeat("0", 64)
	i := installer(t.TempDir(), plan)

	status := finish(t, i)
	if status.Installed || !strings.Contains(status.Error, "校验失败") {
		t.Fatalf("status %+v", status)
	}
	if _, err := os.Stat(i.dir("downloads", "jdk.tar.gz.part")); !os.IsNotExist(err) {
		t.Errorf("the refused file was kept: %v", err)
	}
}

func TestCancelFromAnotherProcessKeepsWhatWasDownloaded(t *testing.T) {
	o := newOrigin(t)
	o.stall = "ghidra.zip"
	dir := t.TempDir()
	first, second := installer(dir, o.plan()), installer(dir, o.plan())
	if err := first.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(first.Close)
	<-o.held

	if err := second.Start(); !errors.Is(err, ErrBusy) {
		t.Fatalf("a second install started: %v", err)
	}
	if status := second.Status(); !status.Running || status.Error != "" {
		t.Fatalf("status from the other process %+v", status)
	}
	if err := second.Cancel(); err != nil {
		t.Fatal(err)
	}
	// The stalled download reads nothing more, so the owner is the one that can end it.
	if err := first.Cancel(); err != nil {
		t.Fatal(err)
	}
	first.wait.Wait()

	status := second.Status()
	if status.Running || status.Installed || !strings.Contains(status.Error, "已取消") {
		t.Fatalf("status %+v", status)
	}
	if _, err := os.Stat(first.dir("downloads", "ghidra.zip.part")); err != nil {
		t.Errorf("the partial download is gone: %v", err)
	}
}

func TestADownloadThatStopsReceivingEnds(t *testing.T) {
	o := newOrigin(t)
	o.stall = "ghidra.zip"
	i := installer(t.TempDir(), o.plan())
	// The server never sends the rest, so any limit ends the download; a short one ends it soon.
	i.Stall = 50 * time.Millisecond

	if status := finish(t, i); !strings.Contains(status.Error, "下载停住了") {
		t.Fatalf("status %+v", status)
	}
}

func TestAnInstallThatDiedIsReportedAsInterrupted(t *testing.T) {
	i := installer(t.TempDir(), Plan{})
	if err := os.MkdirAll(i.dir(), 0o755); err != nil {
		t.Fatal(err)
	}
	i.save(progress{Phase: PhaseJDK, Done: 5, Total: 10})
	if status := i.Status(); status.Running || !strings.Contains(status.Error, "中断") {
		t.Fatalf("status %+v", status)
	}
}

func TestPlanNeedsNativesWhereGhidraShipsNone(t *testing.T) {
	without := []byte(`{"jdk":{"targets":{"linux/amd64":{},"darwin/arm64":{}}}}`)
	if _, err := planFrom(without, "linux", "amd64"); err != nil {
		t.Errorf("linux: %v", err)
	}
	if _, err := planFrom(without, "darwin", "arm64"); !errors.Is(err, ErrUnsupported) {
		t.Errorf("mac without natives: %v", err)
	}
	with := []byte(`{"jdk":{"targets":{"darwin/arm64":{}}},"natives":{"targets":{"darwin/arm64":{"sha256":"x"}}}}`)
	if plan, err := planFrom(with, "darwin", "arm64"); err != nil || plan.Natives == nil {
		t.Errorf("mac with natives: %+v %v", plan, err)
	}
}

// Every platform the plugin is released for has a complete pin.
func TestPinnedDownloadsCoverTheReleaseTargets(t *testing.T) {
	for _, target := range []string{"darwin/arm64", "linux/amd64", "windows/amd64"} {
		goos, goarch, _ := strings.Cut(target, "/")
		plan, err := PlanFor(goos, goarch)
		if err != nil {
			t.Fatalf("%s: %v", target, err)
		}
		assets := []Asset{plan.Ghidra, plan.JDK}
		if plan.Natives != nil {
			assets = append(assets, *plan.Natives)
		}
		for _, asset := range assets {
			if len(asset.SHA256) != 64 || asset.Size <= 0 || !strings.HasPrefix(asset.URL, "https://") {
				t.Errorf("%s: incomplete pin %+v", target, asset)
			}
		}
	}
}
