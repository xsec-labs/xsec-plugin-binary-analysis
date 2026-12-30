package ghidra

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	reart "github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/runtime"
)

const (
	dirName = "engine"
	// installLimit bounds a whole install; a slow line resumes on the next try.
	installLimit = 2 * time.Hour
	// stallLimit ends a download that has stopped receiving.
	stallLimit = 90 * time.Second
	dirPerm    = 0o755
	filePerm   = 0o600
)

// Phases of an install, in order.
const (
	PhaseGhidra  = "download_ghidra"
	PhaseJDK     = "download_jdk"
	PhaseNatives = "download_natives"
	PhaseUnpack  = "unpack"
)

var (
	// ErrBusy means this or another sidecar process is already installing.
	ErrBusy     = errors.New("Ghidra 正在安装")
	errCanceled = errors.New("已取消。已经下载的部分会保留，下次接着下")
	errStalled  = errors.New("下载停住了，请检查网络后重试。已经下载的部分会保留")
)

// Installation is what one finished install put on disk.
type Installation struct {
	GhidraVersion string    `json:"ghidraVersion"`
	JDKVersion    string    `json:"jdkVersion"`
	GhidraDir     string    `json:"ghidraDir"`
	JavaHome      string    `json:"javaHome"`
	InstalledAt   time.Time `json:"installedAt"`
}

// Status is what the panel shows about the engine install.
type Status struct {
	// Supported is false where there is nothing to download for this platform.
	Supported     bool   `json:"supported"`
	Version       string `json:"version,omitempty"`
	DownloadBytes int64  `json:"downloadBytes,omitempty"`
	Installed     bool   `json:"installed"`
	Running       bool   `json:"running"`
	Phase         string `json:"phase,omitempty"`
	Done          int64  `json:"done,omitempty"`
	Total         int64  `json:"total,omitempty"`
	Error         string `json:"error,omitempty"`
}

// progress is kept on disk, because several sidecar processes share the data directory.
type progress struct {
	Phase string `json:"phase,omitempty"`
	Done  int64  `json:"done,omitempty"`
	Total int64  `json:"total,omitempty"`
	Error string `json:"error,omitempty"`
}

// Installer installs into PLUGIN_DATA/engine.
type Installer struct {
	DataDir string
	// Changed is called when the status moved.
	Changed func()
	// Installed is called once after a successful install.
	Installed func(context.Context)

	// Test seams; zero values mean the real platform, client and limit.
	Plan   func() (Plan, error)
	Client *http.Client
	Stall  time.Duration

	mu      sync.Mutex
	cancel  context.CancelFunc
	closing bool
	wait    sync.WaitGroup
}

func (i *Installer) dir(parts ...string) string {
	return filepath.Join(append([]string{i.DataDir, dirName}, parts...)...)
}

func (i *Installer) plan() (Plan, error) {
	if i.Plan != nil {
		return i.Plan()
	}
	return PlanFor(runtime.GOOS, runtime.GOARCH)
}

// Current returns the finished install, if its directories are still there.
func (i *Installer) Current() (Installation, bool) {
	var current Installation
	raw, err := os.ReadFile(i.dir("current.json"))
	if err != nil || json.Unmarshal(raw, &current) != nil {
		return Installation{}, false
	}
	if !isDir(current.GhidraDir) || !isDir(current.JavaHome) {
		return Installation{}, false
	}
	return current, true
}

// Defaults fills in the installed engine where the user's settings name none.
func (i *Installer) Defaults(ghidraDir, javaHome string) (string, string) {
	if current, ok := i.Current(); ok {
		if ghidraDir == "" {
			ghidraDir = current.GhidraDir
		}
		if javaHome == "" {
			javaHome = current.JavaHome
		}
	}
	return ghidraDir, javaHome
}

// Status reads the state without changing it.
func (i *Installer) Status() Status {
	var out Status
	if plan, err := i.plan(); err == nil {
		out.Supported, out.Version, out.DownloadBytes = true, plan.GhidraVersion, plan.Bytes()
	}
	_, out.Installed = i.Current()
	var last progress
	if raw, err := os.ReadFile(i.dir("state.json")); err == nil {
		_ = json.Unmarshal(raw, &last)
	}
	out.Running = i.busy()
	out.Phase, out.Done, out.Total, out.Error = last.Phase, last.Done, last.Total, last.Error
	switch {
	case out.Running:
		out.Error = ""
	case out.Installed:
		out.Phase, out.Done, out.Total, out.Error = "", 0, 0, ""
	case last.Phase != "" && last.Error == "":
		// The process that was installing ended without saying why.
		out.Error = "上次安装中断了。再试一次会接着下载"
	}
	return out
}

func (i *Installer) busy() bool {
	f, err := os.Open(i.dir("lock"))
	if err != nil {
		return false
	}
	defer f.Close()
	return !tryLock(f, false)
}

func (i *Installer) lock() (*os.File, error) {
	if err := os.MkdirAll(i.dir(), dirPerm); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(i.dir("lock"), os.O_CREATE|os.O_RDWR, filePerm)
	if err != nil {
		return nil, err
	}
	// Status holds a shared lock for an instant; try a few times before calling it busy.
	for attempt := 0; ; attempt++ {
		if tryLock(f, true) {
			return f, nil
		}
		if attempt == 5 {
			f.Close()
			return nil, ErrBusy
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Start begins installing in the background.
func (i *Installer) Start() error {
	plan, err := i.plan()
	if err != nil {
		return err
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if _, ok := i.Current(); ok {
		return nil
	}
	lock, err := i.lock()
	if err != nil {
		return err
	}
	_ = os.Remove(i.dir("cancel"))
	i.save(progress{Phase: PhaseGhidra, Total: plan.Bytes()})
	ctx, cancel := context.WithTimeout(context.Background(), installLimit)
	i.cancel = cancel
	i.wait.Add(1)
	go func() {
		defer i.wait.Done()
		defer cancel()
		last, err := i.install(ctx, plan)
		if err != nil {
			i.mu.Lock()
			closing := i.closing
			i.mu.Unlock()
			if errors.Is(context.Cause(ctx), context.Canceled) {
				err = errCanceled
			}
			// Shutting down is not a failure to report: Status calls it interrupted.
			if !closing {
				last.Error = err.Error()
				i.save(last)
			}
		} else {
			_ = os.Remove(i.dir("state.json"))
		}
		lock.Close()
		if err == nil && i.Installed != nil {
			i.Installed(context.Background())
		}
		i.changed()
	}()
	return nil
}

// Cancel stops the running install, also one another process started.
func (i *Installer) Cancel() error {
	if !i.busy() {
		return nil
	}
	if err := os.WriteFile(i.dir("cancel"), nil, filePerm); err != nil {
		return err
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.cancel != nil {
		i.cancel()
	}
	return nil
}

// Close stops this process's install and waits for it.
func (i *Installer) Close() {
	i.mu.Lock()
	i.closing = true
	if i.cancel != nil {
		i.cancel()
	}
	i.mu.Unlock()
	i.wait.Wait()
}

func (i *Installer) install(ctx context.Context, plan Plan) (progress, error) {
	state := progress{Phase: PhaseGhidra, Total: plan.Bytes()}
	downloads := i.dir("downloads")
	if err := os.MkdirAll(downloads, dirPerm); err != nil {
		return state, err
	}
	steps := []struct {
		phase string
		asset *Asset
		file  string
	}{
		{phase: PhaseGhidra, asset: &plan.Ghidra},
		{phase: PhaseJDK, asset: &plan.JDK},
		{phase: PhaseNatives, asset: plan.Natives},
	}
	var before int64
	for n := range steps {
		step := &steps[n]
		if step.asset == nil {
			continue
		}
		state.Phase, state.Done = step.phase, before
		i.save(state)
		percent := int64(-1)
		file, err := i.fetch(ctx, downloads, *step.asset, func(have int64) error {
			state.Done = before + have
			if now := state.Done * 100 / max(state.Total, 1); now != percent {
				percent = now
				i.save(state)
				if _, err := os.Stat(i.dir("cancel")); err == nil {
					return errCanceled
				}
			}
			return nil
		})
		if err != nil {
			return state, err
		}
		step.file, before = file, before+step.asset.Size
	}

	state.Phase, state.Done = PhaseUnpack, state.Total
	i.save(state)
	ghidraDir := i.dir("ghidra-" + plan.GhidraVersion)
	jdkDir := i.dir("jdk-" + plan.JDKVersion)
	overlays := []string{steps[0].file}
	if plan.Natives != nil {
		overlays = append(overlays, steps[2].file)
	}
	if err := unpack(ctx, ghidraDir, overlays...); err != nil {
		return state, fmt.Errorf("解压 Ghidra: %w", err)
	}
	if err := unpack(ctx, jdkDir, steps[1].file); err != nil {
		return state, fmt.Errorf("解压 JDK: %w", err)
	}
	javaHome := filepath.Join(jdkDir, filepath.FromSlash(plan.JDK.Home))
	if !isDir(filepath.Join(javaHome, "bin")) {
		return state, fmt.Errorf("JDK 里没有 %s", filepath.Join(plan.JDK.Home, "bin"))
	}
	raw, err := json.Marshal(Installation{
		GhidraVersion: plan.GhidraVersion, JDKVersion: plan.JDKVersion,
		GhidraDir: ghidraDir, JavaHome: javaHome, InstalledAt: time.Now().UTC(),
	})
	if err != nil {
		return state, err
	}
	if err := writeAtomic(i.dir("current.json"), raw); err != nil {
		return state, err
	}
	return state, os.RemoveAll(downloads)
}

// fetch downloads one asset, resuming a partial file, and keeps it only if it is the pinned one.
func (i *Installer) fetch(ctx context.Context, dir string, asset Asset, on func(int64) error) (string, error) {
	name := path.Base(asset.URL)
	final, part := filepath.Join(dir, name), filepath.Join(dir, name+".part")
	if reart.VerifyFileSHA256(final, asset.SHA256) == nil {
		return final, on(asset.Size)
	}
	var have int64
	if info, err := os.Stat(part); err == nil {
		have = info.Size()
	}
	if have > asset.Size {
		have = 0
	}
	if have < asset.Size {
		if err := i.receive(ctx, asset, part, have, on); err != nil {
			return "", err
		}
	}
	if err := reart.VerifyFileSHA256(part, asset.SHA256); err != nil {
		_ = os.Remove(part)
		return "", fmt.Errorf("%s 校验失败，已删除: %w", name, err)
	}
	return final, os.Rename(part, final)
}

func (i *Installer) receive(ctx context.Context, asset Asset, part string, have int64, on func(int64) error) error {
	stall := i.Stall
	if stall == 0 {
		stall = stallLimit
	}
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	idle := time.AfterFunc(stall, func() { stop(errStalled) })
	defer idle.Stop()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, asset.URL, nil)
	if err != nil {
		return err
	}
	if have > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", have))
	}
	client := i.Client
	if client == nil {
		client = http.DefaultClient
	}
	failed := func(err error) error {
		if errors.Is(context.Cause(ctx), errStalled) {
			return errStalled
		}
		return fmt.Errorf("下载 %s: %w", path.Base(asset.URL), err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return failed(err)
	}
	defer resp.Body.Close()
	flags := os.O_CREATE | os.O_WRONLY
	switch resp.StatusCode {
	case http.StatusOK:
		flags, have = flags|os.O_TRUNC, 0
	case http.StatusPartialContent:
		flags |= os.O_APPEND
	default:
		return failed(fmt.Errorf("HTTP %d", resp.StatusCode))
	}
	out, err := os.OpenFile(part, flags, filePerm)
	if err != nil {
		return err
	}
	defer out.Close()
	buf := make([]byte, 256*1024)
	// Never write more than the pinned size.
	body := io.LimitReader(resp.Body, asset.Size-have)
	for {
		n, readErr := body.Read(buf)
		if n > 0 {
			idle.Reset(stall)
			if _, err := out.Write(buf[:n]); err != nil {
				return err
			}
			have += int64(n)
			if err := on(have); err != nil {
				return err
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return failed(readErr)
		}
	}
	if have < asset.Size {
		return failed(io.ErrUnexpectedEOF)
	}
	return out.Close()
}

// unpack builds dest from the archives in a staging directory, so dest is whole or absent.
func unpack(ctx context.Context, dest string, archives ...string) error {
	staging := dest + ".staging"
	if err := os.RemoveAll(staging); err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	if err := os.MkdirAll(staging, dirPerm); err != nil {
		return err
	}
	for _, archive := range archives {
		if err := ctx.Err(); err != nil {
			return err
		}
		extract := reart.ExtractZip
		if filepath.Ext(archive) == ".gz" {
			extract = reart.ExtractTarGz
		}
		if err := extract(archive, staging); err != nil {
			return err
		}
	}
	if err := os.RemoveAll(dest); err != nil {
		return err
	}
	return os.Rename(staging, dest)
}

func (i *Installer) save(p progress) {
	raw, err := json.Marshal(p)
	if err == nil {
		err = writeAtomic(i.dir("state.json"), raw)
	}
	if err == nil {
		i.changed()
	}
}

func (i *Installer) changed() {
	if i.Changed != nil {
		i.Changed()
	}
}

func writeAtomic(file string, raw []byte) error {
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, raw, filePerm); err != nil {
		return err
	}
	return os.Rename(tmp, file)
}

func isDir(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}
