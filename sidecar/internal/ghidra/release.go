// Package ghidra installs the decompile engine REA needs: a pinned Ghidra, a JDK to run it, and on
// macOS the native components the official Ghidra archive leaves out.
package ghidra

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
)

//go:embed release.json
var releaseJSON []byte

// Asset is one pinned download.
type Asset struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	// Home is where JAVA_HOME sits inside an unpacked JDK; empty is its top.
	Home string `json:"home,omitempty"`
}

// Plan is what one platform downloads.
type Plan struct {
	GhidraVersion string
	Ghidra        Asset
	JDKVersion    string
	JDK           Asset
	// Natives is nil where the Ghidra archive already has the platform's decompiler.
	Natives *Asset
}

// Bytes is the whole download.
func (p Plan) Bytes() int64 {
	total := p.Ghidra.Size + p.JDK.Size
	if p.Natives != nil {
		total += p.Natives.Size
	}
	return total
}

type release struct {
	Ghidra struct {
		Version string `json:"version"`
		Asset
	} `json:"ghidra"`
	JDK struct {
		Version string           `json:"version"`
		Targets map[string]Asset `json:"targets"`
	} `json:"jdk"`
	Natives struct {
		Targets map[string]Asset `json:"targets"`
	} `json:"natives"`
}

// ErrUnsupported means there is no one click install for this platform.
var ErrUnsupported = errors.New("这个系统不支持一键安装 Ghidra，请自行安装后在插件设置里填写路径")

// officialNatives are the platforms whose decompiler ships in the Ghidra archive.
var officialNatives = map[string]bool{"linux/amd64": true, "windows/amd64": true}

// PlanFor returns the pinned downloads for a platform.
func PlanFor(goos, goarch string) (Plan, error) {
	return planFrom(releaseJSON, goos, goarch)
}

func planFrom(raw []byte, goos, goarch string) (Plan, error) {
	var r release
	if err := json.Unmarshal(raw, &r); err != nil {
		return Plan{}, fmt.Errorf("ghidra: read pinned release: %w", err)
	}
	target := goos + "/" + goarch
	jdk, ok := r.JDK.Targets[target]
	if !ok {
		return Plan{}, ErrUnsupported
	}
	plan := Plan{GhidraVersion: r.Ghidra.Version, Ghidra: r.Ghidra.Asset, JDKVersion: r.JDK.Version, JDK: jdk}
	if !officialNatives[target] {
		natives, ok := r.Natives.Targets[target]
		if !ok {
			return Plan{}, ErrUnsupported
		}
		plan.Natives = &natives
	}
	return plan, nil
}
