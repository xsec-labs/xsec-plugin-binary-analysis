// Package caller turns the context handle the Host attaches to every tools/call into an identity.
// Records are scoped by it, so a call without a valid handle is refused.
package caller

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/pkg/hostsdk"
)

// Identity is who made one call.
type Identity struct {
	ProjectID    string
	AssignmentID string
	SubagentID   string
}

// Actor names the Agent inside the assignment. Each actor gets its own REA process.
func (i Identity) Actor() string {
	return i.ProjectID + "\x00" + i.AssignmentID + "\x00" + i.SubagentID
}

// Resolver resolves the handle found in a call's _meta.
type Resolver interface {
	Resolve(ctx context.Context, meta map[string]any) (Identity, error)
}

// Host resolves handles through the Host RPC.
type Host struct {
	Client *hostsdk.Client
}

// Resolve implements Resolver.
func (h Host) Resolve(ctx context.Context, meta map[string]any) (Identity, error) {
	handle, _ := meta[hostsdk.ContextHandleMetaKey].(string)
	if strings.TrimSpace(handle) == "" {
		return Identity{}, errors.New("逆向工作台需要宿主提供的调用身份，本次调用没有带上")
	}
	got, err := h.Client.ContextResolve(ctx, handle, "")
	if err != nil {
		return Identity{}, fmt.Errorf("向宿主确认调用身份失败: %w", err)
	}
	if got.AssignmentID == "" {
		return Identity{}, errors.New("宿主没有返回这次调用所属的任务")
	}
	return Identity{ProjectID: got.ProjectID, AssignmentID: got.AssignmentID, SubagentID: got.SubagentID}, nil
}

// Unavailable refuses every call: the process has no way to ask the Host who is calling.
type Unavailable struct{ Err error }

// Resolve implements Resolver.
func (u Unavailable) Resolve(context.Context, map[string]any) (Identity, error) {
	return Identity{}, fmt.Errorf("逆向工作台无法向宿主确认调用身份: %w", u.Err)
}
