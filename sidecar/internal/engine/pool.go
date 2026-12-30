// Package engine runs upstream REA MCP processes. REA remembers the opened target, so every actor
// (one Agent in one assignment) has its own process and its calls run one at a time.
package engine

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	// MaxProcesses bounds how many REA processes run at once; more calls wait.
	MaxProcesses = 4
	// IdleTimeout closes a process nobody called for this long.
	IdleTimeout = 10 * time.Minute
)

// ErrClosed is returned once the pool is shut down.
var ErrClosed = errors.New("逆向工作台正在关闭")

// Launcher starts REA.
type Launcher interface {
	// Signature identifies what Connect would start. A process started with another signature is replaced.
	Signature(ctx context.Context) (string, error)
	// Connect starts one process. stop kills it.
	Connect(ctx context.Context, options *mcp.ClientOptions) (session *mcp.ClientSession, stop func(), err error)
}

type slot struct {
	call sync.Mutex // held while a call runs

	// Guarded by Pool.mu.
	users     int
	session   *mcp.ClientSession
	stop      func()
	signature string
	idle      *time.Timer
}

// Pool owns the processes.
type Pool struct {
	launcher Launcher

	mu       sync.Mutex
	changed  chan struct{} // closed and replaced whenever a process may have become available
	slots    map[string]*slot
	live     int
	progress map[string]func(message string)
	last     map[string]string // actor to the token of its newest call
	closed   bool
}

// NewPool returns an empty pool.
func NewPool(launcher Launcher) *Pool {
	return &Pool{
		launcher: launcher, changed: make(chan struct{}),
		slots: map[string]*slot{}, progress: map[string]func(string){}, last: map[string]string{},
	}
}

// Call runs one upstream tool for actor. It waits while the actor's earlier call runs or all processes
// are busy; started is called once the upstream call is about to be sent.
func (p *Pool) Call(ctx context.Context, actor, token, tool string, arguments map[string]any, started func(), progress func(string)) (*mcp.CallToolResult, error) {
	var result *mcp.CallToolResult
	err := p.use(ctx, actor, func(session *mcp.ClientSession) error {
		// The token stays until the actor's next call: notifications are handled apart from the
		// result, so the last ones can still be on their way when CallTool returns.
		p.mu.Lock()
		delete(p.progress, p.last[actor])
		p.last[actor], p.progress[token] = token, progress
		p.mu.Unlock()
		started()
		params := &mcp.CallToolParams{Name: tool, Arguments: arguments}
		params.SetProgressToken(token)
		var err error
		result, err = session.CallTool(ctx, params)
		return err
	})
	return result, err
}

// List returns the upstream tools, using the actor's process.
func (p *Pool) List(ctx context.Context, actor string) ([]*mcp.Tool, error) {
	var tools []*mcp.Tool
	err := p.use(ctx, actor, func(session *mcp.ClientSession) error {
		for tool, err := range session.Tools(ctx, nil) {
			if err != nil {
				return err
			}
			tools = append(tools, tool)
		}
		return nil
	})
	return tools, err
}

// use runs fn with the actor's process, starting one if needed. A failed or cancelled call drops the
// process: that is the only way to be sure the upstream work stopped.
func (p *Pool) use(ctx context.Context, actor string, fn func(*mcp.ClientSession) error) error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return ErrClosed
	}
	s := p.slots[actor]
	if s == nil {
		s = &slot{}
		p.slots[actor] = s
	}
	s.users++
	if s.idle != nil {
		s.idle.Stop()
		s.idle = nil
	}
	p.mu.Unlock()
	defer p.release(actor, s)

	s.call.Lock()
	defer s.call.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	session, err := p.ensure(ctx, s)
	if err != nil {
		return err
	}
	if err := fn(session); err != nil {
		p.drop(s)
		return err
	}
	return nil
}

func (p *Pool) ensure(ctx context.Context, s *slot) (*mcp.ClientSession, error) {
	signature, err := p.launcher.Signature(ctx)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	if s.session != nil && s.signature == signature {
		session := s.session
		p.mu.Unlock()
		return session, nil
	}
	p.mu.Unlock()
	p.drop(s)
	if err := p.reserve(ctx); err != nil {
		return nil, err
	}
	session, stop, err := p.launcher.Connect(ctx, &mcp.ClientOptions{
		ProgressNotificationHandler: func(_ context.Context, req *mcp.ProgressNotificationClientRequest) {
			token, _ := req.Params.ProgressToken.(string)
			p.mu.Lock()
			report := p.progress[token]
			p.mu.Unlock()
			if report != nil && req.Params.Message != "" {
				report(req.Params.Message)
			}
		},
	})
	p.mu.Lock()
	defer p.mu.Unlock()
	if err != nil {
		p.live--
		p.signalLocked()
		return nil, fmt.Errorf("启动 REA 失败: %w", err)
	}
	if p.closed {
		p.live--
		go stop()
		return nil, ErrClosed
	}
	s.session, s.stop, s.signature = session, stop, signature
	return session, nil
}

// reserve takes one process slot, closing an idle process or waiting when all are taken.
func (p *Pool) reserve(ctx context.Context) error {
	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return ErrClosed
		}
		if p.live < MaxProcesses {
			p.live++
			p.mu.Unlock()
			return nil
		}
		var idle *slot
		for _, s := range p.slots {
			if s.users == 0 && s.session != nil {
				idle = s
				break
			}
		}
		wait := p.changed
		p.mu.Unlock()
		if idle != nil {
			p.drop(idle)
			continue
		}
		select {
		case <-wait:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (p *Pool) release(actor string, s *slot) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s.users--
	if s.users > 0 {
		return
	}
	if s.session == nil {
		delete(p.slots, actor)
	} else if !p.closed {
		s.idle = time.AfterFunc(IdleTimeout, func() {
			p.mu.Lock()
			unused := s.users == 0 && p.slots[actor] == s
			if unused {
				delete(p.slots, actor)
			}
			p.mu.Unlock()
			if unused {
				p.drop(s)
			}
		})
	}
	p.signalLocked()
}

func (p *Pool) drop(s *slot) {
	p.mu.Lock()
	stop := s.stop
	s.session, s.stop, s.signature = nil, nil, ""
	if stop != nil {
		p.live--
		p.signalLocked()
	}
	p.mu.Unlock()
	if stop != nil {
		stop()
	}
}

func (p *Pool) signalLocked() {
	close(p.changed)
	p.changed = make(chan struct{})
}

// Close stops every process.
func (p *Pool) Close() {
	p.mu.Lock()
	p.closed = true
	slots := make([]*slot, 0, len(p.slots))
	for _, s := range p.slots {
		slots = append(slots, s)
	}
	p.signalLocked()
	p.mu.Unlock()
	for _, s := range slots {
		p.drop(s)
	}
}
