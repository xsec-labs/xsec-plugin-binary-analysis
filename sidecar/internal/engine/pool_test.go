package engine

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// fakeREA serves an in-memory MCP server per Connect. Its "hold" tool blocks until released.
type fakeREA struct {
	mu        sync.Mutex
	signature string
	started   int
	stopped   int
	entered   chan struct{}
	release   chan struct{}
}

func newFakeREA() *fakeREA {
	return &fakeREA{signature: "v1", entered: make(chan struct{}, 16), release: make(chan struct{})}
}

func (f *fakeREA) Signature(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.signature, nil
}

func (f *fakeREA) counts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.started, f.stopped
}

func (f *fakeREA) Connect(ctx context.Context, options *mcp.ClientOptions) (*mcp.ClientSession, func(), error) {
	server := mcp.NewServer(&mcp.Implementation{Name: "fake-rea", Version: "1"}, nil)
	schema := map[string]any{"type": "object"}
	server.AddTool(&mcp.Tool{Name: "echo", InputSchema: schema}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{}, nil
	})
	server.AddTool(&mcp.Tool{Name: "hold", InputSchema: schema}, func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		f.entered <- struct{}{}
		select {
		case <-f.release:
		case <-ctx.Done():
		}
		return &mcp.CallToolResult{}, nil
	})
	serverSide, clientSide := mcp.NewInMemoryTransports()
	if _, err := server.Connect(context.Background(), serverSide, nil); err != nil {
		return nil, nil, err
	}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "pool", Version: "1"}, options).Connect(ctx, clientSide, nil)
	if err != nil {
		return nil, nil, err
	}
	f.mu.Lock()
	f.started++
	f.mu.Unlock()
	return session, func() {
		_ = session.Close()
		f.mu.Lock()
		f.stopped++
		f.mu.Unlock()
	}, nil
}

func call(ctx context.Context, p *Pool, actor, tool string) error {
	_, err := p.Call(ctx, actor, actor+tool, tool, map[string]any{}, func() {}, func(string) {})
	return err
}

func TestActorsKeepTheirOwnProcess(t *testing.T) {
	rea := newFakeREA()
	p := NewPool(rea)
	defer p.Close()
	ctx := context.Background()
	for _, actor := range []string{"one", "one", "two"} {
		if err := call(ctx, p, actor, "echo"); err != nil {
			t.Fatal(err)
		}
	}
	if started, stopped := rea.counts(); started != 2 || stopped != 0 {
		t.Fatalf("started %d, stopped %d", started, stopped)
	}
	rea.mu.Lock()
	rea.signature = "v2" // new REA version or settings
	rea.mu.Unlock()
	if err := call(ctx, p, "one", "echo"); err != nil {
		t.Fatal(err)
	}
	if started, stopped := rea.counts(); started != 3 || stopped != 1 {
		t.Fatalf("after change: started %d, stopped %d", started, stopped)
	}
}

func TestCancelledCallKillsTheProcess(t *testing.T) {
	rea := newFakeREA()
	p := NewPool(rea)
	defer p.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- call(ctx, p, "one", "hold") }()
	<-rea.entered
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("call = %v", err)
	}
	if _, stopped := rea.counts(); stopped != 1 {
		t.Fatalf("stopped %d processes", stopped)
	}
}

func TestProcessesAreBounded(t *testing.T) {
	rea := newFakeREA()
	p := NewPool(rea)
	defer p.Close()
	ctx := context.Background()
	done := make(chan error, MaxProcesses+1)
	for _, actor := range []string{"a", "b", "c", "d", "e"} {
		go func() { done <- call(ctx, p, actor, "hold") }()
	}
	for range MaxProcesses {
		<-rea.entered
	}
	if started, _ := rea.counts(); started != MaxProcesses {
		t.Fatalf("%d processes while %d calls are running", started, MaxProcesses)
	}
	close(rea.release) // the fifth runs once one of the others is done and its process closed
	for range MaxProcesses + 1 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if started, stopped := rea.counts(); started-stopped > MaxProcesses {
		t.Fatalf("started %d, stopped %d", started, stopped)
	}
}
