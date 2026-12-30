// Package hostnotify tells the Host that the workbench changed.
//
// The Host listens for notifications/resources/updated but never subscribes to a resource, and the
// MCP SDK only sends that notification to subscribers. So it is written to the connection directly.
package hostnotify

import (
	"context"
	"encoding/json"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	method      = "notifications/resources/updated"
	resourceURI = "xsec://binary-analysis/workbench"
)

// Transport remembers the connection the server runs on.
type Transport struct {
	Inner mcp.Transport

	mu   sync.Mutex
	conn mcp.Connection
}

// Connect implements mcp.Transport.
func (t *Transport) Connect(ctx context.Context) (mcp.Connection, error) {
	conn, err := t.Inner.Connect(ctx)
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	t.conn = conn
	t.mu.Unlock()
	return conn, nil
}

// Changed asks the Host to refresh the workbench panel. Before the server is connected there is no
// panel to refresh.
func (t *Transport) Changed(ctx context.Context) error {
	t.mu.Lock()
	conn := t.conn
	t.mu.Unlock()
	if conn == nil {
		return nil
	}
	params, err := json.Marshal(map[string]string{"uri": resourceURI})
	if err != nil {
		return err
	}
	return conn.Write(ctx, &jsonrpc.Request{Method: method, Params: params})
}
