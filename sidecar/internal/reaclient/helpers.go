package reaclient

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func extractMCPPayload(res *mcp.CallToolResult) (json.RawMessage, error) {
	if res == nil {
		return json.RawMessage(`null`), nil
	}
	if res.StructuredContent != nil {
		raw, err := json.Marshal(res.StructuredContent)
		if err != nil {
			return nil, err
		}
		return json.RawMessage(raw), nil
	}
	for _, item := range res.Content {
		if txt, ok := item.(*mcp.TextContent); ok {
			trimmed := strings.TrimSpace(txt.Text)
			if json.Valid([]byte(trimmed)) {
				return json.RawMessage(trimmed), nil
			}
			encoded, _ := json.Marshal(map[string]any{"text": txt.Text})
			return json.RawMessage(encoded), nil
		}
	}
	raw, err := json.Marshal(res)
	return json.RawMessage(raw), err
}

func extractCLIJSONError(stdout []byte) string {
	var obj struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		Error   string `json:"error"`
	}
	if json.Unmarshal(stdout, &obj) != nil {
		return trimStderr(string(stdout))
	}
	msg := strings.TrimSpace(obj.Message)
	if msg == "" {
		msg = strings.TrimSpace(obj.Error)
	}
	if obj.Code != "" && msg != "" {
		return fmt.Sprintf("%s: %s", obj.Code, msg)
	}
	if msg != "" {
		return msg
	}
	return trimStderr(string(stdout))
}

func matchesToolFilter(name, desc, needle string) bool {
	return strings.Contains(strings.ToLower(name), needle) || strings.Contains(strings.ToLower(desc), needle)
}

func firstArg(args []string) string {
	if len(args) == 0 {
		return "cli"
	}
	return args[0]
}

func trimStderr(s string) string {
	cleaned := strings.TrimSpace(s)
	if len(cleaned) <= maxStderrTail {
		return cleaned
	}
	return "…" + cleaned[len(cleaned)-maxStderrTail:]
}
