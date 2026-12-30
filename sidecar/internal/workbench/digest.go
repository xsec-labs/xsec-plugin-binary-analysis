package workbench

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/journal"
)

const (
	maxRows  = 8
	maxGaps  = 4
	maxValue = 160
)

type envelope struct {
	EvidenceID  string          `json:"evidence_id"`
	Summary     json.RawMessage `json:"summary"`
	Normalized  any             `json:"normalized_result"`
	Limitations []any           `json:"limitations"`
	Unknowns    []any           `json:"unknowns"`
	Delivery    *struct {
		EvidenceID string `json:"evidence_id"`
	} `json:"delivery"`
	Error *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// parseEnvelope reads REA's evidence envelope. A result over REA's size budget arrives as a summary
// view plus a delivery record naming the retained evidence.
func parseEnvelope(raw []byte) envelope {
	var env envelope
	if json.Unmarshal(raw, &env) != nil {
		return envelope{}
	}
	if env.Delivery != nil {
		var inner envelope
		if json.Unmarshal(env.Summary, &inner) == nil {
			inner.Delivery = env.Delivery
			inner.EvidenceID = env.Delivery.EvidenceID
			return inner
		}
	}
	return env
}

// digest reduces a result to what the panel shows. It only repeats what the result says.
func digest(tool string, env envelope) *journal.Digest {
	out := &journal.Digest{}
	var headline string
	if json.Unmarshal(env.Summary, &headline) == nil {
		out.Headline = clip(headline)
	}
	body, _ := env.Normalized.(map[string]any)
	if summary, ok := body["summary"].(map[string]any); ok {
		body = summary
	}
	if out.Rows = knownRows(tool, body); out.Rows == nil {
		out.Rows = genericRows(body)
	}
	gaps := append(append([]any{}, env.Unknowns...), env.Limitations...)
	if more, ok := body["limitations"].([]any); ok {
		gaps = append(gaps, more...)
	}
	for _, gap := range gaps {
		text, ok := gap.(string)
		if !ok {
			if fields, isMap := gap.(map[string]any); isMap {
				text, _ = fields["question"].(string)
				if text == "" {
					text, _ = fields["reason"].(string)
				}
			}
		}
		if text != "" && len(out.Gaps) < maxGaps {
			out.Gaps = append(out.Gaps, clip(text))
		}
	}
	return out
}

// genericRows lists the plain top-level fields of a result the panel has no layout for.
func genericRows(body map[string]any) []journal.Row {
	keys := make([]string, 0, len(body))
	for key := range body {
		if !identifierKey(key) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	var rows []journal.Row
	for _, key := range keys {
		if len(rows) == maxRows {
			break
		}
		if value, ok := rowValue(body[key]); ok {
			rows = append(rows, journal.Row{Key: key, Value: value})
		}
	}
	return rows
}

// knownRows picks the counts a person can read out of REA's nested summaries. It returns nil for a
// tool or a shape it does not know.
func knownRows(tool string, body map[string]any) []journal.Row {
	var rows []journal.Row
	// count adds a row when the field is there; always shows zero too.
	count := func(label string, always bool, path ...string) {
		if n, ok := number(body, path...); ok && (always || n > 0) {
			rows = append(rows, journal.Row{Key: label, Value: fmt.Sprint(n)})
		}
	}
	switch tool {
	case "analyze_javascript_application":
		parsed, ok := number(body, "statistics", "parsed_javascript_files")
		if !ok {
			return nil
		}
		value := fmt.Sprint(parsed)
		if relevant, ok := number(body, "statistics", "relevant_files"); ok {
			value = fmt.Sprintf("%d / %d", parsed, relevant)
		}
		rows = append(rows, journal.Row{Key: "解析的 JS 文件", Value: value})
		count("解析失败的文件", false, "statistics", "parse_failures")
		count("跳过的文件", false, "statistics", "skipped_javascript_files")
		count("发现的线索", true, "statistics", "findings")
		count("浏览器窗口", false, "electron", "browser_windows")
		count("进程间通道", false, "electron", "ipc", "literal_channels")
		count("主进程处理函数", false, "electron", "ipc", "main_handlers")
		count("预加载脚本", false, "electron", "preload_entrypoints")
		count("原生模块绑定", false, "electron", "native_addon_bindings")
	case "inspect_artifact":
		subject, _ := body["subject"].(map[string]any)
		format, ok := subject["root_format"].(string)
		if !ok {
			return nil
		}
		rows = append(rows, journal.Row{Key: "类型", Value: formatName(format)})
		observations, _ := body["observations"].([]any)
		for _, observation := range observations {
			fields, _ := observation.(map[string]any)
			// The manifest counts the root itself as a node.
			if n, ok := number(fields, "value", "node_count"); ok && n > 1 {
				rows = append(rows, journal.Row{Key: "包含的条目", Value: fmt.Sprint(n - 1)})
				break
			}
		}
	}
	return rows
}

func number(body map[string]any, path ...string) (int, bool) {
	for _, key := range path[:len(path)-1] {
		body, _ = body[key].(map[string]any)
	}
	n, ok := body[path[len(path)-1]].(float64)
	return int(n), ok
}

func formatName(format string) string {
	if format == "directory" {
		return "目录"
	}
	return clip(format)
}

// identifierKey reports fields that are machine identifiers or repeat the gaps shown separately.
func identifierKey(key string) bool {
	return key == "limitations" || key == "unknowns" || key == "coverage" || key == "sha256" ||
		strings.HasSuffix(key, "_id") || strings.HasSuffix(key, "_digest") || strings.HasSuffix(key, "_sha256")
}

func rowValue(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		return clip(v), v != ""
	case float64, bool:
		return fmt.Sprint(v), true
	case []any:
		if len(v) == 0 {
			return "", false
		}
		return fmt.Sprintf("%d 项", len(v)), true
	}
	return "", false
}

func clip(text string) string {
	runes := []rune(strings.TrimSpace(text))
	if len(runes) <= maxValue {
		return string(runes)
	}
	return string(runes[:maxValue]) + "…"
}
