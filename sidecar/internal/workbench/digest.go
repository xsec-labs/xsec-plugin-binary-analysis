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
func digest(env envelope) *journal.Digest {
	out := &journal.Digest{}
	var headline string
	if json.Unmarshal(env.Summary, &headline) == nil {
		out.Headline = clip(headline)
	}
	body, _ := env.Normalized.(map[string]any)
	if summary, ok := body["summary"].(map[string]any); ok {
		body = summary
	}
	keys := make([]string, 0, len(body))
	for key := range body {
		if !identifierKey(key) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		if len(out.Rows) == maxRows {
			break
		}
		if value, ok := rowValue(body[key]); ok {
			out.Rows = append(out.Rows, journal.Row{Key: key, Value: value})
		}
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
