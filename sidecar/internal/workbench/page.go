package workbench

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	defaultPageItems = 40
	maxPageItems     = 200
	pageBytes        = 24 * 1024
)

// Page is one slice of a stored result.
type Page struct {
	Pointer string         `json:"pointer"`
	Value   any            `json:"value,omitempty"`
	Keys    map[string]int `json:"keys,omitempty"` // key -> size in bytes, when an object is too large
	Total   int            `json:"total,omitempty"`
	Offset  int            `json:"offset,omitempty"`
	Next    *int           `json:"nextOffset,omitempty"`
}

// page follows a JSON pointer into raw and returns at most one page of what is there: array items,
// characters of a string, or an object (its keys and sizes when it is too large).
func page(raw json.RawMessage, pointer string, offset, limit int) (Page, error) {
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return Page{}, fmt.Errorf("结果不是 JSON: %w", err)
	}
	if pointer != "" {
		if !strings.HasPrefix(pointer, "/") {
			return Page{}, errors.New("pointer 要以 / 开头，例如 /normalized_result")
		}
		for _, part := range strings.Split(pointer[1:], "/") {
			part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
			switch node := value.(type) {
			case map[string]any:
				child, ok := node[part]
				if !ok {
					return Page{}, fmt.Errorf("结果里没有 %q", part)
				}
				value = child
			case []any:
				i, err := strconv.Atoi(part)
				if err != nil || i < 0 || i >= len(node) {
					return Page{}, fmt.Errorf("数组下标 %q 超出范围", part)
				}
				value = node[i]
			default:
				return Page{}, fmt.Errorf("%q 之前已经是叶子值", part)
			}
		}
	}
	if offset < 0 {
		offset = 0
	}
	out := Page{Pointer: pointer, Offset: offset}
	switch node := value.(type) {
	case []any:
		if limit <= 0 {
			limit = defaultPageItems
		}
		limit = min(limit, maxPageItems)
		out.Total = len(node)
		start := min(offset, len(node))
		end := start
		for size := 0; end < len(node) && end-start < limit; end++ {
			size += encodedSize(node[end])
			if size > pageBytes && end > start {
				break
			}
		}
		if end == start+1 && encodedSize(node[start]) > pageBytes {
			return Page{}, fmt.Errorf("第 %d 项太大，请用 pointer %q 读它里面的字段", start, fmt.Sprintf("%s/%d", pointer, start))
		}
		out.Value = node[start:end]
		if end < len(node) {
			out.Next = &end
		}
	case string:
		runes := []rune(node)
		out.Total = len(runes)
		start := min(offset, len(runes))
		end := min(start+pageBytes/4, len(runes))
		out.Value = string(runes[start:end])
		if end < len(runes) {
			out.Next = &end
		}
	case map[string]any:
		if encodedSize(node) <= pageBytes {
			out.Value = node
			return out, nil
		}
		out.Keys = map[string]int{}
		for key, child := range node {
			out.Keys[key] = encodedSize(child)
		}
	default:
		out.Value = node
	}
	return out, nil
}

func encodedSize(value any) int {
	raw, _ := json.Marshal(value)
	return len(raw)
}
