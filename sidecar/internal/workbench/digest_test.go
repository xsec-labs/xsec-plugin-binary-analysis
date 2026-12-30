package workbench

import (
	"reflect"
	"testing"

	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/journal"
)

func TestDigestReadsNestedCounts(t *testing.T) {
	cases := []struct {
		name, tool, raw string
		rows            []journal.Row
	}{
		{
			name: "javascript summary",
			tool: "analyze_javascript_application",
			raw: `{"normalized_result":{"summary":{"format":"directory","statistics":{"parsed_javascript_files":5,"relevant_files":6,"findings":21,"parse_failures":0},` +
				`"electron":{"browser_windows":1,"preload_entrypoints":0,"ipc":{"literal_channels":2}}}}}`,
			rows: []journal.Row{{Key: "解析的 JS 文件", Value: "5 / 6"}, {Key: "发现的线索", Value: "21"}, {Key: "浏览器窗口", Value: "1"}, {Key: "进程间通道", Value: "2"}},
		},
		{
			name: "artifact inventory",
			tool: "inspect_artifact",
			raw:  `{"normalized_result":{"subject":{"root_format":"directory"},"observations":[{"value":{"node_count":11}}],"substeps":[{}]}}`,
			rows: []journal.Row{{Key: "类型", Value: "目录"}, {Key: "包含的条目", Value: "10"}},
		},
		{
			name: "unknown shape falls back to the plain fields",
			tool: "analyze_javascript_application",
			raw:  `{"normalized_result":{"endpoints":["/login"],"result_digest":"x"}}`,
			rows: []journal.Row{{Key: "endpoints", Value: "1 项"}},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := digest(c.tool, parseEnvelope([]byte(c.raw))).Rows; !reflect.DeepEqual(got, c.rows) {
				t.Fatalf("rows: %+v", got)
			}
		})
	}
}
