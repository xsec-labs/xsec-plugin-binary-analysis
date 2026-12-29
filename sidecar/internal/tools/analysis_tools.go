package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/config"
	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/evidence"
)

const defaultOverviewLimit = 30

type triageInput struct {
	Target   string `json:"target" jsonschema:"Absolute path to binary, APK, IPA, Electron ASAR, JS app directory, firmware, or recording"`
	Provider string `json:"provider,omitempty" jsonschema:"Optional explicit REA provider ID such as ghidra, ida, hopper, jadx"`
	Detail   string `json:"detail,omitempty" jsonschema:"Optional detail level: summary or complete"`
}

type overviewInput struct {
	Limit int `json:"limit,omitempty" jsonschema:"Maximum number of archived investigation records to return"`
}

type evidenceViewInput struct {
	RecordID   string         `json:"recordId,omitempty" jsonschema:"Archived record ID from rea_session_overview"`
	EvidenceID string         `json:"evidenceId,omitempty" jsonschema:"Retained REA evidence_id for inspect_analysis_view"`
	View       map[string]any `json:"view,omitempty" jsonschema:"Optional REA inspect_analysis_view selector (e.g. {kind: summary})"`
}

type compareInput struct {
	Left     string `json:"left" jsonschema:"Absolute path to baseline target/version"`
	Right    string `json:"right" jsonschema:"Absolute path to updated/target version"`
	Provider string `json:"provider,omitempty" jsonschema:"Optional explicit provider ID"`
}

func registerAnalysisTools(server *mcp.Server, deps Dependencies) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "rea_target_triage",
		Description: "Run full-stack static triage on an Agent-selected target path using REA and archive the structured Evidence.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in triageInput) (*mcp.CallToolResult, any, error) {
		return handleTargetTriage(ctx, deps, in)
	})

	mcp.AddTool(server, &mcp.Tool{
		Name:        "rea_session_overview",
		Description: "Return Reverse Workbench runtime status, latest doctor readiness, and archived Agent investigation records.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in overviewInput) (*mcp.CallToolResult, any, error) {
		return handleSessionOverview(ctx, deps, in)
	})

	mcp.AddTool(server, &mcp.Tool{
		Name:        "rea_evidence_view",
		Description: "Read an archived Evidence record or page a retained REA evidence_id through inspect_analysis_view.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in evidenceViewInput) (*mcp.CallToolResult, any, error) {
		return handleEvidenceView(ctx, deps, in)
	})

	mcp.AddTool(server, &mcp.Tool{
		Name:        "rea_compare_targets",
		Description: "Compare two application versions or artifacts using REA and archive the diff Evidence.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in compareInput) (*mcp.CallToolResult, any, error) {
		return handleCompareTargets(ctx, deps, in)
	})
}

func handleTargetTriage(ctx context.Context, deps Dependencies, in triageInput) (*mcp.CallToolResult, any, error) {
	target := strings.TrimSpace(in.Target)
	if target == "" {
		return nil, nil, errors.New("target path is required")
	}
	cfg, err := deps.Config.Load()
	if err != nil {
		return nil, nil, err
	}
	if p := strings.TrimSpace(in.Provider); p != "" {
		return runProviderAnalyzeTriage(ctx, deps, cfg, target, p, in.Detail)
	}
	res, err := deps.Supervisor.CallMCPTool(ctx, cfg, "inspect_artifact", map[string]any{"path": target})
	if err != nil {
		return nil, nil, err
	}
	if res.IsError {
		return nil, nil, fmt.Errorf("rea inspect_artifact failed: %s", string(res.Result))
	}
	return saveAndReturnTriage(deps, res.Version, 0, target, "auto", res.Result)
}

func runProviderAnalyzeTriage(ctx context.Context, deps Dependencies, cfg config.Config, target, provider, detail string) (*mcp.CallToolResult, any, error) {
	args := []string{"analyze", target, "--provider", provider, "--json"}
	if d := strings.TrimSpace(detail); d != "" {
		args = append(args, "--detail", d)
	}
	res, err := deps.Supervisor.RunCLI(ctx, cfg, args)
	if err != nil {
		return nil, nil, err
	}
	if !json.Valid(res.Stdout) {
		return nil, nil, errors.New("rea analyze returned non-JSON output")
	}
	return saveAndReturnTriage(deps, res.Version, res.DurationMS, target, provider, json.RawMessage(res.Stdout))
}

func saveAndReturnTriage(deps Dependencies, ver string, durationMS int64, target, provider string, raw json.RawMessage) (*mcp.CallToolResult, any, error) {
	evID, summary, unknowns := extractEvidenceMetadata(raw, "rea_target_triage", target)
	rec, err := deps.Evidence.Save(evidence.SaveInput{
		Tool:          "rea_target_triage",
		Target:        target,
		Provider:      provider,
		REAVersion:    ver,
		Status:        "completed",
		Summary:       summary,
		REAEvidenceID: evID,
		UnknownCount:  unknowns,
		Payload:       raw,
	})
	if err != nil {
		return nil, nil, err
	}
	var parsed any
	_ = json.Unmarshal(raw, &parsed)
	return jsonToolResult(map[string]any{
		"reaVersion": ver,
		"durationMs": durationMS,
		"record":     rec,
		"result":     parsed,
	})
}

func handleSessionOverview(ctx context.Context, deps Dependencies, in overviewInput) (*mcp.CallToolResult, any, error) {
	cfg, err := deps.Config.Load()
	if err != nil {
		return nil, nil, err
	}
	rtStatus, err := deps.Runtime.Status(ctx, cfg, false)
	if err != nil {
		return nil, nil, err
	}
	limit := in.Limit
	if limit <= 0 {
		limit = defaultOverviewLimit
	}
	records, err := deps.Evidence.List(limit)
	if err != nil {
		return nil, nil, err
	}
	var latestDoctor any
	for _, rec := range records {
		if rec.Tool == "rea_doctor" {
			if _, raw, readErr := deps.Evidence.ReadPayload(rec.ID); readErr == nil {
				var doc any
				if json.Unmarshal(raw, &doc) == nil {
					latestDoctor = map[string]any{"record": rec, "report": doc}
				}
			}
			break
		}
	}
	return jsonToolResult(map[string]any{
		"runtime":      rtStatus,
		"config":       cfg,
		"latestDoctor": latestDoctor,
		"records":      records,
	})
}

func handleEvidenceView(ctx context.Context, deps Dependencies, in evidenceViewInput) (*mcp.CallToolResult, any, error) {
	if id := strings.TrimSpace(in.RecordID); id != "" {
		rec, raw, err := deps.Evidence.ReadPayload(id)
		if err != nil {
			return nil, nil, err
		}
		if len(in.View) > 0 {
			return inspectEvidenceFileViaREA(ctx, deps, rec, in.View)
		}
		var payload any
		if err := json.Unmarshal(raw, &payload); err != nil {
			return nil, nil, fmt.Errorf("decode archived evidence %s: %w", id, err)
		}
		return jsonToolResult(map[string]any{"record": rec, "payload": payload})
	}
	evID := strings.TrimSpace(in.EvidenceID)
	if evID == "" {
		return nil, nil, errors.New("either recordId or evidenceId is required")
	}
	cfg, err := deps.Config.Load()
	if err != nil {
		return nil, nil, err
	}
	view := in.View
	if len(view) == 0 {
		view = map[string]any{"kind": "summary"}
	}
	callArgs := map[string]any{
		"source": map[string]any{"kind": "retained-evidence", "evidence_id": evID},
		"view":   view,
	}
	res, err := deps.Supervisor.CallMCPTool(ctx, cfg, "inspect_analysis_view", callArgs)
	if err != nil {
		return nil, nil, err
	}
	return jsonToolResult(res)
}

func inspectEvidenceFileViaREA(ctx context.Context, deps Dependencies, rec evidence.RecordSummary, view map[string]any) (*mcp.CallToolResult, any, error) {
	cfg, err := deps.Config.Load()
	if err != nil {
		return nil, nil, err
	}
	reqBytes, err := json.Marshal(map[string]any{
		"source": map[string]any{"kind": "evidence-file", "path": rec.EvidenceFile},
		"view":   view,
	})
	if err != nil {
		return nil, nil, err
	}
	cliRes, err := deps.Supervisor.RunCLI(ctx, cfg, []string{"inspect-analysis-view", string(reqBytes)})
	if err != nil {
		return nil, nil, err
	}
	var parsed any
	if err := json.Unmarshal(cliRes.Stdout, &parsed); err != nil {
		return nil, nil, fmt.Errorf("decode inspect-analysis-view result: %w", err)
	}
	return jsonToolResult(map[string]any{"record": rec, "view": parsed})
}

func handleCompareTargets(ctx context.Context, deps Dependencies, in compareInput) (*mcp.CallToolResult, any, error) {
	left, right := strings.TrimSpace(in.Left), strings.TrimSpace(in.Right)
	if left == "" || right == "" {
		return nil, nil, errors.New("both left and right target paths are required")
	}
	cfg, err := deps.Config.Load()
	if err != nil {
		return nil, nil, err
	}
	args := []string{"compare", left, right, "--json"}
	if p := strings.TrimSpace(in.Provider); p != "" {
		args = append(args, "--provider", p)
	}
	res, err := deps.Supervisor.RunCLI(ctx, cfg, args)
	if err != nil {
		return nil, nil, err
	}
	if !json.Valid(res.Stdout) {
		return nil, nil, errors.New("rea compare returned non-JSON output")
	}
	targetLabel := left + " vs " + right
	evID, summary, unknowns := extractEvidenceMetadata(res.Stdout, "rea_compare_targets", targetLabel)
	rec, err := deps.Evidence.Save(evidence.SaveInput{
		Tool:          "rea_compare_targets",
		Target:        targetLabel,
		Provider:      in.Provider,
		REAVersion:    res.Version,
		Status:        "completed",
		Summary:       summary,
		REAEvidenceID: evID,
		UnknownCount:  unknowns,
		Payload:       json.RawMessage(res.Stdout),
	})
	if err != nil {
		return nil, nil, err
	}
	var parsed any
	_ = json.Unmarshal(res.Stdout, &parsed)
	return jsonToolResult(map[string]any{
		"reaVersion": res.Version,
		"durationMs": res.DurationMS,
		"record":     rec,
		"result":     parsed,
	})
}

func extractEvidenceMetadata(raw []byte, toolName, target string) (string, string, int) {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return "", fmt.Sprintf("%s: %s", toolName, target), 0
	}
	evID, _ := obj["evidence_id"].(string)
	unknowns := 0
	if list, ok := obj["unknowns"].([]any); ok {
		unknowns = len(list)
	}
	if summary, ok := obj["summary"].(string); ok && strings.TrimSpace(summary) != "" {
		return evID, summary, unknowns
	}
	if status, ok := obj["status"].(string); ok && status != "" {
		return evID, fmt.Sprintf("%s (%s) — %s", toolName, status, target), unknowns
	}
	return evID, fmt.Sprintf("%s 完成：%s", toolName, target), unknowns
}
