package policy

import "testing"

func TestCheckRefusesToolsThatExecuteOrWrite(t *testing.T) {
	for _, tool := range []string{
		"capture_process_scenario", "start_gdb_session", "start_frida_session", "execute_rizin_command",
		"install_adb_package", "extract_artifact", "export_evidence_bundle", "update_analysis_settings",
		"start_build_computer", "a_tool_added_by_a_newer_rea",
	} {
		if err := Check(tool, nil); err == nil {
			t.Errorf("%s was accepted", tool)
		}
	}
	if err := Check("open_binary", map[string]any{"path": "/a", "snapshot_path": "/b"}); err == nil {
		t.Error("open_binary accepted a snapshot_path")
	}
	// Evidence passed as data carries fields such as environment; only the tool's parameters are checked.
	if err := Check("compare_functions", map[string]any{"left": map[string]any{"environment": nil}}); err != nil {
		t.Errorf("evidence argument was refused: %v", err)
	}
}
