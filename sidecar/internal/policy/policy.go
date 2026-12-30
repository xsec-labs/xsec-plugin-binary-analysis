// Package policy decides which upstream REA tools the Agent may run through the workbench.
//
// The list is explicit on purpose. REA's own destructiveHint is not reliable (start_gdb_session and
// start_frida_session are not marked destructive), so a tool that is not named here is refused,
// including every tool a newer REA adds. Only static analysis is listed: nothing that executes a
// program, drives a device or browser, writes to a caller chosen path or changes REA settings.
package policy

import (
	"fmt"
	"sort"
	"strings"
)

var allowed = setOf(`
binary_session open_binary open_bundle_resources inspect_analysis_view inspect_analysis_settings
get_evidence_bundle get_navigation_context inspect_address_context list_unknowns record_unknown
update_unknown verify_unknown_resolution search_guidance guided_workflows read_guidance_section

address_name address_to_file_offset comment current_address current_document current_procedure
goto_address inline_comment list_bookmarks list_documents list_names list_procedures list_segments
list_strings next_address prev_address procedure_address procedure_assembly procedure_callees
procedure_callers procedure_info procedure_pseudo_code procedure_references read_bytes
read_function_instructions resolve_containing_procedure resolve_native_call_targets search_bytes
search_instructions search_procedures search_strings xrefs inspect_native_data_type
inspect_native_instruction inspect_native_load_image

analyze_function analyze_swift_types batch_decompile binary_overview find_xrefs_to_name get_call_graph
get_objc_classes get_objc_protocols inspect_native_api inspect_native_dispatch_metadata
inspect_procedure_hardware_instructions trace_call_path trace_feature trace_native_ui_action
trace_native_values

demangle_swift identify_native_toolchain inspect_apple_ips inspect_binary_hardening inspect_binary_layout
inspect_byte_entropy inspect_devicetree inspect_dwarf_units inspect_elf_debug_link inspect_elf_dependencies
inspect_elf_notes inspect_elf_unwind_ranges inspect_esp_nvs inspect_file_strings
inspect_firmware_architecture_candidates inspect_firmware_mmio inspect_firmware_vector_table
inspect_kernel_build_config inspect_kernel_module inspect_macho inspect_macho_function_starts
inspect_native_exports inspect_native_initializers inspect_pe_certificates inspect_pe_imports
inspect_pe_load_config inspect_pe_overlay inspect_pe_resources inspect_pe_unwind_ranges inspect_plist
inspect_recorded_crash inspect_signature inspect_uniffi_library inspect_windows_shortcut
inspect_with_objdump list_architectures

audit_release_exposure compare_wasm_interfaces decode_interface_builder inspect_apk_signature
inspect_artifact inspect_asset_catalog inspect_baml inspect_deb_package inspect_desktop_application
inspect_erlang_beam inspect_evm_interface inspect_go_binary inspect_gpu_code_objects
inspect_il2cpp_metadata inspect_keyed_archive inspect_labview_artifact inspect_maven_gradle_metadata
inspect_model_artifact inspect_nuget_nupkg inspect_oci_image_layout inspect_packet_capture
inspect_packet_fields inspect_signal_decoders decode_signal_recording inspect_python_pyc
inspect_python_wheel inspect_rust_binary inspect_sqlite_database inspect_v8_code_cache
inspect_vsix_package inspect_wasm_artifact inspect_yara_matches trace_dylib_resolution
inspect_pcap_capture inspect_pcap_client inspect_firmware_regions inspect_uefi_firmware
inspect_uefi_nvram identify_flutter_build inspect_dart_aot

compare_managed_members import_managed_reconstruction inspect_managed_artifact inspect_managed_members
inspect_managed_native_boundaries inventory_managed_features project_managed_application_graph
recover_protobuf_descriptors verify_managed_native_boundaries

decode_android_resources inspect_android_class inspect_android_jni_bindings inspect_android_method
inspect_android_package search_android_classes trace_android_references inspect_apktool_client

analyze_javascript_application reconcile_javascript_runtime inspect_electron_fuses
trace_javascript_semantics trace_application_feature inspect_api_contract inspect_evtx_archive
inspect_ntfs_journal inspect_playwright_trace inspect_web_network_capture compare_web_captures
compare_web_screenshots project_android_application_graph project_apple_application_graph
project_harmony_application_graph

build_call_path build_reconstruction_obligation_ledger cluster_artifacts compare_application_versions
compare_artifacts compare_bundles compare_functions compare_javascript_export_shapes
compare_process_captures compare_source_to_bundle compare_static_and_observed_endpoints
correlate_static_and_runtime evaluate_reconstruction_coverage find_changed_behavior
match_native_functions verify_reconstruction
`)

// forbiddenArguments would make an otherwise static tool execute something, write a file or reach a
// live process. They are refused as parameters of any tool.
var forbiddenArguments = setOf(`
executable command environment working_directory output_directory output_root snapshot_path
save_path overwrite cdp_endpoint pid
`)

// Allowed reports whether the workbench runs this upstream tool.
func Allowed(tool string) bool {
	_, ok := allowed[tool]
	return ok
}

// Names returns the allowed tool names in order.
func Names() []string {
	names := make([]string, 0, len(allowed))
	for name := range allowed {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Check refuses a tool that is not listed and arguments that step outside static analysis.
func Check(tool string, arguments map[string]any) error {
	if !Allowed(tool) {
		return fmt.Errorf("逆向工作台只开放静态分析，不能运行 %q。执行程序、调试、Frida、设备、浏览器、写出文件和改 REA 配置的工具都不开放；用 rea_catalog 查可用工具", tool)
	}
	// Only the tool's own parameters are checked: evidence passed as data carries fields with these names.
	for key := range arguments {
		if _, bad := forbiddenArguments[key]; bad {
			return fmt.Errorf("逆向工作台不接受参数 %q：它会执行程序、写出文件或连接运行中的进程", key)
		}
	}
	return nil
}

func setOf(words string) map[string]struct{} {
	set := map[string]struct{}{}
	for _, word := range strings.Fields(words) {
		set[word] = struct{}{}
	}
	return set
}
