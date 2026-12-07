import json
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
FRONTEND = "com.xsec.desktop/frontend/index.js"
# Snapshot of the host's theme variables (go/internal/app/webplugins.go themeVars),
# light and dark. Regenerate it when the host token set changes.
TOKENS = ROOT / "tests" / "frontend_render" / "host-theme.json"
EXPECTED_TOOLS = {
    "binary_sample_import": "binary.sample.import",
    "binary_samples_list": "binary.analysis.read",
    "binary_analysis_start": "binary.analysis.read",
    "binary_job_get": "binary.analysis.read",
    "binary_sample_info": "binary.analysis.read",
    "binary_functions_list": "binary.analysis.read",
    "binary_strings_list": "binary.analysis.read",
    "binary_imports_list": "binary.analysis.read",
    "binary_disassemble": "binary.analysis.read",
    "binary_cfg": "binary.analysis.read",
    "binary_references_list": "binary.analysis.read",
    "binary_decompile": "binary.analysis.read",
    "binary_annotation_upsert": "binary.analysis.read",
    "binary_evidence_create": "binary.analysis.read",
    "binary_debug_launch": "debugger.control",
    "binary_debug_attach": "debugger.control",
    "binary_debug_control": "debugger.control",
    "binary_debug_snapshot": "debugger.read",
    "binary_debug_write": "debugger.write",
    "binary_patch_draft": "binary.patch.export",
    "binary_patch_export": "binary.patch.export",
    "binary_sign_configure": "binary.sign",
}


class FrontendContractTests(unittest.TestCase):
    def test_frontend_and_agent_bind_every_mcp_tool_to_its_capability(self):
        manifest = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))
        extension = manifest["extensions"]["com.xsec.desktop"]
        methods = extension["frontendApi"]["methods"]
        bindings = {value["mcpTool"]: value for value in methods.values()}
        self.assertEqual(set(bindings), set(EXPECTED_TOOLS))
        self.assertEqual(len(methods), len(EXPECTED_TOOLS))
        for tool, capability in EXPECTED_TOOLS.items():
            self.assertEqual(bindings[tool]["capability"], capability)
            self.assertEqual(bindings[tool]["binding"], "context")
            self.assertEqual(bindings[tool]["mcpServer"], "binary-analysis")
        agent_tools = extension["contributes"]["agentTools"]
        self.assertEqual({item["mcpTool"] for item in agent_tools.values()}, set(EXPECTED_TOOLS))
        entrypoint = extension["entrypoints"]["frontend"].removeprefix("./")
        self.assertTrue((ROOT / entrypoint).is_file())
        # The executable is an MCP stdio server that the Factory builds and
        # packages per platform (bin/binary-analysis-mcp.exe on Windows). It
        # is launched through mcp.json, not as a Desktop plugin sidecar.
        self.assertNotIn("sidecar", extension["entrypoints"])
        mcp = json.loads((ROOT / "mcp.json").read_text(encoding="utf-8"))
        server = mcp["mcpServers"]["binary-analysis"]
        self.assertEqual(server["type"], "stdio")
        self.assertEqual(server["command"], "./bin/binary-analysis-mcp")
        self.assertEqual(server["cwd"], "${PLUGIN_DATA}")

    def test_frontend_host_requests_are_literal_and_declared(self):
        manifest = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))
        methods = manifest["extensions"]["com.xsec.desktop"]["frontendApi"]["methods"]
        source = (ROOT / FRONTEND).read_text(encoding="utf-8")
        requested = re.findall(r'host\.request\(\s*"([^"]+)"', source)
        # The Desktop validator only accepts literal method names.
        self.assertEqual(source.count("host.request("), len(requested))
        self.assertEqual(set(requested), set(methods))

    def test_frontend_styles_use_host_tokens_and_documented_rules(self):
        source = (ROOT / FRONTEND).read_text(encoding="utf-8")
        pushed = set(json.loads(TOKENS.read_text(encoding="utf-8"))["light"])
        self.assertLessEqual(set(re.findall(r"--xsec-([a-z0-9-]+)", source)), pushed)
        # text-accent is a solid fill (docs/plugins/agent-handover.md); text and the focus ring use accent.
        fill_lines = [line for line in source.splitlines() if "var(--xsec-text-accent" in line]
        self.assertEqual(len(fill_lines), 1)
        self.assertIn("--fill:", fill_lines[0])
        # A var() inside oklch(from ...) fails in older WebViews.
        self.assertNotIn("oklch(from", source)
        self.assertNotIn("--info", source)
        # The host root is the only <main>; the plugin must not create another.
        self.assertIsNone(re.search(r'\bel\(\s*"main"', source))
        styles = re.search(r"style\.textContent = `(.*?)`", source, re.S)
        self.assertIsNotNone(styles)
        # Colours come from host tokens. Only the --ba-fb-* fallbacks and the select
        # chevron (a data URI, which cannot read CSS variables) may be literal.
        css = re.sub(r'url\("data:[^"]*"\)', "", styles.group(1))
        css = re.sub(r"--ba-fb-[a-z]+:#[0-9a-fA-F]{3,8}", "", css)
        self.assertIsNone(re.search(r"#[0-9a-fA-F]{3,8}\b|\b(?:rgba?|hsla?|oklch|oklab)\(", css))


if __name__ == "__main__":
    unittest.main()
