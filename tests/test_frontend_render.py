"""Renders the binary-analysis frontend in headless Chrome with host theme tokens.

Each view (samples, explorer, debug, advanced) is mounted the way the Desktop
WebView mounts a frontend: the host theme variables are set on the root
element, the page body holds one <main data-xsec-plugin-root>, and the module
is activated with a fake host. The colours the frontend resolves are checked
against the light and dark token sets in tests/frontend_render/host-theme.json.
When BA_FRONTEND_SHOTS_DIR is set, one screenshot per view and theme is written
there as binary-<view>-<theme>.png.
"""

import html
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import unittest
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
HARNESS = "/tests/frontend_render/harness.html"
TOKENS = ROOT / "tests" / "frontend_render" / "host-theme.json"
VIEWS = ("samples", "explorer", "debug", "advanced")
THEMES = ("light", "dark")
WINDOW_SIZE = "960,720"
REPORT = re.compile(r'<pre id="report"[^>]*>(.*?)</pre>', re.S)


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002 - base-class signature
        return


def find_chrome():
    for candidate in (
        os.environ.get("CHROME_BIN"),
        "google-chrome",
        "google-chrome-stable",
        "chromium",
        "chromium-browser",
    ):
        if candidate and (found := shutil.which(candidate)):
            return found
    return None


def rgb(hex_color):
    value = hex_color.lstrip("#")
    red, green, blue = (int(value[i : i + 2], 16) for i in (0, 2, 4))
    return f"rgb({red}, {green}, {blue})"


def relative_luminance(hex_color):
    value = hex_color.lstrip("#")
    channels = []
    for i in (0, 2, 4):
        channel = int(value[i : i + 2], 16) / 255
        if channel <= 0.03928:
            channels.append(channel / 12.92)
        else:
            channels.append(((channel + 0.055) / 1.055) ** 2.4)
    red, green, blue = channels
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue


def contrast(first, second):
    lighter, darker = sorted((relative_luminance(first), relative_luminance(second)), reverse=True)
    return (lighter + 0.05) / (darker + 0.05)


class FrontendRenderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.chrome = find_chrome()
        if cls.chrome is None:
            if os.environ.get("CI"):
                raise AssertionError("Chrome is required in CI to render the binary-analysis frontend")
            raise unittest.SkipTest("Chrome not found; set CHROME_BIN to run the frontend render tests")
        cls.tokens = json.loads(TOKENS.read_text(encoding="utf-8"))
        cls.shots_dir = Path(os.environ["BA_FRONTEND_SHOTS_DIR"]).resolve() if os.environ.get("BA_FRONTEND_SHOTS_DIR") else None
        if cls.shots_dir is not None:
            cls.shots_dir.mkdir(parents=True, exist_ok=True)
        handler = partial(QuietHandler, directory=str(ROOT))
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        cls.base_url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def render(self, theme, view, shot=None):
        with tempfile.TemporaryDirectory() as profile:
            command = [
                self.chrome,
                "--headless=new",
                "--no-sandbox",
                "--disable-gpu",
                "--hide-scrollbars",
                "--no-first-run",
                "--no-default-browser-check",
                f"--user-data-dir={profile}",
                f"--window-size={WINDOW_SIZE}",
                "--virtual-time-budget=8000",
                "--dump-dom",
            ]
            if shot is not None:
                command.append(f"--screenshot={shot}")
            command.append(f"{self.base_url}{HARNESS}?theme={theme}&view={view}")
            completed = subprocess.run(command, capture_output=True, text=True, timeout=120, check=False)
        self.assertEqual(completed.returncode, 0, completed.stderr[-2000:])
        match = REPORT.search(completed.stdout)
        self.assertIsNotNone(match, "the harness did not write its report")
        return json.loads(html.unescape(match.group(1)))

    def assert_view(self, view, report, tokens):
        self.assertIsNone(report["error"])
        # The page owns its title; the host adds no header around it.
        self.assertEqual(report["title"], "二进制分析")
        # The host root is the only <main>; the plugin must not nest another.
        self.assertEqual(report["mains"], 1)
        if view != "explorer":  # the explorer has no primary action
            # Primary fill is the text-accent token; its label is on-accent.
            self.assertEqual(report["primaryBackground"], rgb(tokens["text-accent"]))
            self.assertEqual(report["primaryColor"], rgb(tokens["on-accent"]))
            self.assertGreaterEqual(contrast(tokens["on-accent"], tokens["text-accent"]), 4.5)
        # Text and the focus ring use accent, never text-accent.
        self.assertEqual(report["accentVar"], tokens["accent"])
        self.assertEqual(report["focusVar"], tokens["focus"])
        if view == "samples":
            self.assertEqual(report["samples"], 1)
            self.assertIn("开始分析", report["buttons"])
            self.assertEqual(report["accentTextColor"], rgb(tokens["accent"]))
            self.assertGreaterEqual(contrast(tokens["accent"], tokens["content-surface"]), 4.5)
        elif view == "explorer":
            self.assertEqual(report["rows"], 2)
            self.assertIn("调试", report["buttons"])
        elif view == "debug":
            self.assertIn("刷新调试快照", report["buttons"])
        elif view == "advanced":
            self.assertIn("提交 Host 操作", report["buttons"])

    def test_initial_samples_error_keeps_shell_and_allows_retry(self):
        report = self.render("light", "samples-error")
        self.assertIsNone(report["error"])
        self.assertEqual(report["title"], "二进制分析")
        self.assertIn("模拟样本列表读取失败", report["initialStatus"])
        self.assertIn("重试读取样本", report["initialButtons"])
        self.assertEqual(report["samples"], 1)

    def test_every_view_renders_with_light_and_dark_host_tokens(self):
        for theme in THEMES:
            for view in VIEWS:
                with self.subTest(theme=theme, view=view):
                    shot = None
                    if self.shots_dir is not None:
                        shot = self.shots_dir / f"binary-{view}-{theme}.png"
                    report = self.render(theme, view, shot)
                    self.assert_view(view, report, self.tokens[theme])
                    if shot is not None:
                        self.assertTrue(shot.is_file())


if __name__ == "__main__":
    unittest.main()
