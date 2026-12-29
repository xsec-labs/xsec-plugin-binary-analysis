package envbuilder

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/config"
)

const (
	envRootDirName   = "env"
	homeDirName      = "home"
	cacheDirName     = "cache"
	npmCacheDirName  = "npm-cache"
	tmpDirName       = "tmp"
	dirPerm          = 0o700
	windowsSysRoot   = `C:\Windows`
	windowsSys32Path = `C:\Windows\System32`
)

// Options defines inputs for building a controlled child environment.
type Options struct {
	DataDir string
	NodeBin string
	Config  config.Config
	Extra   map[string]string
}

// Build constructs an explicit environment slice for Node/REA child processes.
// It operates safely under xSec Desktop's env_clear isolation.
func Build(opts Options) ([]string, error) {
	dirs, err := ensureEnvDirs(opts.DataDir)
	if err != nil {
		return nil, err
	}
	values := baseEnvMap(dirs)
	propagateProxyEnv(values)
	applyConfigEnv(values, opts.Config)
	values["PATH"] = buildPath(opts.NodeBin, opts.Config)
	for k, v := range opts.Extra {
		if strings.TrimSpace(k) != "" {
			values[k] = v
		}
	}
	return flattenEnv(values), nil
}

type envDirs struct {
	home     string
	cache    string
	npmCache string
	tmp      string
}

func ensureEnvDirs(dataDir string) (envDirs, error) {
	base := filepath.Join(dataDir, envRootDirName)
	dirs := envDirs{
		home:     filepath.Join(base, homeDirName),
		cache:    filepath.Join(base, cacheDirName),
		npmCache: filepath.Join(base, npmCacheDirName),
		tmp:      filepath.Join(base, tmpDirName),
	}
	for _, dir := range []string{dirs.home, dirs.cache, dirs.npmCache, dirs.tmp} {
		if err := os.MkdirAll(dir, dirPerm); err != nil {
			return envDirs{}, fmt.Errorf("envbuilder: create %s: %w", dir, err)
		}
	}
	return dirs, nil
}

func baseEnvMap(dirs envDirs) map[string]string {
	values := map[string]string{
		"HOME":             dirs.home,
		"XDG_CACHE_HOME":   dirs.cache,
		"npm_config_cache": dirs.npmCache,
		"TMPDIR":           dirs.tmp,
		"TEMP":             dirs.tmp,
		"TMP":              dirs.tmp,
		"NO_COLOR":         "1",
		"CI":               "1",
	}
	if runtime.GOOS == "windows" {
		values["USERPROFILE"] = dirs.home
		values["LOCALAPPDATA"] = dirs.cache
		values["APPDATA"] = dirs.home
		sysRoot := os.Getenv("SystemRoot")
		if sysRoot == "" {
			sysRoot = windowsSysRoot
		}
		values["SystemRoot"] = sysRoot
		values["COMSPEC"] = filepath.Join(sysRoot, "System32", "cmd.exe")
	}
	return values
}

func propagateProxyEnv(values map[string]string) {
	names := []string{
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
		"http_proxy", "https_proxy", "all_proxy", "no_proxy",
		"NODE_USE_ENV_PROXY", "XSEC_SOCKS5_PROXY",
		// Behind a TLS inspecting proxy npm needs the company certificate.
		"NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "SSL_CERT_DIR",
	}
	for _, name := range names {
		if v := os.Getenv(name); v != "" {
			values[name] = v
		}
	}
}

func applyConfigEnv(values map[string]string, cfg config.Config) {
	setIfNonEmpty(values, "GHIDRA_INSTALL_DIR", cfg.GhidraInstallDir)
	setIfNonEmpty(values, "JAVA_HOME", cfg.JavaHome)
	setIfNonEmpty(values, "REA_JADX_MCP_JAR", cfg.JadxMCPJar)
	setIfNonEmpty(values, "REA_IDA_MCP_CONFIG", cfg.IDAPath)
	setIfNonEmpty(values, "HOPPER_LAUNCHER_PATH", cfg.HopperPath)
	setIfNonEmpty(values, "npm_config_registry", cfg.NpmRegistry)
}

func setIfNonEmpty(values map[string]string, key, value string) {
	if strings.TrimSpace(value) != "" {
		values[key] = value
	}
}

func buildPath(nodeBin string, cfg config.Config) string {
	var parts []string
	seen := map[string]struct{}{}
	add := func(dir string) {
		trimmed := strings.TrimSpace(dir)
		if trimmed == "" {
			return
		}
		if _, dup := seen[trimmed]; dup {
			return
		}
		seen[trimmed] = struct{}{}
		parts = append(parts, trimmed)
	}
	if nodeBin != "" {
		add(filepath.Dir(nodeBin))
	}
	if cfg.JavaHome != "" {
		add(filepath.Join(cfg.JavaHome, "bin"))
	}
	for _, existing := range filepath.SplitList(os.Getenv("PATH")) {
		add(existing)
	}
	for _, std := range standardSystemPaths() {
		add(std)
	}
	return strings.Join(parts, string(os.PathListSeparator))
}

func standardSystemPaths() []string {
	if runtime.GOOS == "windows" {
		return []string{windowsSys32Path, windowsSysRoot}
	}
	if runtime.GOOS == "darwin" {
		return []string{"/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"}
	}
	return []string{"/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"}
}

func flattenEnv(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+values[k])
	}
	return out
}
