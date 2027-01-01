package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

const (
	configFileName     = "config.json"
	dirPerm            = 0o700
	filePerm           = 0o600
	DefaultTimeoutSecs = 1800
	MinTimeoutSecs     = 15
	MaxTimeoutSecs     = 1800
	DefaultNpmRegistry = "https://registry.npmjs.org"
	DefaultNodeDistURL = "https://nodejs.org/dist"
)

// Config stores user-managed toolchain paths and runtime preferences in PLUGIN_DATA.
type Config struct {
	NodePath         string `json:"nodePath,omitempty"`
	NpmPath          string `json:"npmPath,omitempty"`
	NpmRegistry      string `json:"npmRegistry,omitempty"`
	NodeDistBaseURL  string `json:"nodeDistBaseUrl,omitempty"`
	PinnedREAVersion string `json:"pinnedReaVersion,omitempty"`
	GhidraInstallDir string `json:"ghidraInstallDir,omitempty"`
	JavaHome         string `json:"javaHome,omitempty"`
	IDAPath          string `json:"idaPath,omitempty"`
	HopperPath       string `json:"hopperPath,omitempty"`
	JadxMCPJar       string `json:"jadxMcpJar,omitempty"`
	TimeoutSeconds   int    `json:"timeoutSeconds,omitempty"`
}

// Store reads and writes Config atomically under PLUGIN_DATA.
type Store struct {
	path string
}

// NewStore binds a Config store to dataDir/config.json.
func NewStore(dataDir string) (*Store, error) {
	trimmed := strings.TrimSpace(dataDir)
	if trimmed == "" {
		return nil, errors.New("config: data directory is required")
	}
	return &Store{path: filepath.Join(trimmed, configFileName)}, nil
}

// Load returns the persisted Config, or an empty Config if not yet saved.
func (s *Store) Load() (Config, error) {
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return Config{}, nil
	}
	if err != nil {
		return Config{}, fmt.Errorf("config: read %s: %w", s.path, err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("config: decode %s: %w", s.path, err)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Save validates and atomically writes cfg to disk.
func (s *Store) Save(cfg Config) (Config, error) {
	normalized := cfg.Normalized()
	if err := normalized.Validate(); err != nil {
		return Config{}, err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), dirPerm); err != nil {
		return Config{}, fmt.Errorf("config: create dir: %w", err)
	}
	encoded, err := json.MarshalIndent(normalized, "", "  ")
	if err != nil {
		return Config{}, fmt.Errorf("config: encode: %w", err)
	}
	encoded = append(encoded, '\n')
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, encoded, filePerm); err != nil {
		return Config{}, fmt.Errorf("config: write temp: %w", err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return Config{}, fmt.Errorf("config: commit: %w", err)
	}
	return normalized, nil
}

// Normalized trims whitespace from string fields.
func (c Config) Normalized() Config {
	return Config{
		NodePath:         strings.TrimSpace(c.NodePath),
		NpmPath:          strings.TrimSpace(c.NpmPath),
		NpmRegistry:      strings.TrimRight(strings.TrimSpace(c.NpmRegistry), "/"),
		NodeDistBaseURL:  strings.TrimRight(strings.TrimSpace(c.NodeDistBaseURL), "/"),
		PinnedREAVersion: strings.TrimSpace(c.PinnedREAVersion),
		GhidraInstallDir: strings.TrimSpace(c.GhidraInstallDir),
		JavaHome:         strings.TrimSpace(c.JavaHome),
		IDAPath:          strings.TrimSpace(c.IDAPath),
		HopperPath:       strings.TrimSpace(c.HopperPath),
		JadxMCPJar:       strings.TrimSpace(c.JadxMCPJar),
		TimeoutSeconds:   c.TimeoutSeconds,
	}
}

// Validate checks field bounds and rejects unsafe values.
func (c Config) Validate() error {
	paths := map[string]string{
		"nodePath": c.NodePath, "npmPath": c.NpmPath,
		"ghidraInstallDir": c.GhidraInstallDir, "javaHome": c.JavaHome,
		"idaPath": c.IDAPath, "hopperPath": c.HopperPath, "jadxMcpJar": c.JadxMCPJar,
	}
	for name, value := range paths {
		if strings.ContainsRune(value, '\x00') {
			return fmt.Errorf("config: %s contains NUL byte", name)
		}
	}
	if err := validateOptionalHTTPURL("npmRegistry", c.NpmRegistry); err != nil {
		return err
	}
	if err := validateOptionalHTTPURL("nodeDistBaseUrl", c.NodeDistBaseURL); err != nil {
		return err
	}
	if c.TimeoutSeconds != 0 && (c.TimeoutSeconds < MinTimeoutSecs || c.TimeoutSeconds > MaxTimeoutSecs) {
		return fmt.Errorf("config: timeoutSeconds must be between %d and %d", MinTimeoutSecs, MaxTimeoutSecs)
	}
	return nil
}

// EffectiveTimeout returns TimeoutSeconds or DefaultTimeoutSecs.
func (c Config) EffectiveTimeout() int {
	if c.TimeoutSeconds > 0 {
		return c.TimeoutSeconds
	}
	return DefaultTimeoutSecs
}

// EffectiveNpmRegistry returns NpmRegistry or DefaultNpmRegistry.
func (c Config) EffectiveNpmRegistry() string {
	if c.NpmRegistry != "" {
		return c.NpmRegistry
	}
	return DefaultNpmRegistry
}

// EffectiveNodeDistBaseURL returns NodeDistBaseURL or DefaultNodeDistURL.
func (c Config) EffectiveNodeDistBaseURL() string {
	if c.NodeDistBaseURL != "" {
		return c.NodeDistBaseURL
	}
	return DefaultNodeDistURL
}

func validateOptionalHTTPURL(field, raw string) error {
	if raw == "" {
		return nil
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("config: %s must be a valid HTTP(S) URL", field)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" && scheme != "http" {
		return fmt.Errorf("config: %s must use http or https", field)
	}
	return nil
}
