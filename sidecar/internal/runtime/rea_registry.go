package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const maxNpmErrorTail = 400

type registryVersionMeta struct {
	Version string `json:"version"`
	Dist    struct {
		Integrity string `json:"integrity"`
		Tarball   string `json:"tarball"`
	} `json:"dist"`
}

func (m *Manager) runtimeRoot() string { return filepath.Join(m.dataDir, reaRuntimeDirName) }
func (m *Manager) versionDir(v string) string {
	return filepath.Join(m.runtimeRoot(), reaVersionsDirName, v)
}
func (m *Manager) reaPackageDir(v string) string {
	return filepath.Join(m.versionDir(v), "node_modules", reaPackageName)
}
func (m *Manager) reaScriptPath(v string) string {
	return filepath.Join(m.reaPackageDir(v), "scripts", "rea.mjs")
}

func (m *Manager) readCurrentLocked() (reaCurrentRecord, bool, error) {
	raw, err := os.ReadFile(filepath.Join(m.runtimeRoot(), reaCurrentFileName))
	if errors.Is(err, os.ErrNotExist) {
		return reaCurrentRecord{}, false, nil
	}
	if err != nil {
		return reaCurrentRecord{}, false, fmt.Errorf("read current REA record: %w", err)
	}
	var rec reaCurrentRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return reaCurrentRecord{}, false, fmt.Errorf("decode current REA record: %w", err)
	}
	return rec, rec.ActiveVersion != "", nil
}

func (m *Manager) listInstalledVersionsLocked() []string {
	entries, err := os.ReadDir(filepath.Join(m.runtimeRoot(), reaVersionsDirName))
	if err != nil {
		return []string{}
	}
	versions := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() && verifyInstalledREAPackage(m.reaPackageDir(entry.Name()), entry.Name()) == nil {
			versions = append(versions, entry.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(versions)))
	return versions
}

func normalizeRequestedSpec(requested string) (string, error) {
	spec := strings.TrimSpace(requested)
	switch spec {
	case "":
		return DefaultREAVersion, nil
	case "latest":
		return "latest", nil
	}
	return ValidateExactPackageVersion(spec)
}

func fetchRegistryVersion(ctx context.Context, registry, spec string) (registryVersionMeta, error) {
	url := fmt.Sprintf("%s/%s/%s", strings.TrimRight(registry, "/"), reaPackageName, spec)
	reqCtx, cancel := context.WithTimeout(ctx, registryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return registryVersionMeta{}, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return registryVersionMeta{}, fmt.Errorf("query npm registry %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return registryVersionMeta{}, fmt.Errorf("query npm registry %s: HTTP %d", url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRegistryBytes))
	if err != nil {
		return registryVersionMeta{}, err
	}
	var meta registryVersionMeta
	if err := json.Unmarshal(body, &meta); err != nil {
		return registryVersionMeta{}, fmt.Errorf("decode npm registry response: %w", err)
	}
	if _, err := ValidateExactPackageVersion(meta.Version); err != nil {
		return registryVersionMeta{}, err
	}
	return meta, nil
}

func verifyInstalledREAPackage(pkgDir, expectedVersion string) error {
	raw, err := os.ReadFile(filepath.Join(pkgDir, "package.json"))
	if err != nil {
		return fmt.Errorf("rea-agents@%s package.json missing: %w", expectedVersion, err)
	}
	var pkg struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(raw, &pkg); err != nil {
		return fmt.Errorf("invalid rea-agents package.json: %w", err)
	}
	if pkg.Name != reaPackageName || pkg.Version != expectedVersion {
		return fmt.Errorf("installed package mismatch: got %s@%s, want %s@%s", pkg.Name, pkg.Version, reaPackageName, expectedVersion)
	}
	for _, rel := range []string{filepath.Join("scripts", "rea.mjs"), filepath.Join("dist", "mcp", "main.js")} {
		if !fileExists(filepath.Join(pkgDir, rel)) {
			return fmt.Errorf("rea-agents@%s missing runtime file %s", expectedVersion, rel)
		}
	}
	return nil
}

func trimTail(s string) string {
	cleaned := strings.TrimSpace(s)
	if len(cleaned) <= maxNpmErrorTail {
		return cleaned
	}
	return "…" + cleaned[len(cleaned)-maxNpmErrorTail:]
}
