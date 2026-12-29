package tools

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/xsec-labs/xsec-plugin-binary-analysis/sidecar/internal/config"
)

// The reports were written by rea doctor of REA 7.2.0, with and without a configured Ghidra.
func TestDecompilersReadsAREADoctorReport(t *testing.T) {
	for file, want := range map[string][]string{"doctor-ghidra.json": {"ghidra"}, "doctor-none.json": {}} {
		raw, err := os.ReadFile(filepath.Join("testdata", file))
		if err != nil {
			t.Fatal(err)
		}
		got, err := decompilers(raw)
		if err != nil || got == nil || !slices.Equal(got, want) {
			t.Errorf("%s: %v %v", file, got, err)
		}
	}
	// JADX reads no native programs, and Hopper shows up among the checks only.
	got, err := decompilers([]byte(`{"providerInspections":[{"id":"jadx","available":true}],"checks":[{"name":"hopper","ok":true}]}`))
	if err != nil || !slices.Equal(got, []string{"hopper"}) {
		t.Errorf("jadx and hopper: %v %v", got, err)
	}
}

func TestChangedSettingsForgetTheLastReport(t *testing.T) {
	dir := t.TempDir()
	store, err := config.NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	setup := &Setup{DataDir: dir, Config: store}
	report := filepath.Join(dir, doctorFile)
	save := func(cfg config.Config) (kept bool) {
		t.Helper()
		if err := os.WriteFile(report, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := setup.SaveConfig(cfg); err != nil {
			t.Fatal(err)
		}
		_, err := os.Stat(report)
		return err == nil
	}
	if save(config.Config{GhidraInstallDir: "/opt/ghidra"}) {
		t.Error("the report outlived a new Ghidra path")
	}
	if !save(config.Config{GhidraInstallDir: "/opt/ghidra"}) {
		t.Error("saving the same settings dropped the report")
	}
}
