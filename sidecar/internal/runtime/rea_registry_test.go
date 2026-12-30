package runtime

import "testing"

// Installing without naming a version must not follow npm latest: a newer REA is opt-in.
func TestUnnamedVersionInstallsTheCheckedRelease(t *testing.T) {
	for requested, want := range map[string]string{"": DefaultREAVersion, "  ": DefaultREAVersion, "latest": "latest", "7.1.0": "7.1.0"} {
		if got, err := normalizeRequestedSpec(requested); err != nil || got != want {
			t.Errorf("%q: %q %v, want %q", requested, got, err, want)
		}
	}
}
