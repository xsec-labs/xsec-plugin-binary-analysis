package runtime

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	minNode22Minor = 23
	minNode22Patch = 4
	minNode24Minor = 22
	minNode24Patch = 1
	minNode26Major = 26
	minNode26Minor = 12
	minNode26Patch = 1
	nodeMajor22    = 22
	nodeMajor24    = 24
	semverParts    = 3
)

var exactSemverPattern = regexp.MustCompile(`^\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?$`)

// SemVer holds parsed major.minor.patch components.
type SemVer struct {
	Major int
	Minor int
	Patch int
	Raw   string
}

// ParseSemVer parses a version string with an optional leading "v".
func ParseSemVer(raw string) (SemVer, error) {
	cleaned := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "v"))
	core := cleaned
	if idx := strings.IndexAny(core, "-+"); idx >= 0 {
		core = core[:idx]
	}
	parts := strings.Split(core, ".")
	if len(parts) != semverParts {
		return SemVer{}, fmt.Errorf("invalid semver %q", raw)
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil || major < 0 {
		return SemVer{}, fmt.Errorf("invalid major version in %q", raw)
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil || minor < 0 {
		return SemVer{}, fmt.Errorf("invalid minor version in %q", raw)
	}
	patch, err := strconv.Atoi(parts[2])
	if err != nil || patch < 0 {
		return SemVer{}, fmt.Errorf("invalid patch version in %q", raw)
	}
	return SemVer{Major: major, Minor: minor, Patch: patch, Raw: cleaned}, nil
}

// IsCompatibleNodeVersion validates Node.js against REA's engine range:
// ^22.23.4 || ^24.22.1 || >=26.12.1.
func IsCompatibleNodeVersion(v SemVer) bool {
	if v.Major == nodeMajor22 {
		return compareMinorPatch(v, minNode22Minor, minNode22Patch) >= 0
	}
	if v.Major == nodeMajor24 {
		return compareMinorPatch(v, minNode24Minor, minNode24Patch) >= 0
	}
	if v.Major > minNode26Major {
		return true
	}
	if v.Major == minNode26Major {
		return compareMinorPatch(v, minNode26Minor, minNode26Patch) >= 0
	}
	return false
}

// ValidateExactPackageVersion ensures an explicit rea-agents version pin is valid.
func ValidateExactPackageVersion(raw string) (string, error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "v"))
	if !exactSemverPattern.MatchString(trimmed) {
		return "", fmt.Errorf("invalid rea-agents version %q: expected exact SemVer (e.g. 7.1.0)", raw)
	}
	return trimmed, nil
}

// NodeRequirementText returns REA's documented Node.js engine range.
func NodeRequirementText() string {
	return "^22.23.4 || ^24.22.1 || >=26.12.1"
}

func compareMinorPatch(v SemVer, minMinor, minPatch int) int {
	if v.Minor != minMinor {
		return v.Minor - minMinor
	}
	return v.Patch - minPatch
}
