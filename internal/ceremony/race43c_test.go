package ceremony

import (
	"runtime"
	"runtime/debug"
	"testing"
)

// TestRaceEnabled (task 43 C point 3; review of task 42 A, L1 of the
// second reviewer): raceEnabled, by which TestSwapWords checks fewer
// words, is true exactly when this test binary was built with -race, as
// its build settings record it (as raceBuild of the store tests).
// Swapped values or build constraints in race_on_test.go and
// race_off_test.go would make a run without the race detector check
// fewer words without a failure. The setting GOARCH shows that the
// settings are those of this build.
func TestRaceEnabled(t *testing.T) {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("no build information in the test binary")
	}
	race, arch := false, ""
	for _, s := range bi.Settings {
		switch s.Key {
		case "-race":
			race = s.Value == "true"
		case "GOARCH":
			arch = s.Value
		}
	}
	if arch != runtime.GOARCH {
		t.Fatalf("build settings with GOARCH %q, want %q", arch, runtime.GOARCH)
	}
	if raceEnabled != race {
		t.Fatalf("raceEnabled is %v, but the test binary was built with -race %v", raceEnabled, race)
	}
}
