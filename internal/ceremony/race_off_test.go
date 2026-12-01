//go:build !race

package ceremony

// raceEnabled reports whether the tests run with the race detector,
// under which TestSwapWords checks fewer words.
const raceEnabled = false
