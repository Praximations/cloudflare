//go:build race

package policy

// raceEnabled reports a build with the race detector, which slows regex
// matching 15-30x: the differential tests then check a sample.
const raceEnabled = true
