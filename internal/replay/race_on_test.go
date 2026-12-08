//go:build race

package replay

// raceEnabled reports a build with the race detector, which slows
// CPU-bound code (R9's regex evaluation) by an order of magnitude.
const raceEnabled = true
