//go:build !unix

package fleet

import "os/exec"

// killGroupOnCancel keeps exec's default cancellation (kill the command
// only): process groups are unix-only.
func killGroupOnCancel(*exec.Cmd) {}
