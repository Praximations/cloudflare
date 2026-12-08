package testenv

import (
	"fmt"
	"os"
	"runtime"
	"testing"
	"time"
)

// leakWait is how long Main lets goroutines wind down after the tests.
const leakWait = 10 * time.Second

// Main runs the package's tests (call it from TestMain) and then checks
// that every Env was torn down without leaking goroutines: once the tests
// passed, the number of goroutines must fall back to what it was before
// them, or Main prints every goroutine's stack and exits with status 1.
func Main(m *testing.M) {
	base := runtime.NumGoroutine()
	code := m.Run()
	if code == 0 {
		if err := waitGoroutines(base, leakWait); err != nil {
			fmt.Fprintln(os.Stderr, err)
			code = 1
		}
	}
	os.Exit(code)
}

// waitGoroutines waits until at most base goroutines run.
func waitGoroutines(base int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		n := runtime.NumGoroutine()
		if n <= base {
			return nil
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			buf = buf[:runtime.Stack(buf, true)]
			return fmt.Errorf("testenv: %d goroutines still run after the tests, %d before them (leak):\n%s", n, base, buf)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
