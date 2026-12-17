//go:build unix

package api

import (
	"os"
	"syscall"
)

// openTokenFile opens path for reading and refuses anything but a regular
// file, without blocking: a FIFO swapped in after readTokenFile's Stat
// opens at once with O_NONBLOCK (no wait for a writer) and is refused by
// the fstat of the open file. The regular file is then put back in
// blocking mode and read normally.
func openTokenFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = errNotRegular
	}
	if err == nil {
		err = setBlocking(f)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// setBlocking clears O_NONBLOCK on f (a regular file: never in the
// runtime poller).
func setBlocking(f *os.File) error {
	rc, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := rc.Control(func(fd uintptr) { serr = syscall.SetNonblock(int(fd), false) }); err != nil {
		return err
	}
	return serr
}
