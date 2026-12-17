//go:build !unix

package api

import "os"

// openTokenFile opens path for reading and refuses anything but a regular
// file (checked again on the open file: it may have been replaced since
// readTokenFile's Stat). Without unix FIFOs there is nothing to open
// without blocking.
func openTokenFile(path string) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = errNotRegular
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
