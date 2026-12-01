//go:build !linux

package main

import "errors"

// hardenProcess: SilentSnake targets Linux only (silentsnake.yaml project.platform). Other
// platforms build for unit tests but refuse to run the API.
func hardenProcess() error {
	return errors.New("silentsnake-api runs on Linux only")
}
