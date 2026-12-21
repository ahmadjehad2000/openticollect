//go:build !windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
)

// Running as a system service is built in on Windows only. Elsewhere use
// systemd, launchd or Docker, which run the plain binary as it is.

func isWindowsService() bool { return false }

func runService(func(context.Context) error) error {
	return errors.New("not running under the Windows service manager")
}

func serviceCommand([]string) int {
	fmt.Fprintln(os.Stderr, "openticollect service: this command is for Windows. On Linux and macOS run the binary "+
		"under systemd or launchd, or use the Docker image, which restarts it for you.")
	return 2
}
