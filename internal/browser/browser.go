// Package browser opens login URLs in the user's browser.
package browser

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
)

// Open opens a URL with $BROWSER, or the platform's opener: open on macOS,
// xdg-open on Linux and the BSDs, and the URL protocol handler on Windows.
func Open(url string) error {
	if b := os.Getenv("BROWSER"); b != "" {
		return exec.CommandContext(context.Background(), b, url).Start() //nolint:gosec // the user's own $BROWSER
	}
	switch runtime.GOOS {
	case "darwin":
		return exec.CommandContext(context.Background(), "open", url).Start() //nolint:gosec // URL from the configured CA
	case "linux", "freebsd", "openbsd", "netbsd":
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return errors.New("no display")
		}
		return exec.CommandContext(context.Background(), "xdg-open", url).Start() //nolint:gosec // URL from the configured CA
	case "windows":
		// The URL goes to the default browser as one argument; cmd's start
		// would split it at & and other shell characters.
		return exec.CommandContext(context.Background(), "rundll32.exe", "url.dll,FileProtocolHandler", url).Start() //nolint:gosec // URL from the configured CA
	}
	return errors.New("no browser opener for " + runtime.GOOS)
}
