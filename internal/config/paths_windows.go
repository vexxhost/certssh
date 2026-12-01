//go:build windows

package config

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

func defaultStateDir() string {
	if d := os.Getenv("LOCALAPPDATA"); d != "" {
		return filepath.Join(d, "certssh")
	}
	return filepath.Join(home(), "AppData", "Local", "certssh")
}

// defaultSocket is \\.\pipe\certssh-<user SID>. A managed agent puts it in
// the user's SSH_AUTH_SOCK, so ssh and the agent agree on the pipe for every
// user without per-user configuration. The SID keeps the name ASCII: Windows
// OpenSSH reads SSH_AUTH_SOCK in the ANSI code page but decodes it as UTF-8,
// so a user name such as Müller would name a pipe that does not exist.
func defaultSocket() string {
	return `\\.\pipe\certssh-` + userID()
}

func userID() string {
	if u, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil {
		return u.User.Sid.String()
	}
	// Without a token there is no SID; keep only ASCII letters and digits.
	return strings.Map(func(r rune) rune {
		if r < 0x80 && (r == '-' || r == '_' || ('0' <= r && r <= '9') || ('a' <= r && r <= 'z') || ('A' <= r && r <= 'Z')) {
			return r
		}
		return -1
	}, os.Getenv("USERNAME"))
}

// ProgramData is the machine-wide data directory, %ProgramData%.
func ProgramData() string {
	if d := os.Getenv("ProgramData"); d != "" {
		return d
	}
	return `C:\ProgramData`
}

func defaultSystemPath() string {
	return filepath.Join(ProgramData(), "certssh", "config.yaml")
}

// defaultSystemKnownHosts is where Windows OpenSSH reads global known hosts.
func defaultSystemKnownHosts() string {
	return filepath.Join(ProgramData(), "ssh", "ssh_known_hosts")
}
