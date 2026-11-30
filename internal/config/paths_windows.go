//go:build windows

package config

import (
	"os"
	"os/user"
	"path/filepath"
	"strings"
)

func defaultStateDir() string {
	if d := os.Getenv("LOCALAPPDATA"); d != "" {
		return filepath.Join(d, "certssh")
	}
	return filepath.Join(home(), "AppData", "Local", "certssh")
}

// defaultSocket is \\.\pipe\certssh-%USERNAME%, the same value the installer
// sets machine-wide in SSH_AUTH_SOCK, so ssh and the agent agree on the pipe
// for every user without per-user configuration.
func defaultSocket() string {
	return `\\.\pipe\certssh-` + userName()
}

func userName() string {
	if n := os.Getenv("USERNAME"); n != "" {
		return n
	}
	if u, err := user.Current(); err == nil {
		name := u.Username
		if i := strings.LastIndexByte(name, '\\'); i >= 0 {
			name = name[i+1:]
		}
		if name != "" {
			return name
		}
	}
	return "user"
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
