//go:build !windows

package config

import (
	"path/filepath"
	"runtime"
)

func defaultStateDir() string {
	return filepath.Join(home(), ".local", "state", "certssh")
}

func defaultSocket() string {
	return filepath.Join(home(), ".certssh", "agent.sock")
}

func defaultSystemPath() string {
	if runtime.GOOS == "darwin" {
		return "/Library/Application Support/certssh/config.yaml"
	}
	return "/etc/certssh/config.yaml"
}

func defaultSystemKnownHosts() string { return "/etc/ssh/ssh_known_hosts" }
