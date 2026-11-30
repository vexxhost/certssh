//go:build !windows

package config

import "path/filepath"

func defaultStateDir() string {
	return filepath.Join(home(), ".local", "state", "certssh")
}

func defaultSocket() string {
	return filepath.Join(home(), ".certssh", "agent.sock")
}
