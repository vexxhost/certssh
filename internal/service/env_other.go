//go:build !windows

package service

// Only Windows keeps per-user environment variables in the registry.
var (
	setUserEnv   = func(string, string) error { return nil }
	clearUserEnv = func(string, string) error { return nil }
)
