//go:build !windows

package config

// Policies are a Windows registry feature.
func readPolicy() (map[string]any, error) { return nil, nil }
