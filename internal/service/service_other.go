//go:build !windows

package service

import (
	"errors"
	"strings"
)

var errWindowsOnly = errors.New("this install method is for Windows")

// commandLine renders a Windows command line; elsewhere only tests look at it.
func commandLine(argv []string) string { return strings.Join(argv, " ") }

func (*Service) installWindows() error { return errWindowsOnly }

// SetUserEnv only does something on Windows, where variables live in the
// registry.
func SetUserEnv(string, string) error    { return nil }
func (*Service) uninstallWindows() error { return errWindowsOnly }

const (
	runKey   = `Software\Microsoft\Windows\CurrentVersion\Run`
	runValue = "certssh"
)
