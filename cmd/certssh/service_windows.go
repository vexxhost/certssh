//go:build windows

package main

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/vexxhost/certssh/internal/launcher"
	"github.com/vexxhost/certssh/internal/logfile"
)

// cmdService runs the launcher service the MSI installs. It is not listed
// in the help: only the service control manager starts it.
func cmdService(_ *globals, args []string) error {
	if len(args) != 1 || args[0] != "run" || !launcher.IsService() {
		return errors.New("certssh service run is started by the Windows service manager; install certssh with its MSI")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	dir := filepath.Dir(exe)
	agentExe := filepath.Join(dir, "certsshw.exe")
	if _, err := os.Stat(agentExe); err != nil {
		agentExe = filepath.Join(dir, "certssh.exe")
	}
	programData := os.Getenv("ProgramData")
	if programData == "" {
		programData = `C:\ProgramData`
	}
	logs, err := logfile.Open(filepath.Join(programData, "certssh", "launcher.log"), 10<<20)
	if err != nil {
		return err
	}
	defer logs.Close()
	return launcher.Run(&launcher.Launcher{
		Exe:  agentExe,
		Args: []string{"agent", managedServiceArg},
		Log:  slog.New(slog.NewTextHandler(logs, nil)),
	})
}
