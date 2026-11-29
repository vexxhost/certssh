package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSystemFileMustBeUnderTheAdministratorsControl(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Tests don't run as an administrator on Windows, or usually as root.
	if runtime.GOOS == "windows" || os.Getuid() != 0 {
		if err := checkSystemFile(path); err == nil {
			t.Fatal("a file owned by an ordinary user was trusted as the system configuration")
		}
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o666); err != nil {
			t.Fatal(err)
		}
		if err := checkSystemFile(path); err == nil {
			t.Fatal("a world-writable file was trusted as the system configuration")
		}
	}
}
