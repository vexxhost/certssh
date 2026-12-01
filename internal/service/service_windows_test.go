//go:build windows

package service

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func TestRunKeyInstall(t *testing.T) {
	runValue = "certssh-test"
	var started []string
	startAgent = func(argv []string) error { started = argv; return nil }
	t.Cleanup(func() { runValue = "certssh" })

	argv := []string{`C:\Program Files\certssh\certssh.exe`, "-config", `C:\cfg dir\c.yaml`, "agent", "-managed-service"}
	s, err := forOS("windows", argv, `\\.\pipe\certssh-test`, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var ran []string
	s.run = func(name string, args ...string) error {
		ran = append(ran, name+" "+strings.Join(args, " "))
		return nil
	}
	if err := s.Install(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Uninstall() })

	k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := k.GetStringValue(runValue)
	k.Close()
	want := `"C:\Program Files\certssh\certssh.exe" -config "C:\cfg dir\c.yaml" agent -managed-service`
	if err != nil || got != want {
		t.Fatalf("Run entry %q (%v), want %q", got, err, want)
	}
	if len(started) != len(argv) || len(ran) != 1 || !strings.HasPrefix(ran[0], "taskkill /F /IM certssh.exe") {
		t.Fatalf("started %v, ran %v", started, ran)
	}

	if err := s.Uninstall(); err != nil {
		t.Fatal(err)
	}
	k, _ = registry.OpenKey(registry.CURRENT_USER, runKey, registry.QUERY_VALUE)
	_, _, err = k.GetStringValue(runValue)
	k.Close()
	if !errors.Is(err, registry.ErrNotExist) {
		t.Fatalf("Run entry left after uninstalling: %v", err)
	}
}

func TestSetUserEnv(t *testing.T) {
	const name = "CERTSSH_TEST_AUTH_SOCK"
	if err := SetUserEnv(name, `\\.\pipe\certssh-test`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clearUserEnv(name, `\\.\pipe\certssh-test`) })
	k, err := registry.OpenKey(registry.CURRENT_USER, "Environment", registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	if v, _, err := k.GetStringValue(name); err != nil || v != `\\.\pipe\certssh-test` {
		t.Fatalf("user variable %q (%v)", v, err)
	}
}
