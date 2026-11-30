//go:build windows

package service

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	machineEnvKey = `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`
	// runKey starts the agent when the user logs on.
	runKey = `Software\Microsoft\Windows\CurrentVersion\Run`
)

// runValue names the Run key entry; tests use another name.
var runValue = "certssh"

func commandLine(argv []string) string { return windows.ComposeCommandLine(argv) }

// startAgent starts the agent in the background; tests replace it.
var startAgent = func(argv []string) error {
	if len(argv) == 0 {
		return errors.New("no agent command")
	}
	cmd := exec.Command(argv[0], argv[1:]...) //nolint:gosec // the agent's own binary
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// installWindows starts the agent at every logon from the user's Run key,
// makes sure the user's programs find it, and starts it now, replacing an
// agent already running from an older binary.
func (s *Service) installWindows() error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.SetStringValue(runValue, s.Content); err != nil {
		return err
	}
	if err := setUserEnv("SSH_AUTH_SOCK", s.EnvContent); err != nil {
		return err
	}
	s.stopAgent()
	return startAgent(s.Argv)
}

func (s *Service) uninstallWindows() error {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
	if err == nil {
		err = k.DeleteValue(runValue)
		_ = k.Close()
	}
	s.stopAgent()
	_ = clearUserEnv("SSH_AUTH_SOCK", s.EnvContent)
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

// stopAgent ends this user's running agent; no agent running is fine.
func (s *Service) stopAgent() {
	image := "certsshw.exe"
	if len(s.Argv) > 0 {
		image = filepath.Base(s.Argv[0])
	}
	user := os.Getenv("USERDOMAIN") + `\` + os.Getenv("USERNAME")
	_ = s.run("taskkill", "/F", "/IM", image, "/FI", "USERNAME eq "+user)
}

// setUserEnv sets a user environment variable unless the machine
// already sets it (the MSI sets SSH_AUTH_SOCK for every user), then tells
// running programs such as Explorer to reread the environment.
func setUserEnv(name, value string) error {
	if machineHas(name) {
		return nil
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, "Environment", registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if cur, _, err := k.GetStringValue(name); err == nil && cur == value {
		return nil
	}
	if err := k.SetStringValue(name, value); err != nil {
		return err
	}
	broadcastEnvChange()
	return nil
}

// clearUserEnv removes the variable if it still has the value we set.
func clearUserEnv(name, value string) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, "Environment", registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	if cur, _, err := k.GetStringValue(name); err != nil || cur != value {
		return nil
	}
	if err := k.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	broadcastEnvChange()
	return nil
}

func machineHas(name string) bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, machineEnvKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	_, _, err = k.GetStringValue(name)
	return err == nil
}

var procSendMessageTimeout = windows.NewLazySystemDLL("user32.dll").NewProc("SendMessageTimeoutW")

func broadcastEnvChange() {
	const (
		hwndBroadcast    = 0xffff
		wmSettingChange  = 0x001a
		smtoAbortIfHung  = 0x0002
		timeoutMillisecs = 5000
	)
	env, _ := windows.UTF16PtrFromString("Environment")
	var result uintptr
	_, _, _ = procSendMessageTimeout.Call(hwndBroadcast, wmSettingChange, 0,
		uintptr(unsafe.Pointer(env)), smtoAbortIfHung, timeoutMillisecs, uintptr(unsafe.Pointer(&result))) //nolint:gosec // Win32 API
}
