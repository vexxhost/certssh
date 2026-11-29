package service

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestRender(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	argv := []string{"/Users/a b/bin/certssh", "-config", "/tmp/c&d.yaml", "agent"}

	mac, err := forOS("darwin", argv, "/Users/a/.certssh/agent.sock", "/Users/a/.local/state/certssh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(filepath.ToSlash(mac.Path), "Library/LaunchAgents/"+Label+".plist") ||
		!strings.Contains(mac.Content, "<string>/Users/a b/bin/certssh</string>") ||
		!strings.Contains(mac.Content, "c&amp;d.yaml") || mac.RecordUpstream("x") {
		t.Fatalf("plist:\n%s", mac.Content)
	}

	linux, err := forOS("linux", argv, "/home/a/.certssh/agent.sock", "/home/a/.local/state/certssh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(linux.Content, `ExecStart="/Users/a b/bin/certssh" -config /tmp/c&d.yaml agent`) ||
		!strings.Contains(linux.Content, "Restart=always") {
		t.Fatalf("unit:\n%s", linux.Content)
	}
	if linux.EnvContent != "SSH_AUTH_SOCK=/home/a/.certssh/agent.sock\n" || !linux.RecordUpstream("x") {
		t.Fatalf("env: %q", linux.EnvContent)
	}

	var ran []string
	linux.run = func(name string, args ...string) error {
		ran = append(ran, name+" "+strings.Join(args, " "))
		return nil
	}
	if err := linux.Install(); err != nil {
		t.Fatal(err)
	}
	if len(ran) != 3 || !strings.HasSuffix(ran[2], "restart "+UnitName) {
		t.Fatalf("commands: %v", ran)
	}
	if err := linux.Uninstall(); err != nil {
		t.Fatal(err)
	}

	if _, err := forOS("plan9", argv, "", ""); err == nil {
		t.Fatal("unsupported systems should be refused")
	}
}

func TestRenderWindowsTask(t *testing.T) {
	currentUser = func() (string, error) { return `AzureAD\Alice & Co`, nil }
	t.Cleanup(func() { currentUser = func() (string, error) { return "", nil } })
	argv := []string{`C:\Program Files\certssh\certssh.exe`, "-config", `C:\cfg dir\c.yaml`, "agent", "-managed-service"}
	win, err := forOS("windows", argv, `\\.\pipe\certssh-Alice`, `C:\Users\alice\AppData\Local\certssh`)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`<UserId>AzureAD\Alice &amp; Co</UserId>`,
		`<Command>C:\Program Files\certssh\certssh.exe</Command>`,
		`<Arguments>-config &#34;C:\cfg dir\c.yaml&#34; agent -managed-service</Arguments>`,
		`<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>`,
		`<URI>\certssh\agent</URI>`,
	} {
		if !strings.Contains(win.Content, want) {
			t.Fatalf("task is missing %q:\n%s", want, win.Content)
		}
	}
	if win.RecordUpstream("x") || win.EnvContent != `\\.\pipe\certssh-Alice` {
		t.Fatalf("env %q", win.EnvContent)
	}
	if got := utf16File("<T/>"); string(got) != "\xff\xfe<\x00T\x00/\x00>\x00" {
		t.Fatalf("utf16: %q", got)
	}

	win.Path = t.TempDir() + "/agent-task.xml"
	var ran []string
	win.run = func(name string, args ...string) error {
		ran = append(ran, name+" "+strings.Join(args, " "))
		return nil
	}
	if err := win.Install(); err != nil {
		t.Fatal(err)
	}
	if len(ran) != 3 || !strings.HasPrefix(ran[0], `schtasks /Create /TN \certssh\agent /XML`) || ran[2] != `schtasks /Run /TN \certssh\agent` {
		t.Fatalf("commands: %v", ran)
	}
}

func TestWindowsQuote(t *testing.T) {
	for in, want := range map[string]string{
		`plain`:       `plain`,
		``:            `""`,
		`a b`:         `"a b"`,
		`C:\dir\`:     `C:\dir\`,
		`C:\my dir\`:  `"C:\my dir\\"`,
		`say "hi"`:    `"say \"hi\""`,
		`back\"slash`: `"back\\\"slash"`,
	} {
		if got := windowsQuote(in); got != want {
			t.Errorf("windowsQuote(%q) = %s, want %s", in, got, want)
		}
	}
}
