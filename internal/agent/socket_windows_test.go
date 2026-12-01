//go:build windows

package agent

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Microsoft/go-winio"

	"github.com/vexxhost/certssh/internal/config"
)

func testSocket(dir, name string) string {
	return `\\.\pipe\certssh-test-` + filepath.Base(dir) + "-" + name
}

func testListenRaw(path string) (net.Listener, error) { return winio.ListenPipe(path, nil) }

// sshBinary is the Windows OpenSSH client; Git for Windows' ssh, which is
// often first on PATH, cannot talk to named pipes.
func sshBinary() string {
	if p := os.Getenv("CERTSSH_TEST_SSH"); p != "" {
		return p
	}
	p := filepath.Join(os.Getenv("SystemRoot"), "System32", "OpenSSH", "ssh.exe")
	if _, err := os.Stat(p); err == nil {
		return p
	}
	return "ssh"
}

func TestPipeIsCreatedOnce(t *testing.T) {
	path := testSocket(t.Name(), "agent")
	l, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	if _, err := Listen(path); err == nil || !strings.Contains(err.Error(), "already listening") {
		t.Fatalf("a second listener on %s: %v", path, err)
	}
}

func TestPipeMustBeAPipe(t *testing.T) {
	if _, err := Listen(filepath.Join(t.TempDir(), "agent.sock")); err == nil {
		t.Fatal("listened on a file path on Windows")
	}
}

func TestSameSocketComparesPipeNamesWithoutOpeningThem(t *testing.T) {
	if !SameSocket(`\\.\pipe\certssh-Alice`, `\\.\PIPE\certssh-alice`) || SameSocket(`\\.\pipe\a`, `\\.\pipe\b`) {
		t.Fatal("pipe names compare case-insensitively")
	}
}

// certssh 0.5.0's MSI left SSH_AUTH_SOCK=\\.\pipe\certssh-SYSTEM for every
// user; another certssh pipe must not become the upstream.
func TestAnotherCertsshPipeIsNotAnUpstream(t *testing.T) {
	a := &Agent{opts: Options{Socket: `\\.\pipe\certssh-alice`}}
	t.Setenv("SSH_AUTH_SOCK", `\\.\pipe\certssh-SYSTEM`)
	if got := a.resolveUpstream(&config.Config{}); got != defaultUpstream {
		t.Fatalf("upstream %q, want the Windows agent %q", got, defaultUpstream)
	}
	t.Setenv("SSH_AUTH_SOCK", `\\.\pipe\1password-agent`)
	if got := a.resolveUpstream(&config.Config{}); got != `\\.\pipe\1password-agent` {
		t.Fatalf("upstream %q, want the agent SSH_AUTH_SOCK names", got)
	}
}
