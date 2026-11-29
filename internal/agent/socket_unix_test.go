//go:build !windows

package agent

import (
	"net"
	"path/filepath"
	"testing"
)

func testSocket(dir, name string) string { return filepath.Join(dir, name) }

func testListenRaw(path string) (net.Listener, error) { return net.Listen("unix", path) }

func sshBinary() string { return "ssh" }

func TestListenReplacesAStaleSocket(t *testing.T) {
	stale := filepath.Join(t.TempDir(), "stale.sock")
	l, err := net.Listen("unix", stale)
	if err != nil {
		t.Fatal(err)
	}
	if ul, ok := l.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	l.Close()
	l2, err := Listen(stale)
	if err != nil {
		t.Fatalf("stale socket not replaced: %v", err)
	}
	l2.Close()
}
