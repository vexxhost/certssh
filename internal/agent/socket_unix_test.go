//go:build !windows

package agent

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func testSocket(dir, name string) string { return filepath.Join(dir, name) }

func testListenRaw(path string) (net.Listener, error) { return net.Listen("unix", path) }

func sshBinary() string { return "ssh" }

func TestListenReplacesAStaleSocket(t *testing.T) {
	// Unix socket paths are limited to ~104 bytes; t.TempDir() can exceed it.
	dir, err := os.MkdirTemp("", "certssh")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	stale := filepath.Join(dir, "stale.sock")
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
