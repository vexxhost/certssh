//go:build !windows

package agent

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"
)

// defaultUpstream is the agent to pass through when nothing is configured.
const defaultUpstream = ""

// listen creates a Unix socket readable only by the user, replacing a stale
// socket file but refusing to replace one another agent is serving.
func listen(path string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(path); err == nil {
		if c, err := dialAgent(path, time.Second); err == nil {
			_ = c.Close()
			return nil, fmt.Errorf("an agent is already listening on %s", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = l.Close()
		return nil, err
	}
	return l, nil
}

func dialAgent(path string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	return d.DialContext(context.Background(), "unix", path)
}

func isPipe(string) bool { return false }

func isAgentPipe(string) bool { return false }

func samePath(a, b string) bool { return filepath.Clean(a) == filepath.Clean(b) }

// RemoveSocket deletes the socket file when the agent stops.
func RemoveSocket(path string) { _ = os.Remove(path) }
