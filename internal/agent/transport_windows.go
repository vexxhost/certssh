//go:build windows

package agent

import (
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// defaultUpstream is the pipe the Windows OpenSSH agent (and agents that
// replace it, such as 1Password) listen on.
const defaultUpstream = `\\.\pipe\openssh-ssh-agent`

const pipePrefix = `\\.\pipe\`

// listen creates a named pipe that only the current user can open and that
// refuses remote clients. Creating it fails when the name is already taken,
// so another process cannot sit in front of the agent.
func listen(path string) (net.Listener, error) {
	if !isPipe(path) {
		return nil, fmt.Errorf("agent socket %q: on Windows the agent listens on a named pipe such as %scertssh-%%USERNAME%%", path, pipePrefix)
	}
	sddl, err := ownerOnly()
	if err != nil {
		return nil, err
	}
	l, err := winio.ListenPipe(path, &winio.PipeConfig{
		SecurityDescriptor: sddl,
		InputBufferSize:    64 << 10,
		OutputBufferSize:   64 << 10,
	})
	if err == nil {
		return l, nil
	}
	if c, derr := dialAgent(path, time.Second); derr == nil {
		_ = c.Close()
		return nil, fmt.Errorf("an agent is already listening on %s", path)
	}
	return nil, fmt.Errorf("cannot create %s (is another program using this pipe name?): %w", path, err)
}

// ownerOnly is a security descriptor granting the current user, and nobody
// else, access to the pipe.
func ownerOnly() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("reading the current user: %w", err)
	}
	return "D:P(A;;GA;;;" + u.User.Sid.String() + ")", nil
}

func dialAgent(path string, timeout time.Duration) (net.Conn, error) {
	if !isPipe(path) {
		return nil, fmt.Errorf("agent socket %q is not a named pipe", path)
	}
	return winio.DialPipe(path, &timeout)
}

func isPipe(p string) bool { return strings.HasPrefix(strings.ToLower(p), pipePrefix) }

// isAgentPipe reports whether p is a certssh agent's pipe.
func isAgentPipe(p string) bool {
	return strings.HasPrefix(strings.ToLower(p), pipePrefix+"certssh-")
}

func samePath(a, b string) bool {
	if isPipe(a) || isPipe(b) {
		return strings.EqualFold(a, b)
	}
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

// RemoveSocket is a no-op: a named pipe disappears with its last handle.
func RemoveSocket(string) {}
