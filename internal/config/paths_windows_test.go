//go:build windows

package config

import (
	"strings"
	"testing"
)

// Windows OpenSSH garbles non-ASCII characters in SSH_AUTH_SOCK, so the
// default pipe name must be ASCII whatever the user is called.
func TestDefaultSocketIsASCII(t *testing.T) {
	t.Setenv("USERNAME", "GuilhermeSteinmüller")
	p := defaultSocket()
	if !strings.HasPrefix(p, `\\.\pipe\certssh-S-1-`) {
		t.Fatalf("pipe %q is not named after the user's SID", p)
	}
	for _, r := range p {
		if r >= 0x80 {
			t.Fatalf("pipe %q is not ASCII", p)
		}
	}
}
