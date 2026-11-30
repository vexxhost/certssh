// Package hostca trusts a context's SSH host CA in the user's known_hosts,
// so OpenSSH accepts hosts with certificates from it and certssh can tell
// which hosts belong to the context.
package hostca

import (
	"context"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/vexxhost/certssh/internal/backend"
	"github.com/vexxhost/certssh/internal/config"
	"github.com/vexxhost/certssh/internal/knownhosts"
	"github.com/vexxhost/certssh/internal/profile"
)

// Install writes the context's @cert-authority lines to userFile, unless
// systemFile (which may be "") already trusts exactly the same keys. It
// returns the CA keys and whether userFile changed.
func Install(ctx context.Context, name string, c *config.Context, b backend.Backend, userFile, systemFile string) ([]ssh.PublicKey, bool, error) {
	if c.BackendName() != "local" && c.HostCA() == "-" {
		return nil, false, nil
	}
	tctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	keys, err := b.HostCAs(tctx)
	if err != nil || len(keys) == 0 {
		return nil, false, err
	}
	profiles, patterns, err := c.LoadProfiles()
	if err != nil {
		return nil, false, err
	}
	if len(patterns) == 0 {
		patterns = profile.KnownHostsPatterns(profiles)
	}
	if len(patterns) == 0 {
		// Hosts describe themselves through their certificates.
		patterns = []string{"*"}
	}
	// An administrator may already trust the host CA for every user.
	if systemFile != "" && SameKeys(knownhosts.CAKeys(systemFile, name), keys) {
		return keys, false, nil
	}
	changed, err := knownhosts.Install(userFile, name, patterns, keys)
	return keys, changed, err
}

// SameKeys reports whether two key lists hold the same keys.
func SameKeys(a, b []ssh.PublicKey) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	set := map[string]int{}
	for _, k := range a {
		set[string(k.Marshal())]++
	}
	for _, k := range b {
		set[string(k.Marshal())]--
	}
	for _, n := range set {
		if n != 0 {
			return false
		}
	}
	return true
}
