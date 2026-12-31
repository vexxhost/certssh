package agent

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/vexxhost/certssh/internal/backend"
	"github.com/vexxhost/certssh/internal/config"
	"github.com/vexxhost/certssh/internal/session"
)

// A connection remembers the immutable public set it offered. Replacing the
// pointer invalidates pending requests, even when the next owner has the same key.
type personalSet struct {
	keys     []backend.PersonalKey
	warnings []string
	state    string
	until    time.Time
}

func (a *Agent) personalContext() *contextState {
	a.mu.RLock()
	defer a.mu.RUnlock()
	name, cfg, err := a.cfg.Resolve("")
	if err != nil || (cfg.PersonalKeys == nil && cfg.DelegatedKeys == nil) {
		return nil
	}
	return a.contexts[name]
}

// Personal keys follow the active session's configured mounts. Passive queries must
// never launch a browser, or even initiate a silent Windows login.
func (a *Agent) personalKeys(cs *contextState, direct bool) *personalSet {
	v, _, _ := cs.personalRefresh.Do("list", func() (any, error) {
		return a.refreshPersonal(cs, direct), nil
	})
	return v.(*personalSet)
}

func (a *Agent) refreshPersonal(cs *contextState, direct bool) *personalSet {
	provider, ok := cs.backend.(backend.PersonalSigner)
	if !ok {
		return &personalSet{state: "unsupported backend"}
	}
	cfg, _, _ := a.snapshot()
	now := a.now()
	cs.mu.Lock()
	sess, err := cs.loadSessionLocked()
	if err != nil || sess.Expired(now) || cs.cfg.KeysFor(sess.Persona) == nil {
		cs.personal = nil
		silent := direct && cs.cfg.PersonalKeys != nil && cs.canLoginAsHuman(sess) &&
			cfg.Agent.OnDemand() && cs.cfg.LoginFor(config.PersonaHuman).Method == "wam" &&
			(errors.Is(err, session.ErrNoSession) || (err == nil && sess.Persona == config.PersonaHuman && sess.Expired(now))) &&
			cs.login == nil && now.Sub(cs.personalLoginAt) >= loginCooldown
		if silent {
			cs.personalLoginAt = now
		}
		cs.mu.Unlock()
		if silent {
			ctx, cancel := context.WithTimeout(context.Background(), signTimeout)
			defer cancel()
			if _, err := a.newSession(ctx, cs, backend.LoginOptions{Silent: true}); err == nil {
				return a.refreshPersonal(cs, false)
			}
			a.log.Warn("personal keys require certssh login", "context", cs.name)
		}
		if cs.cfg.DelegatedKeys != nil {
			return &personalSet{state: "requires login"}
		}
		return &personalSet{state: "requires human login"}
	}
	if cached := cs.personal; cached != nil && now.Before(cached.until) {
		cs.mu.Unlock()
		return cached
	}
	pending := &personalSet{state: "refreshing"}
	cs.personal = pending
	cs.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), signTimeout)
	defer cancel()
	if cs.needsRenewal(sess, now) {
		if renewed, err := cs.backend.Renew(ctx, sess); err == nil {
			sess = cs.saveRenewal(sess, renewed, pending)
			if sess == nil {
				return &personalSet{state: "session changed"}
			}
		}
	}
	keys, warnings, err := provider.PersonalKeys(ctx, sess)
	result := &personalSet{keys: keys, warnings: warnings, state: "ready", until: a.now().Add(time.Minute)}
	if err != nil {
		result = &personalSet{state: "discovery failed", until: a.now().Add(time.Minute)}
		a.log.Warn("personal key discovery failed; check certssh keys list", "context", cs.name)
	}
	cs.mu.Lock()
	defer cs.mu.Unlock()
	current, readErr := cs.loadSessionLocked()
	if readErr != nil || current.Expired(a.now()) || cs.personal != pending || current.Token != sess.Token {
		return &personalSet{state: "session changed"}
	}
	cs.personal = result
	for _, w := range warnings {
		if !slices.Contains(cs.personalWarned, w) { // once, not at every refresh
			a.log.Warn(w, "context", cs.name)
		}
	}
	cs.personalWarned = warnings
	return result
}

func (c *conn) withPersonal(others []*agent.Key) []*agent.Key {
	cs := c.a.personalContext()
	_, bound, forwarded := c.state()
	if cs == nil || forwarded {
		return others
	}
	set := c.a.personalKeys(cs, bound)
	if c.isLocked() || cs != c.a.personalContext() {
		return nil
	}
	c.mu.Lock()
	c.offered = set
	c.mu.Unlock()
	if len(set.keys) == 0 {
		return others
	}
	seen := make(map[string]bool)
	keys := make([]*agent.Key, 0, len(set.keys)+len(others))
	add := func(k *agent.Key) {
		if !seen[string(k.Blob)] {
			keys = append(keys, k)
			seen[string(k.Blob)] = true
		}
	}
	for _, k := range set.keys {
		add(&agent.Key{Format: k.PublicKey.Type(), Blob: k.PublicKey.Marshal(), Comment: k.Name})
	}
	for _, k := range others {
		add(k)
	}
	return keys
}

func (c *conn) offeredKey(blob []byte) (*personalSet, *backend.PersonalKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.offered != nil {
		for i, k := range c.offered.keys {
			if bytes.Equal(k.PublicKey.Marshal(), blob) {
				return c.offered, &c.offered.keys[i]
			}
		}
	}
	return nil, nil
}

var errStalePersonal = errors.New("personal key offer expired; request identities again")

func (cs *contextState) personalSession(set *personalSet, now time.Time) (*backend.Session, error) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	sess, err := cs.loadSessionLocked()
	if err != nil || sess.Expired(now) || cs.cfg.KeysFor(sess.Persona) == nil || cs.personal != set || !now.Before(set.until) {
		if cs.personal == set {
			cs.personal = nil
		}
		return nil, errStalePersonal
	}
	return sess, nil
}

func (c *conn) signPersonal(set *personalSet, k backend.PersonalKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	target, bound, forwarded := c.state()
	if !bound || forwarded || !validUserAuth(target, k.PublicKey, data, flags) {
		return nil, errors.New("personal keys require a direct bound SSH login")
	}
	cs := c.a.personalContext()
	if cs == nil {
		return nil, errStalePersonal
	}
	sess, err := cs.personalSession(set, c.a.now())
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), signTimeout)
	defer cancel()
	sig, err := cs.backend.(backend.PersonalSigner).SignPersonal(ctx, sess, k, data, flags)
	if err != nil {
		cs.mu.Lock()
		if cs.personal == set {
			cs.personal = nil
		}
		cs.mu.Unlock()
		c.a.log.Warn("signing with a personal key failed", "context", cs.name, "personal_key", k.Name, "error", err)
		return nil, err
	}
	if _, err := cs.personalSession(set, c.a.now()); err != nil || c.isLocked() || cs != c.a.personalContext() {
		return nil, errStalePersonal
	}
	c.a.log.Info("signed SSH login", "context", cs.name, "personal_key", k.Name, "host_key", ssh.FingerprintSHA256(target.HostKey))
	return sig, nil
}

// RFC 4252 section 7, plus OpenSSH's host-bound variant. The agent socket is
// not an arbitrary signing API. Verify every field that determines the purpose
// of the signature, including the exact session the server proved it owns.
func validUserAuth(b *Bind, key ssh.PublicKey, data []byte, flags agent.SignatureFlags) bool {
	var req struct {
		Session               []byte
		Message               byte
		User, Service, Method string
		Signed                byte
		Algorithm             string
		Key                   []byte
		Rest                  []byte `ssh:"rest"`
	}
	const userAuthRequest = 50
	if ssh.Unmarshal(data, &req) != nil || req.Message != userAuthRequest ||
		!bytes.Equal(req.Session, b.SessionID) || !bytes.Equal(req.Key, key.Marshal()) ||
		req.User == "" || req.Service != "ssh-connection" || req.Signed != 1 {
		return false
	}
	switch key.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA384:
		if req.Algorithm != key.Type() || flags != 0 {
			return false
		}
	case ssh.KeyAlgoRSA:
		sha256 := req.Algorithm == ssh.KeyAlgoRSASHA256 && flags == agent.SignatureFlagRsaSha256
		sha512 := req.Algorithm == ssh.KeyAlgoRSASHA512 && flags == agent.SignatureFlagRsaSha512
		if !sha256 && !sha512 {
			return false
		}
	default:
		return false
	}
	switch req.Method {
	case "publickey":
		return len(req.Rest) == 0
	case "publickey-hostbound-v00@openssh.com":
		var tail struct{ HostKey []byte }
		return ssh.Unmarshal(req.Rest, &tail) == nil && bytes.Equal(tail.HostKey, b.HostKey.Marshal())
	}
	return false
}
