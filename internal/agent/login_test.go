package agent

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/vexxhost/certssh/internal/config"
)

func certOffered(t *testing.T, e *env) bool {
	t.Helper()
	b, done := e.bindTo(t, e.hostCert(t, "infra-1"), false)
	defer done()
	keys, err := b.List()
	if err != nil {
		t.Fatal(err)
	}
	return len(keys) == 1 && strings.HasPrefix(keys[0].Comment, "certssh:test env:infra")
}

func TestLoginOnDemand(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.Agent.LoginOnDemand = ptr(true) })
	if err := e.store.Delete("test"); err != nil {
		t.Fatal(err)
	}
	if certOffered(t, e) {
		t.Fatal("logged in without a way to open the browser")
	}
	e.agent.opts.OpenURL = func(string) error { return nil }
	if !certOffered(t, e) {
		t.Fatal("the agent did not log in when the host needed a certificate")
	}
	if _, err := e.store.Load("test"); err != nil {
		t.Fatalf("the new session was not saved for the CLI: %v", err)
	}
}

func TestFailedLoginWaitsBeforeTheNextTry(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.Agent.LoginOnDemand = ptr(true) })
	e.agent.opts.OpenURL = func(string) error { return nil }
	now := time.Now()
	e.agent.now = func() time.Time { return now }
	if err := e.store.Delete("test"); err != nil {
		t.Fatal(err)
	}
	key := e.agent.cfg.Contexts["test"].Local.UserCAKey
	data, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if certOffered(t, e) {
		t.Fatal("got a certificate although the login failed")
	}
	if err := os.WriteFile(key, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if certOffered(t, e) {
		t.Fatal("tried again right after a failed login")
	}
	now = now.Add(loginCooldown + time.Second)
	if !certOffered(t, e) {
		t.Fatal("did not log in once the cooldown was over")
	}
}

func TestRefusalLogsInAgainForNewGroups(t *testing.T) {
	e := newEnv(t, nil)
	// The local CA ignores the login method; wam is what enables the
	// silent login after a refusal.
	e.agent.contexts["test"].cfg.Login = map[string]config.Login{config.PersonaHuman: {Method: "wam"}}
	before, err := e.store.Load("test")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(2 * time.Minute)
	e.agent.now = func() time.Time { return now }
	refused := func() {
		b, done := e.bindTo(t, e.hostCert(t, "secret-1"), false)
		defer done()
		if keys, _ := b.List(); len(keys) != 0 {
			t.Fatal("the local CA refuses env:secret")
		}
	}
	refused()
	after, err := e.store.Load("test")
	if err != nil {
		t.Fatal(err)
	}
	if !after.IssuedAt.After(before.IssuedAt) {
		t.Fatal("a refusal did not log in again")
	}
	refused()
	if again, _ := e.store.Load("test"); !again.IssuedAt.Equal(after.IssuedAt) {
		t.Fatal("logged in again right after the last time")
	}
}

func ptr[T any](v T) *T { return &v }
