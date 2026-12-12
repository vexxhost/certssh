package agent

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/vexxhost/certssh/internal/backend"
	"github.com/vexxhost/certssh/internal/config"
)

type personalBackend struct {
	backend.Backend
	key                  ssh.Signer
	lists, signs, logins atomic.Int32
	denied               bool
	beforeSign           func()
}

func (p *personalBackend) PersonalKeys(context.Context, *backend.Session) ([]backend.PersonalKey, error) {
	p.lists.Add(1)
	return []backend.PersonalKey{{Name: "work", Version: 1, Owner: "owner", PublicKey: p.key.PublicKey()}}, nil
}

func (p *personalBackend) SignPersonal(_ context.Context, _ *backend.Session, _ backend.PersonalKey, data []byte, _ agent.SignatureFlags) (*ssh.Signature, error) {
	p.signs.Add(1)
	if p.beforeSign != nil {
		p.beforeSign()
	}
	if p.denied {
		return nil, backend.ErrDenied
	}
	return p.key.Sign(rand.Reader, data)
}

func (p *personalBackend) Login(ctx context.Context, persona string, opts backend.LoginOptions) (*backend.Session, error) {
	if !opts.Silent {
		return nil, errors.New("interactive login unexpected")
	}
	p.logins.Add(1)
	return p.Backend.Login(ctx, persona, opts)
}

func personalEnv(t *testing.T) (*env, *personalBackend) {
	t.Helper()
	e := newEnv(t, nil)
	cs := e.agent.contexts["test"]
	signer, _ := newSigner(t)
	p := &personalBackend{Backend: cs.backend, key: signer}
	cs.backend = p
	cs.cfg.PersonalKeys = &config.PersonalKeys{TransitMount: "ssh-keys", IndexMount: "secret"}
	return e, p
}

func TestPersonalOpenSSH(t *testing.T) {
	requireSSH(t)
	e, p := personalEnv(t)
	srv, _ := e.server([]string{"outside"}, "", p.key.PublicKey(), true)
	if err := e.ssh(srv, "outside"); err != nil {
		t.Fatal(err)
	}
	if p.signs.Load() != 1 {
		t.Fatal("expected personal signing")
	}
	managed, _ := e.server([]string{"infra-1"}, "env:infra", nil, true)
	if err := e.ssh(managed, "infra-1"); err != nil {
		t.Fatal(err)
	}
	if got := managed.tries(); len(got) != 1 || got[0] != "cert:env:infra" {
		t.Fatalf("certificate did not take priority: %v", got)
	}
	if p.lists.Load() != 1 {
		t.Fatal("expected discovery to be cached")
	}
}

func authData(b Bind, k ssh.PublicKey) []byte {
	return ssh.Marshal(struct {
		Session               []byte
		Message               byte
		User, Service, Method string
		Signed                byte
		Algorithm             string
		Key, Host             []byte
	}{b.SessionID, 50, "tester", "ssh-connection", "publickey-hostbound-v00@openssh.com", 1, k.Type(), k.Marshal(), b.HostKey.Marshal()})
}

func TestPersonalBoundLoginOnly(t *testing.T) {
	e, p := personalEnv(t)
	c := &conn{a: e.agent}
	key := p.key.PublicKey()
	b := Bind{SessionID: []byte("session"), HostKey: e.hostCA.PublicKey()}
	data := authData(b, key)
	if keys, err := c.List(); err != nil || len(keys) != 1 {
		t.Fatalf("list: %v %v", keys, err)
	}
	reject := func(input []byte) {
		t.Helper()
		if _, err := c.Sign(key, input); err == nil {
			t.Fatal("signed unexpected data")
		}
	}
	reject(data)
	c.binds = []Bind{b}
	reject([]byte("arbitrary"))
	reject(authData(Bind{SessionID: []byte("other"), HostKey: b.HostKey}, key))
	reject(authData(Bind{SessionID: b.SessionID, HostKey: e.userCA.PublicKey()}, key))
	reject(authData(b, e.userCA.PublicKey()))
	reject(append(data, 0))
	c.binds = []Bind{{Forwarding: true}, b}
	reject(data)
	if p.signs.Load() != 0 {
		t.Fatal("invalid request reached signer")
	}
	c.binds = []Bind{b}
	sig, err := c.Sign(key, data)
	if err != nil || key.Verify(data, sig) != nil {
		t.Fatalf("valid hostbound login: %v", err)
	}
	if err := c.Lock([]byte("test")); err != nil {
		t.Fatal(err)
	}
	if err := c.Unlock([]byte("test")); err != nil {
		t.Fatal(err)
	}
	reject(data)
	if _, err := c.List(); err != nil {
		t.Fatal(err)
	}
	if err := e.store.Delete("test"); err != nil {
		t.Fatal(err)
	}
	reject(data)
	if p.signs.Load() != 1 {
		t.Fatal("signed after invalidation")
	}
}

func TestPersonalNoFallbackOnDenialOrLogout(t *testing.T) {
	e, p := personalEnv(t)
	signer, priv := newSigner(t)
	p.key = signer
	b := Bind{SessionID: []byte("session"), HostKey: e.hostCA.PublicKey()}
	c := &conn{a: e.agent, binds: []Bind{b}}
	if err := c.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	try := func(want error) {
		t.Helper()
		keys, err := c.List()
		if err != nil || len(keys) != 1 || keys[0].Comment != "work" {
			t.Fatalf("duplicate identity: %v, %v", keys, err)
		}
		key := signer.PublicKey()
		if sig, err := c.Sign(key, authData(b, key)); sig != nil || !errors.Is(err, want) {
			t.Fatalf("signature %v, error %v, want refusal: %v", sig, err, want)
		}
	}
	p.denied = true
	try(backend.ErrDenied)
	p.denied = false
	p.beforeSign = func() {
		if err := e.store.Delete("test"); err != nil {
			t.Fatal(err)
		}
	}
	try(errStalePersonal)
}

func TestPersonalRefreshAndPersona(t *testing.T) {
	e, p := personalEnv(t)
	now := time.Now()
	e.agent.now = func() time.Time { return now }
	list := func(want int) {
		t.Helper()
		keys, err := (&conn{a: e.agent}).List()
		if err != nil || len(keys) != want {
			t.Errorf("wanted %d keys, got %v: %v", want, keys, err)
		}
	}
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() { list(1) })
	}
	wg.Wait()
	if p.lists.Load() != 1 {
		t.Fatal("didn't share concurrent discovery")
	}
	now = now.Add(time.Minute)
	list(1)
	if p.lists.Load() != 2 {
		t.Fatal("did not refresh after one minute")
	}
	e.login(config.PersonaAgent)
	cs := e.agent.contexts["test"]
	cs.sessionMod = time.Time{}
	list(0)
	if p.lists.Load() != 2 {
		t.Fatal("agent persona used personal provider")
	}
}

func TestPersonalWAMOnlyOnDirectLogin(t *testing.T) {
	e, p := personalEnv(t)
	cs := e.agent.contexts["test"]
	enabled := true
	e.agent.cfg.Agent.LoginOnDemand = &enabled
	cs.cfg.Login = map[string]config.Login{config.PersonaHuman: {Method: "wam"}}
	if err := e.store.Delete("test"); err != nil {
		t.Fatal(err)
	}
	c := &conn{a: e.agent}
	if keys, err := c.List(); err != nil || len(keys) != 0 || p.logins.Load() != 0 {
		t.Fatal("passive listing attempted login")
	}
	c.binds = []Bind{{HostKey: e.hostCA.PublicKey()}}
	if keys, err := c.List(); err != nil || len(keys) != 1 || p.logins.Load() != 1 {
		t.Fatalf("direct WAM login: %v %v", keys, err)
	}
}
