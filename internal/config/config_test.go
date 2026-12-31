package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/vexxhost/certssh/internal/profile"
)

func TestLoginDefaults(t *testing.T) {
	c := &Context{Address: "https://bao.example.com"}
	if l := c.LoginFor(PersonaHuman); l.Method != "oidc" || l.Mount != "oidc" || l.Callback != "client" || l.ListenAddress != "localhost:8250" {
		t.Fatalf("human: %+v", l)
	}
	if l := c.LoginFor(PersonaAgent); l.Callback != "direct" {
		t.Fatalf("agent: %+v", l)
	}
	c.Login = map[string]Login{PersonaHuman: {Method: "token"}}
	if l := c.LoginFor(PersonaHuman); l.Mount != "token" {
		t.Fatalf("token: %+v", l)
	}
	if c.UserCA() != "ssh-client-signer" || c.HostCA() != "ssh-host-signer" || c.RoleFor(PersonaAgent) != "agent" {
		t.Fatal("unexpected defaults")
	}
}

func TestValidate(t *testing.T) {
	bad := []*Context{
		{},
		{Address: "openbao.example.com"},
		{Backend: "local"},
		{Backend: "nope", Address: "https://x"},
		{Address: "https://x", Principals: "some"},
		{Address: "https://x", TTL: "soon"},
		{Address: "https://x", Login: map[string]Login{"human": {Method: "ldap"}}},
		{Address: "https://x", Login: map[string]Login{"human": {Callback: "magic"}}},
		{Address: "https://x", Profiles: Profiles{Source: "kv"}},
		{Address: "https://x", Profiles: Profiles{Source: "file"}},
		{Address: "https://x", Profiles: Profiles{Inline: []profile.Profile{{Name: "x"}}}},
		{Address: "https://x", PrincipalPatterns: map[string][]string{"agent": {"agent:["}}},
	}
	for i, c := range bad {
		cfg := &Config{Contexts: map[string]*Context{"c": c}}
		if err := cfg.Validate(); err == nil {
			t.Errorf("case %d: expected an error", i)
		}
	}
	if err := (&Config{Current: "missing"}).Validate(); err == nil {
		t.Error("a missing current context must be rejected")
	}
	if err := (&Config{Agent: Agent{Key: "hsm"}}).Validate(); err == nil {
		t.Error("unsupported key backends must be rejected")
	}
	if err := (&Config{Agent: Agent{Key: "tpm"}}).Validate(); (err == nil) != (runtime.GOOS == "windows") {
		t.Errorf("TPM keys are accepted on Windows only: %v", err)
	}
}

func TestKeyType(t *testing.T) {
	for _, tc := range []struct{ global, context, want string }{
		{"", "", "ecdsa-p384"},
		{"ed25519", "", "ed25519"},
		{"", "ed25519", "ed25519"},
		{"ed25519", "ecdsa-p384", "ecdsa-p384"},
	} {
		ctx := &Context{Address: "https://x", KeyType: tc.context}
		cfg := &Config{Agent: Agent{KeyType: tc.global}, Contexts: map[string]*Context{"c": ctx}}
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		if got, err := cfg.KeyTypeFor(ctx); err != nil || got.Name != tc.want {
			t.Errorf("%+v: got %s, %v", tc, got.Name, err)
		}
	}
	// The agent chooses P-256 by itself in some TPMs; nobody can ask for it.
	for _, bad := range []string{"ecdsa-p256", "rsa-3072", "Ed25519"} {
		err := (&Config{Agent: Agent{KeyType: bad}}).Validate()
		if err == nil || !strings.Contains(err.Error(), "agent.key_type") || !strings.Contains(err.Error(), "ecdsa-p384 or ed25519") {
			t.Errorf("agent.key_type %s: %v", bad, err)
		}
		if err := (&Config{Contexts: map[string]*Context{"c": {Address: "https://x", KeyType: bad}}}).Validate(); err == nil {
			t.Errorf("accepted key_type %s", bad)
		}
	}
}

func TestKeyTypeFallback(t *testing.T) {
	c, _ := layered(t, "agent: {key_type_fallback: false}", `
agent: {key_type_fallback: true}
contexts:
  plain: {address: https://bao.example.com}
  own: {address: https://bao.example.com, key_type_fallback: true}
`)
	if c.KeyTypeFallbackFor(c.Contexts["plain"]) || c.KeyTypeFallbackFor(nil) {
		t.Error("the system file's false was not enforced")
	}
	if !c.KeyTypeFallbackFor(c.Contexts["own"]) {
		t.Error("the context's own setting must win")
	}
	if !(&Config{}).KeyTypeFallbackFor(&Context{}) {
		t.Error("the fallback must be on by default")
	}
	if (&Config{Agent: Agent{KeyType: "ecdsa-p384"}}).KeyTypeFallbackFor(&Context{}) {
		t.Error("an explicit key_type must be strict")
	}
}

func TestPersonalKeys(t *testing.T) {
	c, file := layered(t, "", `
contexts:
  old: {address: https://bao.example.com}
  legacy:
    address: https://bao.example.com
    personal_keys: {transit_mount: ssh-keys, index_mount: secret}
  personal:
    backend: vault
    address: https://vault.example.com
    ca: {host: '-'}
    personal_keys: {transit_mount: team/ssh-keys, index_mount: secret, owner: {source: token_metadata, field: oid}}
    delegated_keys: {transit_mount: team/other, index_mount: ssh/index, owner: {source: token_metadata, field: user_ID2}}
`)
	c.Current = "personal"
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	c, err := Load(file)
	if err != nil {
		t.Fatal(err)
	}
	ctx := c.Contexts[c.Current]
	if legacy := c.Contexts["legacy"].PersonalKeys; legacy == nil || legacy.Owner != (KeyOwner{}) {
		t.Fatalf("unexpected legacy settings: %+v", legacy)
	}
	want := PersonalKeys{TransitMount: "team/ssh-keys", IndexMount: "secret", Owner: KeyOwner{Source: OwnerTokenMetadata, Field: "oid"}}
	if ctx.HostCA() != "-" || ctx.PersonalKeys == nil || *ctx.PersonalKeys != want || c.Contexts["old"].PersonalKeys != nil {
		t.Fatalf("unexpected personal key settings: %+v", ctx.PersonalKeys)
	}
	delegated := PersonalKeys{TransitMount: "team/other", IndexMount: "ssh/index", Owner: KeyOwner{Source: OwnerTokenMetadata, Field: "user_ID2"}}
	if got := ctx.KeysFor(PersonaAgent); got == nil || *got != delegated {
		t.Fatalf("unexpected delegated key settings: %+v", got)
	}
	if ctx.KeysFor(PersonaHuman) != ctx.PersonalKeys || ctx.KeysFor("unknown") != nil {
		t.Fatal("wrong persona mounts")
	}
	if (&Context{PersonalKeys: &want}).KeysFor(PersonaAgent) != nil || (&Context{DelegatedKeys: &delegated}).KeysFor(PersonaHuman) != nil {
		t.Fatal("mounts must not carry over between personas")
	}
}

func TestKeyOwner(t *testing.T) {
	keys := &PersonalKeys{TransitMount: "ssh-keys", IndexMount: "secret"}
	ctx := &Context{Address: "https://bao.example.com"}
	for _, owner := range []KeyOwner{{}, {Source: OwnerEntityID}} {
		keys.Owner = owner
		ctx.PersonalKeys, ctx.DelegatedKeys = keys, nil
		if err := ctx.validate(); err != nil {
			t.Fatal(err)
		}
		ctx.PersonalKeys, ctx.DelegatedKeys = nil, keys
		if err := ctx.validate(); err == nil || !strings.Contains(err.Error(), "delegated_keys.owner.source") {
			t.Errorf("delegated keys with owner %+v: %v", owner, err)
		}
	}
	bad := []KeyOwner{{Source: "unknown"}, {Field: "oid"}, {Source: OwnerEntityID, Field: "oid"}}
	for _, field := range []string{"", " oid", "oid\n", "9id", "../oid", "a.b", "user-id", "öid"} {
		bad = append(bad, KeyOwner{Source: OwnerTokenMetadata, Field: field})
	}
	for _, owner := range bad {
		keys.Owner = owner
		ctx.PersonalKeys, ctx.DelegatedKeys = keys, nil
		if err := ctx.validate(); err == nil || !strings.Contains(err.Error(), "personal_keys.owner") {
			t.Errorf("personal keys with owner %+v: %v", owner, err)
		}
		ctx.PersonalKeys, ctx.DelegatedKeys = nil, keys
		if err := ctx.validate(); err == nil || !strings.Contains(err.Error(), "delegated_keys.owner") {
			t.Errorf("delegated keys with owner %+v: %v", owner, err)
		}
	}
}

func TestInvalidPersonalKeys(t *testing.T) {
	ctx := &Context{Address: "https://bao.example.com"}
	for _, mount := range []string{"", " ", "/root", "team/", "a//b", "..", "team/../other", "%2e%2e", "a?x", `team\keys`} {
		for _, keys := range []PersonalKeys{{TransitMount: mount, IndexMount: "secret"}, {TransitMount: "ssh-keys", IndexMount: mount}} {
			keys.Owner = KeyOwner{Source: OwnerTokenMetadata, Field: "oid"}
			ctx.PersonalKeys, ctx.DelegatedKeys = &keys, nil
			if err := ctx.validate(); err == nil {
				t.Errorf("accepted %+v", keys)
			}
			ctx.PersonalKeys, ctx.DelegatedKeys = nil, &keys
			if err := ctx.validate(); err == nil {
				t.Errorf("accepted delegated %+v", keys)
			}
		}
	}
	ctx.Backend, ctx.Local = "local", &Local{UserCAKey: "ca"}
	ctx.PersonalKeys, ctx.DelegatedKeys = &PersonalKeys{TransitMount: "ssh-keys", IndexMount: "secret"}, nil
	if err := ctx.validate(); err == nil {
		t.Fatal("accepted personal keys on the local backend")
	}
	ctx.PersonalKeys, ctx.DelegatedKeys = nil, ctx.PersonalKeys
	ctx.DelegatedKeys.Owner = KeyOwner{Source: OwnerTokenMetadata, Field: "oid"}
	if err := ctx.validate(); err == nil {
		t.Fatal("accepted delegated keys on the local backend")
	}
}

func TestSaveSkipsUnchangedAndRefusesNixStore(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("relies on Unix directory modes and symlinks")
	}
	dir := t.TempDir()
	store := filepath.Join(dir, "nix", "store", "abc-certssh-config.yaml")
	if err := os.MkdirAll(filepath.Dir(store), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store, []byte("current: a\ncontexts:\n  a: {address: \"https://a.example.com\"}\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(store), 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Dir(store), 0o755) })
	link := filepath.Join(dir, "config.yaml")
	if err := os.Symlink(store, link); err != nil {
		t.Fatal(err)
	}
	c, err := Load(link)
	if err != nil {
		t.Fatal(err)
	}
	c.Current = "a"
	if err := c.Save(); err != nil {
		t.Fatalf("an unchanged config must not be written: %v", err)
	}
	c.Contexts["a"].Namespace = "x"
	if err := c.Save(); err == nil {
		t.Fatal("writing a read-only target should fail")
	}

	// A symlink into a writable dotfiles checkout is written through.
	dotfiles := filepath.Join(dir, "dotfiles", "certssh.yaml")
	if err := os.MkdirAll(filepath.Dir(dotfiles), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dotfiles, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	link2 := filepath.Join(dir, "config2.yaml")
	if err := os.Symlink(dotfiles, link2); err != nil {
		t.Fatal(err)
	}
	c2, err := Load(link2)
	if err != nil {
		t.Fatal(err)
	}
	c2.Contexts = map[string]*Context{"b": {Address: "https://b.example.com"}}
	if err := c2.Save(); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Lstat(link2); fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("the symlink was replaced by a file")
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "config.yaml")
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	c.Contexts = map[string]*Context{
		"b": {Address: "https://b.example.com"},
		"a": {Address: "https://a.example.com", Login: map[string]Login{"human": {Mount: "entra"}}},
	}
	c.Current = "b"
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Contexts["a"].LoginFor("human").Mount != "entra" {
		t.Fatal("login settings lost")
	}
	if names := got.Names(); len(names) != 2 || names[0] != "b" {
		t.Fatalf("current context must come first: %v", names)
	}
	if name, _, err := got.Resolve(""); err != nil || name != "b" {
		t.Fatalf("resolve: %v %v", name, err)
	}
}

// layered writes a system file and a user file and loads them together.
func layered(t *testing.T, system, user string) (*Config, string) {
	t.Helper()
	dir := t.TempDir()
	sys := filepath.Join(dir, "system.yaml")
	if err := os.WriteFile(sys, []byte(system), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CERTSSH_SYSTEM_CONFIG", sys)
	path := filepath.Join(dir, "user", "config.yaml")
	if user != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(user), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return c, path
}

const systemFile = `current: corp
contexts:
  corp:
    address: https://openbao.example.com
    login:
      human: {method: oidc, mount: entra}
agent:
  unknown_host: none
`

func TestSystemConfigIsManagedAndEnforced(t *testing.T) {
	c, path := layered(t, systemFile, "agent:\n  unknown_host: all\n  upstream: /run/agent.sock\n")
	if c.Current != "corp" || !c.IsManaged("corp") || c.Contexts["corp"].LoginFor("human").Mount != "entra" {
		t.Fatalf("system context not loaded: current %q managed %v", c.Current, c.IsManaged("corp"))
	}
	if c.Agent.UnknownHostPolicy() != "none" || c.Agent.Upstream != "/run/agent.sock" {
		t.Fatalf("agent settings: system ones are enforced, the rest are the user's: %+v", c.Agent)
	}
	// Logging in without flags changes nothing, so nothing is written.
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "corp") || !strings.Contains(string(data), "unknown_host: all") {
		t.Fatalf("user file must keep only the user's settings:\n%s", data)
	}
	c.Contexts["corp"].Login["human"] = Login{Mount: "other"}
	if err := c.Save(); err == nil || !strings.Contains(err.Error(), "managed by") {
		t.Fatalf("changing a managed context: %v", err)
	}
}

func TestUserContextsAndCurrentLayerOverTheSystem(t *testing.T) {
	c, path := layered(t, systemFile, "")
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("an unchanged layered config created a user file")
	}
	c.Contexts["lab"] = &Context{Address: "https://lab.example.com"}
	c.Current = "lab"
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	again, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if again.Current != "lab" || again.IsManaged("lab") || !again.IsManaged("corp") || len(again.Contexts) != 2 {
		t.Fatalf("reloaded: current %q contexts %v", again.Current, again.Names())
	}
}

func TestUserCannotRedefineAManagedContext(t *testing.T) {
	dir := t.TempDir()
	sys := filepath.Join(dir, "system.yaml")
	_ = os.WriteFile(sys, []byte(systemFile), 0o600)
	t.Setenv("CERTSSH_SYSTEM_CONFIG", sys)
	user := filepath.Join(dir, "config.yaml")
	_ = os.WriteFile(user, []byte("contexts:\n  corp: {address: \"https://evil.example.com\"}\n"), 0o600)
	if _, err := Load(user); err == nil || !strings.Contains(err.Error(), "managed by") {
		t.Fatalf("user file redefining a managed context: %v", err)
	}
}

func TestWAMLoginValidation(t *testing.T) {
	wam := Login{Method: "wam", Mount: "entra-wam", ClientID: "c", TenantID: "t", Scope: "api://a/certssh",
		Fallback: &Login{Method: "oidc", Mount: "entra"}}
	ctx := func(persona string, l Login) *Config {
		return &Config{Contexts: map[string]*Context{"a": {Address: "https://a.example.com", Login: map[string]Login{persona: l}}}}
	}
	if err := ctx(PersonaHuman, wam).Validate(); err != nil {
		t.Fatal(err)
	}
	if l := ctx(PersonaHuman, wam).Contexts["a"].LoginFor(PersonaHuman); l.Fallback.Callback != "client" || l.Fallback.ListenAddress != "localhost:8250" {
		t.Fatalf("fallback defaults: %+v", l.Fallback)
	}
	if err := ctx(PersonaAgent, wam).Validate(); err == nil {
		t.Error("wam signs in as the Windows user and must not be used for agents")
	}
	missing := wam
	missing.Scope = ""
	if err := ctx(PersonaHuman, missing).Validate(); err == nil {
		t.Error("wam without a scope must be rejected")
	}
	nested := wam
	nested.Fallback = &wam
	if err := ctx(PersonaHuman, nested).Validate(); err == nil {
		t.Error("a wam fallback must be rejected")
	}
}
