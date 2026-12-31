package config

import (
	"strings"
	"testing"
)

func TestPolicyConfig(t *testing.T) {
	c, err := policyConfig(map[string]any{
		policyAddress: "https://openbao.example.com", policyMount: "entra",
		policyLoginOnDemand: uint64(0), policyKeyStorage: "tpm-preferred", policyKeyType: "ed25519", policyKeyFallback: uint64(0),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := c.Contexts["openbao.example.com"]
	if c.Current != "openbao.example.com" || ctx == nil || ctx.Address != "https://openbao.example.com" || ctx.PersonalKeys != nil {
		t.Fatalf("context: %+v", c)
	}
	if l := ctx.LoginFor(PersonaHuman); l.Method != "oidc" || l.Mount != "entra" {
		t.Fatalf("login %+v", l)
	}
	// A disabled policy enforces off, which a plain false could not.
	if c.Agent.LoginOnDemand == nil || *c.Agent.LoginOnDemand || c.Agent.Key != "tpm-preferred" || c.Agent.KeyType != "ed25519" ||
		c.Agent.KeyTypeFallback == nil || *c.Agent.KeyTypeFallback {
		t.Fatalf("agent %+v", c.Agent)
	}
	if fields := setFields(c.Agent); len(fields) != 4 {
		t.Fatalf("enforced agent fields %v, want login_on_demand, key, key_type and key_type_fallback", fields)
	}
}

func TestPolicyWindowsSignIn(t *testing.T) {
	c, err := policyConfig(map[string]any{
		policyAddress: "https://openbao.example.com", policyMount: "entra",
		policyWAMClientID: "client", policyWAMTenantID: "tenant", policyWAMScope: "api://app/certssh", policyWAMMount: "entra-wam",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	l := c.Contexts["openbao.example.com"].LoginFor(PersonaHuman)
	if l.Method != "wam" || l.Mount != "entra-wam" || l.Fallback == nil || l.Fallback.Mount != "entra" {
		t.Fatalf("login %+v (fallback %+v)", l, l.Fallback)
	}
}

func TestPolicyPersonalKeys(t *testing.T) {
	p, err := policyConfig(map[string]any{
		policyAddress: "https://openbao.example.com", policyMount: "entra",
		policyTransitMount: " ssh-keys ", policyIndexMount: "secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	var c Config
	if err := c.layer(PolicyKey, p); err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	ctx := c.Contexts[c.Current]
	if !c.IsManaged(c.Current) || ctx.LoginFor(PersonaHuman).Mount != "entra" || ctx.PersonalKeys == nil ||
		*ctx.PersonalKeys != (PersonalKeys{TransitMount: "ssh-keys", IndexMount: "secret"}) {
		t.Fatalf("unexpected managed context: %+v", ctx)
	}
	ctx.PersonalKeys.IndexMount = "other"
	if err := c.CheckManaged(); err == nil {
		t.Fatal("accepted changed managed index mount")
	}
}

func TestPolicyPersonalOwnerField(t *testing.T) {
	values := map[string]any{
		policyAddress: "https://openbao.example.com", policyTransitMount: "ssh-keys-v2",
		policyIndexMount: "certssh-index-v2", policyOwnerField: " oid ",
	}
	p, err := policyConfig(values)
	if err != nil {
		t.Fatal(err)
	}
	var c Config
	if err := c.layer(PolicyKey, p); err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	ctx := c.Contexts[c.Current]
	want := KeyOwner{Source: OwnerTokenMetadata, Field: "oid"}
	if ctx.PersonalKeys == nil || ctx.PersonalKeys.Owner != want || ctx.DelegatedKeys != nil {
		t.Fatalf("unexpected managed keys: %+v, delegated: %+v", ctx.PersonalKeys, ctx.DelegatedKeys)
	}
	ctx.PersonalKeys.Owner = KeyOwner{}
	if err := c.CheckManaged(); err == nil {
		t.Fatal("accepted changed managed owner")
	}
	values[policyOwnerField] = "invalid/field"
	p, err = policyConfig(values)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "personal_keys.owner.field") {
		t.Errorf("invalid policy owner field: %v", err)
	}
}

func TestPolicyRejectsBadValues(t *testing.T) {
	for _, values := range []map[string]any{
		{policyAddress: "openbao.example.com"},
		{policyAddress: uint64(1)},
		{policyLoginOnDemand: "yes"},
		{policyTransitMount: "ssh-keys", policyIndexMount: "secret"},
		{policyAddress: "https://x", policyTransitMount: "ssh-keys"},
		{policyAddress: "https://x", policyIndexMount: "secret"},
		{policyAddress: "https://x", policyTransitMount: uint64(1), policyIndexMount: "secret"},
		{policyAddress: "https://x", policyTransitMount: "ssh-keys", policyIndexMount: uint64(1)},
		{policyAddress: "https://x", policyOwnerField: "oid"},
		{policyAddress: "https://x", policyTransitMount: "ssh-keys", policyIndexMount: "secret", policyOwnerField: uint64(1)},
	} {
		if _, err := policyConfig(values); err == nil {
			t.Errorf("accepted %v", values)
		}
	}
}

func TestPolicyOnlyAgentSettings(t *testing.T) {
	c, err := policyConfig(map[string]any{policyLoginOnDemand: uint64(1)})
	if err != nil || len(c.Contexts) != 0 || !c.Agent.OnDemand() {
		t.Fatalf("%+v %v", c, err)
	}
	if !strings.HasPrefix(PolicyKey, `HKLM\Software\Policies\`) {
		t.Fatal("policies must live where only administrators can write")
	}
}
