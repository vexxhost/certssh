package config

import (
	"strings"
	"testing"
)

func TestPolicyConfig(t *testing.T) {
	c, err := policyConfig(map[string]any{
		policyAddress: "https://openbao.example.com", policyMount: "entra",
		policyLoginOnDemand: uint64(0), policyKeyStorage: "tpm-preferred",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := c.Contexts["openbao.example.com"]
	if c.Current != "openbao.example.com" || ctx == nil || ctx.Address != "https://openbao.example.com" {
		t.Fatalf("context: %+v", c)
	}
	if l := ctx.LoginFor(PersonaHuman); l.Method != "oidc" || l.Mount != "entra" {
		t.Fatalf("login %+v", l)
	}
	// A disabled policy enforces off, which a plain false could not.
	if c.Agent.LoginOnDemand == nil || *c.Agent.LoginOnDemand || c.Agent.Key != "tpm-preferred" {
		t.Fatalf("agent %+v", c.Agent)
	}
	if fields := setFields(c.Agent); len(fields) != 2 {
		t.Fatalf("enforced agent fields %v, want login_on_demand and key", fields)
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

func TestPolicyRejectsBadValues(t *testing.T) {
	for _, values := range []map[string]any{
		{policyAddress: "openbao.example.com"},
		{policyAddress: uint64(1)},
		{policyLoginOnDemand: "yes"},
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
