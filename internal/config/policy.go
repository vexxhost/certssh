package config

import (
	"fmt"
	"net/url"
	"strings"
)

// PolicyKey is where the certssh ADMX templates (packaging/windows/admx)
// store their settings. Only administrators can write under
// HKLM\Software\Policies, so no further permission check is needed.
const PolicyKey = `HKLM\Software\Policies\VEXXHOST\certssh`

// Registry values the ADMX templates set. A string value is REG_SZ and a
// flag REG_DWORD (0 or 1).
const (
	policyAddress       = "Address"
	policyMount         = "Mount"
	policyWAMClientID   = "WamClientID"
	policyWAMTenantID   = "WamTenantID"
	policyWAMScope      = "WamScope"
	policyWAMMount      = "WamMount"
	policyLoginOnDemand = "LoginOnDemand"
	policyKeyStorage    = "KeyStorage"
	policyKeyType       = "KeyType"
	policyKeyFallback   = "KeyTypeFallback"
	policyUnknownHost   = "UnknownHost"
	policyTransitMount  = "PersonalTransitMount"
	policyIndexMount    = "PersonalIndexMount"
	policyOwnerField    = "PersonalOwnerField"
)

// PolicyValues lists every value certssh reads from PolicyKey.
var PolicyValues = []string{
	policyAddress, policyMount, policyWAMClientID, policyWAMTenantID, policyWAMScope, policyWAMMount,
	policyLoginOnDemand, policyKeyStorage, policyKeyType, policyKeyFallback, policyUnknownHost,
	policyTransitMount, policyIndexMount, policyOwnerField,
}

// policyConfig turns the policy's registry values (strings, or uint64 for
// DWORDs) into a managed configuration: one context for the CA at Address,
// named after its host, and the agent settings the policy sets.
func policyConfig(values map[string]any) (*Config, error) {
	str := func(name string) (string, error) {
		v, ok := values[name]
		if !ok {
			return "", nil
		}
		s, ok := v.(string)
		if !ok {
			return "", fmt.Errorf("%s must be a string (REG_SZ)", name)
		}
		return strings.TrimSpace(s), nil
	}
	c := &Config{}
	address, err := str(policyAddress)
	if err != nil {
		return nil, err
	}
	if address != "" {
		u, err := url.Parse(address)
		if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return nil, fmt.Errorf("%s %q is not an http(s) URL", policyAddress, address)
		}
		mount, err := str(policyMount)
		if err != nil {
			return nil, err
		}
		login := Login{Method: "oidc", Mount: mount}
		wam := map[string]string{}
		for _, n := range []string{policyWAMClientID, policyWAMTenantID, policyWAMScope, policyWAMMount} {
			if wam[n], err = str(n); err != nil {
				return nil, err
			}
		}
		if wam[policyWAMClientID] != "" {
			fallback := login
			login = Login{Method: "wam", Mount: wam[policyWAMMount], ClientID: wam[policyWAMClientID],
				TenantID: wam[policyWAMTenantID], Scope: wam[policyWAMScope], Fallback: &fallback}
		}
		name := u.Hostname()
		c.Current = name
		c.Contexts = map[string]*Context{name: {Address: address, Login: map[string]Login{PersonaHuman: login}}}
	}
	transit, err := str(policyTransitMount)
	if err != nil {
		return nil, err
	}
	index, err := str(policyIndexMount)
	if err != nil {
		return nil, err
	}
	field, err := str(policyOwnerField)
	if err != nil {
		return nil, err
	}
	if transit != "" || index != "" || field != "" {
		if address == "" || transit == "" || index == "" {
			return nil, fmt.Errorf("personal keys require %s, %s and %s", policyAddress, policyTransitMount, policyIndexMount)
		}
		keys := &PersonalKeys{TransitMount: transit, IndexMount: index}
		if field != "" {
			keys.Owner = KeyOwner{Source: OwnerTokenMetadata, Field: field}
		}
		c.Contexts[c.Current].PersonalKeys = keys
	}
	for name, field := range map[string]**bool{
		policyLoginOnDemand: &c.Agent.LoginOnDemand, policyKeyFallback: &c.Agent.KeyTypeFallback,
	} {
		if v, ok := values[name]; ok {
			n, ok := v.(uint64)
			if !ok {
				return nil, fmt.Errorf("%s must be a number (REG_DWORD)", name)
			}
			on := n != 0
			*field = &on
		}
	}
	if c.Agent.Key, err = str(policyKeyStorage); err != nil {
		return nil, err
	}
	if c.Agent.KeyType, err = str(policyKeyType); err != nil {
		return nil, err
	}
	if c.Agent.UnknownHost, err = str(policyUnknownHost); err != nil {
		return nil, err
	}
	return c, nil
}
