package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/vexxhost/certssh/internal/config"
	"github.com/vexxhost/certssh/internal/wam"
)

// cmdWAMCheck asks Windows for the sign-in token the wam login method would
// use and shows the claims OpenBao checks, without logging in or printing
// the token. It is for setting up the Entra applications and the JWT mount.
func cmdWAMCheck(g *globals, args []string) error {
	fs := newFlagSet(g, "wam-check", "wam-check [-context name] [-tenant id] [-client id] [-scope scope]")
	contextName := fs.String("context", "", "context whose human login to check (default: current)")
	tenant := fs.String("tenant", "", "Entra tenant ID (default: from the context)")
	client := fs.String("client", "", "client application ID (default: from the context)")
	scope := fs.String("scope", "", "scope to request (default: from the context)")
	if _, err := parseInterspersed(fs, args); err != nil {
		return err
	}
	if *tenant == "" || *client == "" || *scope == "" {
		cfg, err := g.load()
		if err != nil {
			return err
		}
		_, ctx, err := cfg.Resolve(*contextName)
		if err != nil {
			return err
		}
		l := ctx.LoginFor(config.PersonaHuman)
		if l.Method != "wam" {
			return errors.New("the context's human login does not use the wam method; pass -tenant, -client and -scope")
		}
		set := func(dst *string, v string) {
			if *dst == "" {
				*dst = v
			}
		}
		set(tenant, l.TenantID)
		set(client, l.ClientID)
		set(scope, l.Scope)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	token, err := wam.Token(ctx, *tenant, *client, *scope)
	if err != nil {
		return fmt.Errorf("no token from Windows: %w", err)
	}
	claims, err := jwtClaims(token)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(g.out, 0, 0, 2, ' ', 0)
	defer w.Flush()
	fmt.Fprintln(w, "Windows issued a token silently.")
	for _, c := range []struct{ label, claim string }{
		{"Issuer", "iss"}, {"Audience", "aud"}, {"Client", "azp"}, {"Scopes", "scp"},
		{"User", "preferred_username"}, {"Token version", "ver"},
	} {
		fmt.Fprintf(w, "%s\t%v\n", c.label, claims[c.claim])
	}
	switch groups := claims["groups"].(type) {
	case []any:
		fmt.Fprintf(w, "Groups\t%d\n", len(groups))
	default:
		fmt.Fprintf(w, "Groups\tnone in the token (add a groups claim to the OpenBao application)\n")
	}
	if exp, ok := claims["exp"].(float64); ok {
		fmt.Fprintf(w, "Expires\t%s\n", time.Unix(int64(exp), 0).Local().Format(time.RFC1123))
	}
	return nil
}

// jwtClaims decodes a JWT's claims without verifying it; OpenBao verifies.
func jwtClaims(token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("the token from Windows is not a JWT")
	}
	data, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decoding the token: %w", err)
	}
	claims := map[string]any{}
	if err := json.Unmarshal(data, &claims); err != nil {
		return nil, fmt.Errorf("decoding the token: %w", err)
	}
	return claims, nil
}
