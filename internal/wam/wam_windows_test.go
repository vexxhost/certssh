//go:build windows

package wam

import (
	"context"
	"testing"
	"time"
)

// CI runners are not joined to Entra ID, so no token comes back; this
// checks that every call into WinRT returns cleanly instead of crashing.
func TestTokenFailsCleanlyWithoutAnEntraAccount(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	tok, err := Token(ctx, "00000000-0000-0000-0000-000000000000", "00000000-0000-0000-0000-000000000000", "api://00000000-0000-0000-0000-000000000000/certssh")
	t.Logf("token %d bytes, error: %v", len(tok), err)
	if err == nil && tok == "" {
		t.Fatal("no token and no error")
	}
}

func TestHString(t *testing.T) {
	h, err := newHString("certssh ✓")
	if err != nil {
		t.Fatal(err)
	}
	defer h.free()
	if got := h.String(); got != "certssh ✓" {
		t.Fatalf("round trip gave %q", got)
	}
}
