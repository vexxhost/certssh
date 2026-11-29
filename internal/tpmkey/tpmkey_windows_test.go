//go:build windows

package tpmkey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Needs a TPM 2.0, which CI runners lack: run with CERTSSH_TEST_TPM=1 on a
// laptop.
func TestTPMKey(t *testing.T) {
	if os.Getenv("CERTSSH_TEST_TPM") == "" {
		t.Skip("set CERTSSH_TEST_TPM=1 on a machine with a TPM 2.0")
	}
	k, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer k.Delete() //nolint:errcheck

	digest := sha256.Sum256([]byte("session id"))
	sig, err := k.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(k.Public().(*ecdsa.PublicKey), digest[:], sig) {
		t.Fatal("TPM signature does not verify")
	}

	signer, err := ssh.NewSignerFromSigner(k)
	if err != nil {
		t.Fatal(err)
	}
	if signer.PublicKey().Type() != ssh.KeyAlgoECDSA256 {
		t.Fatalf("key type %s", signer.PublicKey().Type())
	}
	sshSig, err := signer.Sign(rand.Reader, []byte("challenge"))
	if err != nil {
		t.Fatal(err)
	}
	if err := signer.PublicKey().Verify([]byte("challenge"), sshSig); err != nil {
		t.Fatal(err)
	}

	if err := k.Delete(); err != nil {
		t.Fatal(err)
	}
	if n, err := DeleteStale(); err != nil || n != 0 {
		t.Fatalf("after deleting, %d keys were left (%v)", n, err)
	}
}
