//go:build windows

package tpmkey

import (
	"crypto/elliptic"
	"crypto/rand"
	"errors"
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
	for want, curve := range map[string]elliptic.Curve{
		ssh.KeyAlgoECDSA256: elliptic.P256(),
		ssh.KeyAlgoECDSA384: elliptic.P384(),
	} {
		t.Run(want, func(t *testing.T) {
			k, err := New(curve)
			if errors.Is(err, ErrUnsupported) && curve == elliptic.P384() {
				t.Skip(err)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer k.Delete() //nolint:errcheck

			// SSH hashes with SHA-256 for P-256 and SHA-384 for P-384.
			signer, err := ssh.NewSignerFromSigner(k)
			if err != nil {
				t.Fatal(err)
			}
			if signer.PublicKey().Type() != want {
				t.Fatalf("key type %s", signer.PublicKey().Type())
			}
			sig, err := signer.Sign(rand.Reader, []byte("challenge"))
			if err != nil {
				t.Fatal(err)
			}
			if err := signer.PublicKey().Verify([]byte("challenge"), sig); err != nil {
				t.Fatal(err)
			}

			if err := k.Delete(); err != nil {
				t.Fatal(err)
			}
			if n, err := DeleteStale(); err != nil || n != 0 {
				t.Fatalf("after deleting, %d keys were left (%v)", n, err)
			}
		})
	}
}
