package openbao

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/openbao/openbao/api/v2"
	"github.com/tink-crypto/tink-go/v2/kwp/subtle"

	"github.com/vexxhost/certssh/internal/backend"
)

// Transit BYOK expects RSA-OAEP(SHA-256, ephemeral AES key) followed by
// AES-KWP (RFC 5649) of the PKCS#8 DER, encoded together as base64.
func (b *Backend) wrapPersonal(ctx context.Context, s *backend.Session, c *api.Client, private crypto.Signer) (string, error) {
	wrappingKey, err := c.Logical().ReadWithContext(ctx, b.ctx.PersonalKeys.TransitMount+"/wrapping_key")
	if err != nil {
		return "", fmt.Errorf("reading Transit wrapping key: %w", b.classify(ctx, s, err))
	}
	var public string
	if wrappingKey != nil {
		public, _ = wrappingKey.Data["public_key"].(string)
	}
	block, _ := pem.Decode([]byte(public))
	if block == nil || block.Type != "PUBLIC KEY" {
		return "", errors.New("missing or invalid Transit wrapping key")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return "", err
	}
	wrapping, ok := pub.(*rsa.PublicKey)
	if !ok || wrapping.N.BitLen() != 4096 {
		return "", errors.New("expected an RSA-4096 Transit wrapping key")
	}
	kek := make([]byte, 32)
	defer clear(kek)
	if _, err := rand.Read(kek); err != nil {
		return "", err
	}
	envelope, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, wrapping, kek, nil)
	if err != nil {
		return "", err
	}
	kwp, err := subtle.NewKWP(kek)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return "", err
	}
	defer clear(der)
	wrapped, err := kwp.Wrap(der)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(append(envelope, wrapped...)), nil
}
