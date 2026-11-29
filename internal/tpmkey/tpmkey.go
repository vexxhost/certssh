// Package tpmkey creates the agent's SSH key inside the TPM, through the
// Windows Microsoft Platform Crypto Provider, so the private key can be used
// on this device but never read or copied off it. TPMs implement ECDSA P-256
// (not Ed25519), which OpenSSH has accepted since 5.7.
package tpmkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
)

// Prefix starts the name of every key the agent creates, so keys left behind
// by an agent that did not exit cleanly can be found and deleted.
const Prefix = "certssh-"

// eccPublicP256Magic is BCRYPT_ECDSA_PUBLIC_P256_MAGIC ("ECS1").
const eccPublicP256Magic = 0x31534345

// parseECCPublicBlob decodes a BCRYPT_ECCPUBLIC_BLOB for a P-256 key:
// a BCRYPT_ECCKEY_BLOB header (magic, key length) followed by X and Y.
func parseECCPublicBlob(b []byte) (*ecdsa.PublicKey, error) {
	if len(b) < 8 {
		return nil, errors.New("public key blob too short")
	}
	magic := binary.LittleEndian.Uint32(b[0:4])
	size := int(binary.LittleEndian.Uint32(b[4:8]))
	if magic != eccPublicP256Magic || size != 32 || len(b) != 8+2*size {
		return nil, fmt.Errorf("not a P-256 public key blob (magic %#x, %d bytes)", magic, size)
	}
	// The same X and Y, as an uncompressed point; parsing checks it is on
	// the curve.
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append([]byte{4}, b[8:]...))
	if err != nil {
		return nil, fmt.Errorf("TPM public key: %w", err)
	}
	return pub, nil
}

// rawToDER converts the r||s signature NCryptSignHash returns into the ASN.1
// form crypto.Signer callers, including x/crypto/ssh, expect.
func rawToDER(raw []byte) ([]byte, error) {
	if len(raw) == 0 || len(raw)%2 != 0 {
		return nil, fmt.Errorf("unexpected signature length %d", len(raw))
	}
	half := len(raw) / 2
	return asn1.Marshal(struct{ R, S *big.Int }{
		new(big.Int).SetBytes(raw[:half]),
		new(big.Int).SetBytes(raw[half:]),
	})
}
