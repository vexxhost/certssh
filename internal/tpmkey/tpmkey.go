// Package tpmkey creates the agent's SSH key inside the TPM, through the
// Windows Microsoft Platform Crypto Provider, so the private key can be used
// on this device but never read or copied off it. TPMs implement ECDSA (not
// Ed25519) on P-256, and some also on P-384. OpenSSH has accepted both since
// 5.7.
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

// ErrUnsupported means the TPM reported that it does not implement the curve,
// or the hash that goes with it.
var ErrUnsupported = errors.New("not supported by this TPM")

// unsupported reports whether a Windows status says the TPM lacks the
// algorithm, as opposed to being absent, busy, locked or broken.
func unsupported(code uint32) bool {
	switch code {
	case 0x80090029, // NTE_NOT_SUPPORTED
		0x80090008: // NTE_BAD_ALGID
		return true
	}
	// TPM 2.0 response codes arrive under their own facility. In the format
	// about a parameter (bit 7), the low six bits are the error and the others
	// say which parameter.
	if code>>16 != 0x8028 || code&0x80 == 0 {
		return false
	}
	switch code & 0x3f {
	case 0x03, // TPM_RC_HASH
		0x12, // TPM_RC_SCHEME
		0x26: // TPM_RC_CURVE
		return true
	}
	return false
}

// First bytes of a BCRYPT_ECCPUBLIC_BLOB.
const (
	eccPublicP256Magic = 0x31534345 // BCRYPT_ECDSA_PUBLIC_P256_MAGIC ("ECS1")
	eccPublicP384Magic = 0x33534345 // BCRYPT_ECDSA_PUBLIC_P384_MAGIC ("ECS3")
)

// parseECCPublicBlob decodes a BCRYPT_ECCPUBLIC_BLOB: a BCRYPT_ECCKEY_BLOB
// header (magic, key length) followed by X and Y.
func parseECCPublicBlob(b []byte) (*ecdsa.PublicKey, error) {
	if len(b) < 8 {
		return nil, errors.New("public key blob too short")
	}
	magic := binary.LittleEndian.Uint32(b[0:4])
	size := int(binary.LittleEndian.Uint32(b[4:8]))
	var curve elliptic.Curve
	switch {
	case magic == eccPublicP256Magic && size == 32:
		curve = elliptic.P256()
	case magic == eccPublicP384Magic && size == 48:
		curve = elliptic.P384()
	}
	if curve == nil || len(b) != 8+2*size {
		return nil, fmt.Errorf("not a P-256 or P-384 public key blob (magic %#x, %d bytes)", magic, size)
	}
	// The same X and Y, as an uncompressed point; parsing checks it is on
	// the curve.
	pub, err := ecdsa.ParseUncompressedPublicKey(curve, append([]byte{4}, b[8:]...))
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
