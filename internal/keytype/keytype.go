// Package keytype lists the types of key the agent can create for signing in
// with certificates. A new type is one more entry in types.
package keytype

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Type is one type of agent key.
type Type struct {
	// Name is the value of agent.key_type and of a context's key_type.
	Name string
	// SSH is the public key algorithm OpenSSH calls it.
	SSH string
	// RoleEntry allows the type in a signing role's allowed_user_key_lengths.
	RoleEntry string
	// Curve is the curve of an ECDSA key, the only kind a TPM can hold, and
	// nil for other types.
	Curve elliptic.Curve

	generate func() (crypto.Signer, error)
}

var (
	// ECDSAP384 is the default.
	ECDSAP384 = Type{Name: "ecdsa-p384", SSH: ssh.KeyAlgoECDSA384, RoleEntry: `"ec": 384`, Curve: elliptic.P384(),
		generate: func() (crypto.Signer, error) { return ecdsa.GenerateKey(elliptic.P384(), rand.Reader) }}
	// Ed25519 is for signing roles and servers that do not accept P-384.
	Ed25519 = Type{Name: "ed25519", SSH: ssh.KeyAlgoED25519, RoleEntry: `"ed25519": 0`,
		generate: func() (crypto.Signer, error) {
			_, k, err := ed25519.GenerateKey(rand.Reader)
			return k, err
		}}
	// ECDSAP256 cannot be configured. The agent uses it only in a TPM that
	// does not support P-384.
	ECDSAP256 = Type{Name: "ecdsa-p256", SSH: ssh.KeyAlgoECDSA256, RoleEntry: `"ec": 256`, Curve: elliptic.P256()}
)

// types are the types that can be configured, the default first.
var types = []Type{ECDSAP384, Ed25519}

// Parse returns the type a setting names; an empty setting is the default.
func Parse(name string) (Type, error) {
	if name == "" {
		return types[0], nil
	}
	names := make([]string, len(types))
	for i, t := range types {
		if t.Name == name {
			return t, nil
		}
		names[i] = t.Name
	}
	return Type{}, fmt.Errorf("%q must be %s", name, strings.Join(names, " or "))
}

// Of returns the type of a key the agent created.
func Of(key ssh.PublicKey) Type {
	for _, t := range append([]Type{ECDSAP256}, types...) {
		if t.SSH == key.Type() {
			return t
		}
	}
	return Type{Name: key.Type(), SSH: key.Type()}
}

// Generate creates a key of this type in memory.
func (t Type) Generate() (ssh.Signer, error) {
	if t.generate == nil {
		return nil, fmt.Errorf("%s keys are not created in memory", t.Name)
	}
	k, err := t.generate()
	if err != nil {
		return nil, err
	}
	return ssh.NewSignerFromSigner(k)
}
