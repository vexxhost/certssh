package tpmkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

func TestParseECCPublicBlob(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blob := make([]byte, 8)
	binary.LittleEndian.PutUint32(blob[0:], eccPublicP256Magic)
	binary.LittleEndian.PutUint32(blob[4:], 32)
	point, err := priv.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		t.Fatal(err)
	}
	blob = append(blob, point[1:]...)
	pub, err := parseECCPublicBlob(blob)
	if err != nil {
		t.Fatal(err)
	}
	if !pub.Equal(&priv.PublicKey) {
		t.Fatal("parsed key differs")
	}
	blob[len(blob)-1] ^= 1
	if _, err := parseECCPublicBlob(blob); err == nil {
		t.Fatal("accepted a point that is not on the curve")
	}
	if _, err := parseECCPublicBlob(blob[:20]); err == nil {
		t.Fatal("accepted a truncated blob")
	}
}

func TestRawSignatureBecomesASN1(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("session"))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	raw := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	der, err := rawToDER(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(&priv.PublicKey, digest[:], der) {
		t.Fatal("converted signature does not verify")
	}
	if _, err := rawToDER(raw[:63]); err == nil {
		t.Fatal("accepted an odd-length signature")
	}
}
