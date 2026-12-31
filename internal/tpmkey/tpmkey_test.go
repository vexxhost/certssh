package tpmkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"testing"
)

var curves = []struct {
	elliptic.Curve
	magic uint32
	size  int
}{
	{elliptic.P256(), eccPublicP256Magic, 32},
	{elliptic.P384(), eccPublicP384Magic, 48},
}

func TestParseECCPublicBlob(t *testing.T) {
	for i, c := range curves {
		priv, err := ecdsa.GenerateKey(c.Curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		blob := make([]byte, 8)
		binary.LittleEndian.PutUint32(blob[0:], c.magic)
		binary.LittleEndian.PutUint32(blob[4:], uint32(c.size))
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
		blob[len(blob)-1] ^= 1
		if _, err := parseECCPublicBlob(blob[:20]); err == nil {
			t.Fatal("accepted a truncated blob")
		}
		binary.LittleEndian.PutUint32(blob[0:], curves[1-i].magic)
		if _, err := parseECCPublicBlob(blob); err == nil {
			t.Fatal("accepted a key of the other curve's size")
		}
	}
}

func TestRawSignatureBecomesASN1(t *testing.T) {
	for _, c := range curves {
		priv, err := ecdsa.GenerateKey(c.Curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		digest := make([]byte, c.size)
		if _, err := rand.Read(digest); err != nil {
			t.Fatal(err)
		}
		r, s, err := ecdsa.Sign(rand.Reader, priv, digest)
		if err != nil {
			t.Fatal(err)
		}
		raw := append(r.FillBytes(make([]byte, c.size)), s.FillBytes(make([]byte, c.size))...)
		der, err := rawToDER(raw)
		if err != nil {
			t.Fatal(err)
		}
		if !ecdsa.VerifyASN1(&priv.PublicKey, digest, der) {
			t.Fatal("converted signature does not verify")
		}
		if _, err := rawToDER(raw[:len(raw)-1]); err == nil {
			t.Fatal("accepted an odd-length signature")
		}
	}
}

func TestUnsupportedStatus(t *testing.T) {
	for code, want := range map[uint32]bool{
		0x80090029: true,  // NTE_NOT_SUPPORTED
		0x80090008: true,  // NTE_BAD_ALGID
		0x802800a6: true,  // TPM_RC_CURVE
		0x802802e6: true,  // TPM_RC_CURVE about parameter 2
		0x80280083: true,  // TPM_RC_HASH
		0x80280092: true,  // TPM_RC_SCHEME
		0x80090027: false, // NTE_INVALID_PARAMETER
		0x80090030: false, // NTE_DEVICE_NOT_READY
		0x80280921: false, // TPM_RC_LOCKOUT
		0x80280922: false, // TPM_RC_RETRY
		0x80280026: false, // a TPM 1.2 code
		0x8028008e: false, // TPM_RC_AUTH_FAIL
		0x80070005: false, // E_ACCESSDENIED
	} {
		if got := unsupported(code); got != want {
			t.Errorf("%#x: %v, want %v", code, got, want)
		}
	}
}
