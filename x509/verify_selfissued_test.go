package x509

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"github.com/google/certificate-transparency-go/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func newTestCert(t *testing.T, tmpl, parent *Certificate, pub, parentPriv any) *Certificate {
	t.Helper()
	der, err := CreateCertificate(rand.Reader, tmpl, parent, pub, parentPriv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert
}

func TestVerifySelfIssuedIntermediateNotCountedForPathLen(t *testing.T) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTmpl := &Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              KeyUsageCertSign | KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	root := newTestCert(t, rootTmpl, rootTmpl, rootKey.Public(), rootKey)

	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	interTmpl := &Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "rollover"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              KeyUsageCertSign | KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	inter := newTestCert(t, interTmpl, root, interKey.Public(), rootKey)

	rolloverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rolloverTmpl := &Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "rollover"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              KeyUsageCertSign | KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rollover := newTestCert(t, rolloverTmpl, inter, rolloverKey.Public(), interKey)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &Certificate{
		SerialNumber: big.NewInt(4),
		Subject:      pkix.Name{CommonName: "leaf"},
		DNSNames:     []string{"example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     KeyUsageDigitalSignature,
	}
	leaf := newTestCert(t, leafTmpl, rollover, leafKey.Public(), rolloverKey)

	interPool := NewCertPool()
	interPool.AddCert(inter)
	interPool.AddCert(rollover)

	roots := NewCertPool()
	roots.AddCert(root)

	if _, err := leaf.Verify(VerifyOptions{
		DNSName:       "example.com",
		Roots:         roots,
		Intermediates: interPool,
		KeyUsages:     []ExtKeyUsage{ExtKeyUsageAny},
	}); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}
