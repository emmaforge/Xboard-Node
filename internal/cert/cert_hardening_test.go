package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestAtomicWriteFile_EnforcesPermOverLeftoverTmp covers the audit
// finding that os.WriteFile's perm only applies on creation: a leftover
// temp file with loose permissions must not leak them into the renamed
// private key.
func TestAtomicWriteFile_EnforcesPermOverLeftoverTmp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "key.pem")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte("stale"), 0o644); err != nil {
		t.Fatalf("seed leftover tmp: %v", err)
	}
	if err := atomicWriteFile(path, []byte("secret"), 0o600); err != nil {
		t.Fatalf("atomicWriteFile: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat result: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("key.pem perm = %o, want 0600", got)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read result: %v", err)
	}
	if string(data) != "secret" {
		t.Fatalf("key.pem content = %q, want %q", data, "secret")
	}
}

func generateExpiredPair(t *testing.T, domain string) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    time.Now().Add(-72 * time.Hour),
		NotAfter:     time.Now().Add(-24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return
}

// TestValidateKeyPair_RejectsExpiredCert covers the audit finding that
// file/content certificates were never checked for expiry, so an
// expired pair loaded "successfully" and was served to clients.
func TestValidateKeyPair_RejectsExpiredCert(t *testing.T) {
	certPEM, keyPEM := generateExpiredPair(t, "expired.example.com")
	err := validateKeyPair(certPEM, keyPEM)
	if err == nil {
		t.Fatal("validateKeyPair accepted an expired certificate")
	}
	if !strings.Contains(err.Error(), "expired") {
		t.Fatalf("error = %q, want it to mention expiry", err)
	}
}

func TestValidateKeyPair_AcceptsValidCert(t *testing.T) {
	certPEM, keyPEM := generateSelfSignedPair(t, "valid.example.com")
	if err := validateKeyPair(certPEM, keyPEM); err != nil {
		t.Fatalf("validateKeyPair rejected a valid pair: %v", err)
	}
}
