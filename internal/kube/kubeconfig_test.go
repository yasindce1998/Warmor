package kube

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
	"testing"
	"time"
)

func writeTestCertAndKey(t *testing.T, dir, prefix string) (certPath, keyPath string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: prefix},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPath = filepath.Join(dir, prefix+".crt")
	keyPath = filepath.Join(dir, prefix+".key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestLoadKubeconfig_ResolvesRelativePathsAgainstConfigDir(t *testing.T) {
	kcDir := t.TempDir()
	otherDir := t.TempDir()
	caPath, _ := writeTestCertAndKey(t, kcDir, "ca")
	writeTestCertAndKey(t, kcDir, "client")

	// Relative paths in kubeconfig must resolve from kcDir even when cwd is otherDir.
	kcPath := filepath.Join(kcDir, "config")
	content := `current-context: test
clusters:
- name: c
  cluster:
    server: https://127.0.0.1:6443
    certificate-authority: ca.crt
contexts:
- name: test
  context:
    cluster: c
    user: u
users:
- name: u
  user:
    client-certificate: client.crt
    client-key: client.key
`
	if err := os.WriteFile(kcPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(otherDir)

	cfg, err := LoadKubeconfig(kcPath)
	if err != nil {
		t.Fatalf("LoadKubeconfig failed from outside kubeconfig dir: %v", err)
	}
	if cfg.TLS.RootCAs == nil || len(cfg.TLS.Certificates) != 1 {
		t.Fatalf("expected CA pool and client certificate loaded, got RootCAs=%v certs=%d", cfg.TLS.RootCAs, len(cfg.TLS.Certificates))
	}

	// Absolute paths remain unchanged.
	absContent := `current-context: test
clusters:
- name: c
  cluster:
    server: https://127.0.0.1:6443
    certificate-authority: ` + caPath + `
contexts:
- name: test
  context:
    cluster: c
    user: u
users:
- name: u
  user:
    token: tok
`
	absKC := filepath.Join(kcDir, "config-abs")
	if err := os.WriteFile(absKC, []byte(absContent), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKubeconfig(absKC); err != nil {
		t.Fatalf("LoadKubeconfig with absolute CA failed: %v", err)
	}
}
