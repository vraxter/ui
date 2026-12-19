package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func TestDeriveHubWebURL(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"https://hub.vraxter.io/registry", "https://hub.vraxter.io"},
		{"https://hub.corp.local:8443/registry/", "https://hub.corp.local:8443"},
		{"http://10.0.5.12:8080/registry", "http://10.0.5.12:8080"},
		{"file:///srv/vraxter/hub/registry", ""},
		{"", defaultHubWebURL},
	}
	for _, tc := range cases {
		if got := deriveHubWebURL(tc.in); got != tc.want {
			t.Fatalf("deriveHubWebURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestBuildHubTLSConfig(t *testing.T) {
	if cfg, err := buildHubTLSConfig(nil); err != nil || cfg != nil {
		t.Fatalf("empty CA PEM expected (nil, nil), got (%v, %v)", cfg, err)
	}
	if _, err := buildHubTLSConfig([]byte("not-a-pem")); err == nil {
		t.Fatal("expected error for invalid PEM in hub CA bytes")
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "vraxter-test-hub-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	cfg, err := buildHubTLSConfig(pemBytes)
	if err != nil || cfg == nil || cfg.RootCAs == nil || cfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("valid CA expected TLS 1.2 config with RootCAs, got (%+v, %v)", cfg, err)
	}
}
