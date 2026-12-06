package web

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
)

func startFakeKernel(t *testing.T, k *fakeConsoleKernel) *grpc.ClientConn {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	gs := grpc.NewServer()
	vraxterv1.RegisterConfigServiceServer(gs, k)
	vraxterv1.RegisterAdminServiceServer(gs, k)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(func() { gs.Stop(); _ = lis.Close() })
	conn, err := grpc.NewClient("passthrough:///bufconn",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func signRS256JWT(t *testing.T, priv *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdrJSON, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid})
	clmJSON, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(clmJSON)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatalf("sign RS256: %v", err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func signEdDSAJWT(t *testing.T, priv ed25519.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdrJSON, _ := json.Marshal(map[string]string{"alg": "EdDSA", "typ": "JWT", "kid": kid})
	clmJSON, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(clmJSON)
	sig := ed25519.Sign(priv, []byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func makeRSAJWKS(pub *rsa.PublicKey, kid string) []byte {
	doc := map[string]any{
		"keys": []map[string]string{{
			"kty": "RSA",
			"kid": kid,
			"use": "sig",
			"alg": "RS256",
			"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		}},
	}
	raw, _ := json.Marshal(doc)
	return raw
}

func makeEd25519JWKS(pub ed25519.PublicKey, kid string) []byte {
	doc := map[string]any{
		"keys": []map[string]string{{
			"kty": "OKP",
			"crv": "Ed25519",
			"kid": kid,
			"use": "sig",
			"alg": "EdDSA",
			"x":   base64.RawURLEncoding.EncodeToString(pub),
		}},
	}
	raw, _ := json.Marshal(doc)
	return raw
}

func TestBFF_OIDC_PinnedJWKS_RS256_AuthN_AuthZ_Split(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa keygen: %v", err)
	}
	fk := &fakeConsoleKernel{
		configJSON: []byte(`{"security":{"rbac":{"bindings":[
			{"principal_id":"lucia.audit@bank.corp","role":"viewer"},
			{"principal_id":"carlos.ops@bank.corp","role":"operator"},
			{"principal_id":"revoked.user@bank.corp","role":"security_admin"}
		]}}}`),
		revokedSubjs: []string{"revoked.user@bank.corp"},
	}
	conn := startFakeKernel(t, fk)
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	bff, err := NewBFF(conn, Config{
		TenantID:       "bank",
		VerticalID:     "payments",
		BootstrapToken: "boot-secret",
		Now:            func() time.Time { return now },
		OIDC: OIDCConfig{
			Enabled:          true,
			Issuer:           "https://sso.bank.corp/",
			ClientID:         "vraxter-console",
			ClaimPrincipal:   "email",
			PinnedJWKSJSON:   makeRSAJWKS(&priv.PublicKey, "bank-rsa-1"),
			DisableBootstrap: true,
		},
	})
	if err != nil {
		t.Fatalf("NewBFF: %v", err)
	}
	srv := httptest.NewServer(bff)
	defer srv.Close()

	// 1. Providers endpoint reflects OIDC airgap pinned JWKS + disabled bootstrap.
	resp, err := http.Get(srv.URL + "/api/auth/providers")
	if err != nil {
		t.Fatalf("providers: %v", err)
	}
	var prov map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&prov)
	resp.Body.Close()
	if prov["oidc_enabled"] != true || prov["bootstrap_enabled"] != false || prov["oidc_airgap_jwks"] != true {
		t.Fatalf("unexpected providers payload: %+v", prov)
	}

	// 2. Bootstrap login must be forbidden when DisableBootstrap is enabled.
	rBoot, _ := http.Post(srv.URL+"/api/auth/login", "application/json", strings.NewReader(`{"token":"boot-secret","operator":"carlos.ops@bank.corp"}`))
	if rBoot.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when bootstrap disabled, got %d", rBoot.StatusCode)
	}
	rBoot.Body.Close()

	// 3. Spoofed JWT role/groups MUST BE IGNORED: lucia.audit@bank.corp is viewer in signed RBAC.
	spoofJWT := signRS256JWT(t, priv, "bank-rsa-1", map[string]any{
		"iss":    "https://sso.bank.corp",
		"aud":    []string{"vraxter-console", "other"},
		"azp":    "vraxter-console",
		"exp":    now.Add(10 * time.Minute).Unix(),
		"nbf":    now.Add(-1 * time.Minute).Unix(),
		"email":  "lucia.audit@bank.corp",
		"role":   "security_admin",
		"groups": []string{"security_admin", "superusers"},
	})
	rOK, _ := http.Post(srv.URL+"/api/auth/oidc/exchange", "application/json", strings.NewReader(`{"id_token":"`+spoofJWT+`"}`))
	if rOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for bound viewer SSO, got %d", rOK.StatusCode)
	}
	var sess map[string]any
	_ = json.NewDecoder(rOK.Body).Decode(&sess)
	rOK.Body.Close()
	if sess["operator"] != "lucia.audit@bank.corp" || sess["role"] != "viewer" {
		t.Fatalf("SECURITY VIOLATION: expected viewer from signed RBAC, got %+v", sess)
	}

	// 4. Unbound SSO user -> 403 Forbidden.
	unboundJWT := signRS256JWT(t, priv, "bank-rsa-1", map[string]any{
		"iss": "https://sso.bank.corp", "aud": "vraxter-console",
		"exp": now.Add(10 * time.Minute).Unix(), "email": "ghost@bank.corp",
	})
	rUnb, _ := http.Post(srv.URL+"/api/auth/oidc/exchange", "application/json", strings.NewReader(`{"id_token":"`+unboundJWT+`"}`))
	if rUnb.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for unbound SSO principal, got %d", rUnb.StatusCode)
	}
	rUnb.Body.Close()

	// 5. Revoked SSO user -> 403 Forbidden even though bound as security_admin!
	revJWT := signRS256JWT(t, priv, "bank-rsa-1", map[string]any{
		"iss": "https://sso.bank.corp", "aud": "vraxter-console",
		"exp": now.Add(10 * time.Minute).Unix(), "email": "revoked.user@bank.corp",
	})
	rRev, _ := http.Post(srv.URL+"/api/auth/oidc/exchange", "application/json", strings.NewReader(`{"id_token":"`+revJWT+`"}`))
	if rRev.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for revoked SSO principal, got %d", rRev.StatusCode)
	}
	rRev.Body.Close()

	// 6. Negative JWT cases (alg:none, expired, wrong iss, wrong aud, future nbf, tampered sig, missing email).
	algNone := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://sso.bank.corp","aud":"vraxter-console","exp":9999999999,"email":"carlos.ops@bank.corp"}`)) + "."
	expiredJWT := signRS256JWT(t, priv, "bank-rsa-1", map[string]any{
		"iss": "https://sso.bank.corp", "aud": "vraxter-console",
		"exp": now.Add(-5 * time.Minute).Unix(), "email": "carlos.ops@bank.corp",
	})
	wrongIssJWT := signRS256JWT(t, priv, "bank-rsa-1", map[string]any{
		"iss": "https://evil.idp", "aud": "vraxter-console",
		"exp": now.Add(5 * time.Minute).Unix(), "email": "carlos.ops@bank.corp",
	})
	wrongAudJWT := signRS256JWT(t, priv, "bank-rsa-1", map[string]any{
		"iss": "https://sso.bank.corp", "aud": "other-app",
		"exp": now.Add(5 * time.Minute).Unix(), "email": "carlos.ops@bank.corp",
	})
	futureNbfJWT := signRS256JWT(t, priv, "bank-rsa-1", map[string]any{
		"iss": "https://sso.bank.corp", "aud": "vraxter-console",
		"nbf": now.Add(5 * time.Minute).Unix(), "exp": now.Add(15 * time.Minute).Unix(), "email": "carlos.ops@bank.corp",
	})
	missingEmailJWT := signRS256JWT(t, priv, "bank-rsa-1", map[string]any{
		"iss": "https://sso.bank.corp", "aud": "vraxter-console",
		"exp": now.Add(5 * time.Minute).Unix(), "sub": "user-123",
	})
	tamperedJWT := spoofJWT[:len(spoofJWT)-4] + "AAAA"

	for name, tok := range map[string]string{
		"alg_none": algNone, "expired": expiredJWT, "wrong_iss": wrongIssJWT,
		"wrong_aud": wrongAudJWT, "future_nbf": futureNbfJWT,
		"missing_claim": missingEmailJWT, "tampered": tamperedJWT, "malformed": "not.a.valid.jwt",
	} {
		rBad, _ := http.Post(srv.URL+"/api/auth/oidc/exchange", "application/json", strings.NewReader(`{"id_token":"`+tok+`"}`))
		if rBad.StatusCode != http.StatusUnauthorized {
			t.Fatalf("case %s: expected 401, got %d", name, rBad.StatusCode)
		}
		rBad.Body.Close()
	}
}

func TestBFF_OIDC_LiveJWKSURL_EdDSA_And_Disabled(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 keygen: %v", err)
	}
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(makeEd25519JWKS(pub, "ed-key-1"))
	}))
	defer jwksSrv.Close()

	fk := &fakeConsoleKernel{
		configJSON: []byte(`{"security":{"rbac":{"bindings":[{"principal_id":"ana.ciso@bank.corp","role":"security_admin"}]}}}`),
	}
	conn := startFakeKernel(t, fk)
	now := time.Now().UTC()

	// Enabled via live JWKS URL (EdDSA)
	bff, err := NewBFF(conn, Config{
		TenantID:   "bank",
		VerticalID: "core",
		Now:        func() time.Time { return now },
		OIDC: OIDCConfig{
			Enabled:  true,
			Issuer:   "https://idp.bank.corp",
			ClientID: "vraxter-ui",
			JWKSURL:  jwksSrv.URL,
		},
	})
	if err != nil {
		t.Fatalf("NewBFF: %v", err)
	}
	srv := httptest.NewServer(bff)
	defer srv.Close()

	tok := signEdDSAJWT(t, priv, "ed-key-1", map[string]any{
		"iss": "https://idp.bank.corp", "aud": "vraxter-ui",
		"exp": now.Add(5 * time.Minute).Unix(), "email": "ana.ciso@bank.corp",
	})
	resp, err := http.Post(srv.URL+"/api/auth/oidc/exchange", "application/json", strings.NewReader(`{"id_token":"`+tok+`"}`))
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for EdDSA live JWKS, got %d", resp.StatusCode)
	}
	var sess map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&sess)
	resp.Body.Close()
	if sess["role"] != "security_admin" || sess["operator"] != "ana.ciso@bank.corp" {
		t.Fatalf("unexpected EdDSA session: %+v", sess)
	}

	// Disabled OIDC returns 404 on exchange.
	bffOff, _ := NewBFF(conn, Config{TenantID: "bank", VerticalID: "core"})
	srvOff := httptest.NewServer(bffOff)
	defer srvOff.Close()
	rOff, _ := http.Post(srvOff.URL+"/api/auth/oidc/exchange", "application/json", strings.NewReader(`{"id_token":"`+tok+`"}`))
	if rOff.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 when OIDC disabled, got %d", rOff.StatusCode)
	}
	rOff.Body.Close()
}
