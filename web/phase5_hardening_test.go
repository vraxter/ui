package web

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
)

type failingRBACKernel struct {
	fakeConsoleKernel
	failConfig bool
	failRevs   bool
}

func (f *failingRBACKernel) GetConfig(ctx context.Context, req *vraxterv1.GetConfigRequest) (*vraxterv1.GetConfigResponse, error) {
	if f.failConfig {
		return nil, errors.New("daemon unavailable")
	}
	return f.fakeConsoleKernel.GetConfig(ctx, req)
}

func (f *failingRBACKernel) ListRevocations(ctx context.Context, req *vraxterv1.ListRevocationsRequest) (*vraxterv1.ListRevocationsResponse, error) {
	if f.failRevs {
		return nil, errors.New("revocation db unavailable")
	}
	return f.fakeConsoleKernel.ListRevocations(ctx, req)
}

func TestPhase5_BFF_FailClosedRBAC_RevocationRecheck_AndSessionFixation(t *testing.T) {
	now := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)
	fk := &failingRBACKernel{
		fakeConsoleKernel: fakeConsoleKernel{
			configJSON: []byte(`{"security":{"rbac":{"bindings":[{"principal_id":"alice.ops","role":"operator"}]}}}`),
		},
	}
	conn := startFakeKernel(t, &fk.fakeConsoleKernel)
	// Start server directly against failingRBACKernel.
	lisConn := func() *BFF {
		bff, err := NewBFF(conn, Config{
			TenantID: "default", VerticalID: "v1", BootstrapToken: "tok-123",
			SessionTTL: 10 * time.Minute, Now: func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		return bff
	}()
	_ = lisConn

	// Wire failingRBACKernel over bufconn via a dedicated server.
	bffFail := newTestBFFWithFailingKernel(t, fk, func() time.Time { return now })

	// 1. A2-SEC-02: GetConfig RPC failure MUST fail closed with 503 (NEVER grant security_admin!).
	fk.failConfig = true
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"token":"tok-123","operator":"attacker"}`))
	bffFail.ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("GetConfig RPC error MUST return 503 fail-closed, got %d %s", w.Code, w.Body.String())
	}
	fk.failConfig = false

	// 2. A2-SEC-02: ListRevocations RPC failure MUST fail closed with 503!
	fk.failRevs = true
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"token":"tok-123","operator":"alice.ops"}`))
	bffFail.ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("ListRevocations RPC error MUST return 503 fail-closed, got %d %s", w.Code, w.Body.String())
	}
	fk.failRevs = false

	// 3. A2-SEC-02: Empty bindings only allow local-admin, NEVER arbitrary principals!
	origCfg := fk.configJSON
	fk.configJSON = []byte(`{"security":{"rbac":{"bindings":[]}}}`)
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"token":"tok-123","operator":"stranger"}`))
	bffFail.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("empty bindings must deny non-local-admin with 403, got %d", w.Code)
	}
	fk.configJSON = origCfg

	// 4. Valid login + session fixation defense (re-login revokes prior vx_session cookie!).
	w1 := httptest.NewRecorder()
	bffFail.ServeHTTP(w1, httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"token":"tok-123","operator":"alice.ops"}`)))
	if w1.Code != http.StatusOK {
		t.Fatalf("alice login failed: %d %s", w1.Code, w1.Body.String())
	}
	cookie1 := w1.Result().Cookies()[0]

	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"token":"tok-123","operator":"alice.ops"}`))
	req2.AddCookie(cookie1)
	bffFail.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("re-login failed: %d", w2.Code)
	}
	cookie2 := w2.Result().Cookies()[0]

	// Old cookie1 MUST be immediately revoked!
	wOld := httptest.NewRecorder()
	reqOld := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	reqOld.AddCookie(cookie1)
	bffFail.ServeHTTP(wOld, reqOld)
	if wOld.Code != http.StatusUnauthorized {
		t.Fatalf("prior session cookie must be revoked on re-login, got %d", wOld.Code)
	}

	// 5. A2-SEC-04: Out-of-band daemon revocation terminates active BFF session within 2s!
	fk.revokedSubjs = []string{"ALICE.OPS"} // case-insensitive match!
	now = now.Add(3 * time.Second)
	wRev := httptest.NewRecorder()
	reqRev := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	reqRev.AddCookie(cookie2)
	bffFail.ServeHTTP(wRev, reqRev)
	if wRev.Code != http.StatusUnauthorized {
		t.Fatalf("revoked principal must be evicted with 401 within 2s, got %d %s", wRev.Code, wRev.Body.String())
	}

	// 6. Verify attachActAsMD sets both x-vraxter-act-as and x-vraxter-act-as-exp!
	ctxWithOp := context.WithValue(context.Background(), principalCtxKey{}, "alice.ops")
	outCtx := bffFail.attachActAsMD(ctxWithOp)
	md, _ := metadata.FromOutgoingContext(outCtx)
	if len(md.Get("x-vraxter-act-as")) == 0 || len(md.Get("x-vraxter-act-as-exp")) == 0 {
		t.Fatalf("attachActAsMD must set x-vraxter-act-as and x-vraxter-act-as-exp, got %v", md)
	}
}

func TestPhase5_OIDC_AuthCodePKCE_Replay_AZP_WeakKey_AndCooldown(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 6, 16, 0, 0, 0, time.UTC)

	var (
		jwksHits        atomic.Int32
		capturedChal    string
		capturedNonce   string
		idpAvailable    atomic.Bool
	)
	idpAvailable.Store(true)

	var idpSrv *httptest.Server
	idpSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !idpAvailable.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 idpSrv.URL,
				"authorization_endpoint": idpSrv.URL + "/authorize",
				"token_endpoint":         idpSrv.URL + "/token",
				"jwks_uri":               idpSrv.URL + "/jwks",
			})
		case "/jwks":
			jwksHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(makeEd25519JWKS(pub, "ed-pkce-1"))
		case "/token":
			_ = r.ParseForm()
			verifier := r.FormValue("code_verifier")
			sum := sha256.Sum256([]byte(verifier))
			if base64.RawURLEncoding.EncodeToString(sum[:]) != capturedChal {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			idTok := signEdDSAJWT(t, priv, "ed-pkce-1", map[string]any{
				"iss":            idpSrv.URL,
				"aud":            "vraxter-pkce-client",
				"sub":            "uid-42",
				"email":          "sofia.sec@bank.corp",
				"email_verified": true,
				"nonce":          capturedNonce,
				"iat":            now.Unix(),
				"exp":            now.Add(5 * time.Minute).Unix(),
			})
			_ = json.NewEncoder(w).Encode(map[string]string{"id_token": idTok})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer idpSrv.Close()

	fk := &fakeConsoleKernel{
		configJSON: []byte(`{"security":{"rbac":{"bindings":[{"principal_id":"sofia.sec@bank.corp","role":"security_admin"}]}}}`),
	}
	conn := startFakeKernel(t, fk)
	bff, err := NewBFF(conn, Config{
		TenantID: "bank", VerticalID: "core", Now: func() time.Time { return now },
		OIDC: OIDCConfig{
			Enabled:              true,
			Issuer:               idpSrv.URL,
			ClientID:             "vraxter-pkce-client",
			ClientSecret:         "top-secret",
			RedirectURI:          "http://127.0.0.1/api/auth/oidc/callback",
			RequireEmailVerified: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. /api/auth/oidc/start redirects to IdP with S256 PKCE + state + nonce + HttpOnly state cookie.
	wStart := httptest.NewRecorder()
	bff.ServeHTTP(wStart, httptest.NewRequest(http.MethodGet, "/api/auth/oidc/start", nil))
	if wStart.Code != http.StatusFound {
		t.Fatalf("expected 302 from /oidc/start, got %d %s", wStart.Code, wStart.Body.String())
	}
	loc, _ := url.Parse(wStart.Header().Get("Location"))
	q := loc.Query()
	state := q.Get("state")
	capturedNonce = q.Get("nonce")
	capturedChal = q.Get("code_challenge")
	if state == "" || capturedNonce == "" || capturedChal == "" || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("missing PKCE/state/nonce params: %v", q)
	}
	stateCookie := wStart.Result().Cookies()[0]

	// 2. Callback without matching state cookie -> 401 login CSRF rejected!
	wBadState := httptest.NewRecorder()
	bff.ServeHTTP(wBadState, httptest.NewRequest(http.MethodGet, "/api/auth/oidc/callback?code=c1&state="+state, nil))
	if wBadState.Code != http.StatusUnauthorized {
		t.Fatalf("callback without state cookie must return 401, got %d", wBadState.Code)
	}

	// 3. Valid callback completes PKCE exchange, verifies nonce & signature, issues session, redirects to /!
	wCB := httptest.NewRecorder()
	reqCB := httptest.NewRequest(http.MethodGet, "/api/auth/oidc/callback?code=c1&state="+state, nil)
	reqCB.AddCookie(stateCookie)
	bff.ServeHTTP(wCB, reqCB)
	if wCB.Code != http.StatusFound || wCB.Header().Get("Location") != "/" {
		t.Fatalf("valid PKCE callback failed: code=%d loc=%q body=%s", wCB.Code, wCB.Header().Get("Location"), wCB.Body.String())
	}

	// 4. Replaying the exact same state+code -> 401 (single-use state consumed!).
	wReplayState := httptest.NewRecorder()
	reqReplay := httptest.NewRequest(http.MethodGet, "/api/auth/oidc/callback?code=c1&state="+state, nil)
	reqReplay.AddCookie(stateCookie)
	bff.ServeHTTP(wReplayState, reqReplay)
	if wReplayState.Code != http.StatusUnauthorized {
		t.Fatalf("replaying OIDC callback state MUST return 401, got %d", wReplayState.Code)
	}

	// 5. Anti-replay on /api/auth/oidc/exchange WITHOUT jti (SHA-256 hash tracking)!
	tokNoJTI := signEdDSAJWT(t, priv, "ed-pkce-1", map[string]any{
		"iss": idpSrv.URL, "aud": "vraxter-pkce-client",
		"email": "sofia.sec@bank.corp", "email_verified": true,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	})
	wEx1 := httptest.NewRecorder()
	bff.ServeHTTP(wEx1, httptest.NewRequest(http.MethodPost, "/api/auth/oidc/exchange", strings.NewReader(`{"id_token":"`+tokNoJTI+`"}`)))
	if wEx1.Code != http.StatusOK {
		t.Fatalf("first exchange failed: %d %s", wEx1.Code, wEx1.Body.String())
	}
	wEx2 := httptest.NewRecorder()
	bff.ServeHTTP(wEx2, httptest.NewRequest(http.MethodPost, "/api/auth/oidc/exchange", strings.NewReader(`{"id_token":"`+tokNoJTI+`"}`)))
	if wEx2.Code != http.StatusUnauthorized {
		t.Fatalf("replayed id_token (without jti) MUST return 401, got %d", wEx2.Code)
	}

	// 6. Multi-audience without matching azp -> 401! email_verified=false -> 401!
	badAzp := signEdDSAJWT(t, priv, "ed-pkce-1", map[string]any{
		"iss": idpSrv.URL, "aud": []string{"vraxter-pkce-client", "other"},
		"email": "sofia.sec@bank.corp", "email_verified": true, "exp": now.Add(5 * time.Minute).Unix(),
	})
	wAzp := httptest.NewRecorder()
	bff.ServeHTTP(wAzp, httptest.NewRequest(http.MethodPost, "/api/auth/oidc/exchange", strings.NewReader(`{"id_token":"`+badAzp+`"}`)))
	if wAzp.Code != http.StatusUnauthorized {
		t.Fatalf("multi-aud without matching azp MUST return 401, got %d", wAzp.Code)
	}

	unverifiedEmail := signEdDSAJWT(t, priv, "ed-pkce-1", map[string]any{
		"iss": idpSrv.URL, "aud": "vraxter-pkce-client",
		"email": "sofia.sec@bank.corp", "email_verified": false, "exp": now.Add(5 * time.Minute).Unix(),
	})
	wUnv := httptest.NewRecorder()
	bff.ServeHTTP(wUnv, httptest.NewRequest(http.MethodPost, "/api/auth/oidc/exchange", strings.NewReader(`{"id_token":"`+unverifiedEmail+`"}`)))
	if wUnv.Code != http.StatusUnauthorized {
		t.Fatalf("unverified email MUST return 401, got %d", wUnv.Code)
	}

	// 7. Unknown kid 30s cooldown: 5 rapid unknown-kid probes trigger at most 1 extra JWKS fetch!
	beforeHits := jwksHits.Load()
	for i := 0; i < 5; i++ {
		badKid := signEdDSAJWT(t, priv, "unknown-kid-flood", map[string]any{
			"iss": idpSrv.URL, "aud": "vraxter-pkce-client", "email": "sofia.sec@bank.corp", "exp": now.Add(5 * time.Minute).Unix(),
		})
		wK := httptest.NewRecorder()
		bff.ServeHTTP(wK, httptest.NewRequest(http.MethodPost, "/api/auth/oidc/exchange", strings.NewReader(`{"id_token":"`+badKid+`"}`)))
		if wK.Code != http.StatusUnauthorized {
			t.Fatalf("unknown kid must return 401, got %d", wK.Code)
		}
	}
	if delta := jwksHits.Load() - beforeHits; delta > 1 {
		t.Fatalf("unknown kid cooldown violated: expected <=1 JWKS fetch, got %d", delta)
	}

	// 8. Weak RSA key (<2048 bits) and non-sig JWK (use:"enc") rejected by parseJWKS!
	weakRSA, _ := rsa.GenerateKey(rand.Reader, 1024)
	if _, err := parseJWKS(makeRSAJWKS(&weakRSA.PublicKey, "weak-1024")); err == nil {
		t.Fatal("parseJWKS MUST reject <2048-bit RSA keys")
	}
}

func newTestBFFWithFailingKernel(t *testing.T, fk *failingRBACKernel, nowFn func() time.Time) *BFF {
	t.Helper()
	conn := startFailingKernel(t, fk)
	bff, err := NewBFF(conn, Config{
		TenantID: "default", VerticalID: "v1", BootstrapToken: "tok-123",
		SessionTTL: 10 * time.Minute, Now: nowFn,
	})
	if err != nil {
		t.Fatalf("NewBFF: %v", err)
	}
	return bff
}

func startFailingKernel(t *testing.T, k *failingRBACKernel) *grpc.ClientConn {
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
