package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	oidcStateCookieName = "vx_oidc_state"
	oidcAuthStateTTL    = 5 * time.Minute
	maxOIDCDiscBytes    = 128 << 10
	maxOIDCTokenResp    = 128 << 10
)

// OIDCAuthState stores a single-use PKCE/state/nonce login challenge.
type OIDCAuthState struct {
	State        string
	Nonce        string
	CodeVerifier string
	RedirectURI  string
	ExpiresAt    time.Time
}

// OIDCStateStore persists OIDC PKCE states and anti-replay token hashes.
// The default memoryOIDCStateStore is strictly single-node; multi-restart or
// persistent deployments inject a SQLite-backed store from the CLI host.
type OIDCStateStore interface {
	SaveAuthState(ctx context.Context, st OIDCAuthState) error
	ConsumeAuthStateOnce(ctx context.Context, state string, now time.Time) (OIDCAuthState, bool, error)
	MarkTokenUsedOnce(ctx context.Context, tokenKey string, expiresAt, now time.Time) (alreadyUsed bool, err error)
}

// memoryOIDCStateStore is a single-node in-memory OIDCStateStore fallback.
type memoryOIDCStateStore struct {
	mu     sync.Mutex
	states map[string]OIDCAuthState
	used   map[string]time.Time
}

func newMemoryOIDCStateStore() *memoryOIDCStateStore {
	return &memoryOIDCStateStore{
		states: make(map[string]OIDCAuthState),
		used:   make(map[string]time.Time),
	}
}

func (m *memoryOIDCStateStore) SaveAuthState(_ context.Context, st OIDCAuthState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	for k, v := range m.states {
		if now.After(v.ExpiresAt) {
			delete(m.states, k)
		}
	}
	m.states[st.State] = st
	return nil
}

func (m *memoryOIDCStateStore) ConsumeAuthStateOnce(_ context.Context, state string, now time.Time) (OIDCAuthState, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.states[state]
	if !ok {
		return OIDCAuthState{}, false, nil
	}
	delete(m.states, state)
	if now.After(st.ExpiresAt) {
		return OIDCAuthState{}, false, nil
	}
	return st, true, nil
}

func (m *memoryOIDCStateStore) MarkTokenUsedOnce(_ context.Context, tokenKey string, expiresAt, now time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, exp := range m.used {
		if now.After(exp) {
			delete(m.used, k)
		}
	}
	if exp, exists := m.used[tokenKey]; exists && !now.After(exp) {
		return true, nil
	}
	m.used[tokenKey] = expiresAt
	return false, nil
}

// handleOIDCStart initiates a standards-compliant OIDC Authorization Code + PKCE
// (S256) + state + nonce browser login flow, binding state to an HttpOnly cookie.
func (b *BFF) handleOIDCStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	if !b.cfg.OIDC.Enabled || b.oidc == nil {
		writeJSONError(w, http.StatusNotFound, "OIDC SSO is not enabled on this console")
		return
	}
	redirectURI := strings.TrimSpace(b.cfg.OIDC.RedirectURI)
	if redirectURI == "" || strings.TrimSpace(b.cfg.OIDC.ClientID) == "" || strings.TrimSpace(b.cfg.OIDC.Issuer) == "" {
		writeJSONError(w, http.StatusServiceUnavailable, "OIDC Authorization Code flow is not fully configured")
		return
	}
	authURL, _, _, err := b.oidc.resolveEndpoints(r.Context())
	if err != nil || authURL == "" {
		writeJSONError(w, http.StatusServiceUnavailable, "OIDC provider unavailable: "+errString(err))
		return
	}

	state := randomURLSafe(32)
	nonce := randomURLSafe(32)
	verifier := randomURLSafe(32)
	chalSum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(chalSum[:])
	exp := b.now().UTC().Add(oidcAuthStateTTL)

	if err := b.oidc.store.SaveAuthState(r.Context(), OIDCAuthState{
		State: state, Nonce: nonce, CodeVerifier: verifier, RedirectURI: redirectURI, ExpiresAt: exp,
	}); err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "failed to persist OIDC state")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: oidcStateCookieName, Value: state, Path: "/api/auth/oidc/callback",
		HttpOnly: true, Secure: b.cfg.SecureCookies, SameSite: http.SameSiteLaxMode, Expires: exp,
	})
	u, err := url.Parse(authURL)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "invalid OIDC authorization endpoint")
		return
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", strings.TrimSpace(b.cfg.OIDC.ClientID))
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", "openid email profile")
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// handleOIDCCallback validates the state cookie + single-use PKCE challenge,
// exchanges the authorization code at the IdP token endpoint, verifies the
// ID token (including nonce + anti-replay), and issues a Vraxter RBAC session.
func (b *BFF) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	if !b.cfg.OIDC.Enabled || b.oidc == nil {
		writeJSONError(w, http.StatusNotFound, "OIDC SSO is not enabled on this console")
		return
	}
	if idpErr := strings.TrimSpace(r.URL.Query().Get("error")); idpErr != "" {
		writeJSONError(w, http.StatusUnauthorized, "OIDC provider rejected login: "+idpErr)
		return
	}
	code := strings.TrimSpace(r.URL.Query().Get("code"))
	state := strings.TrimSpace(r.URL.Query().Get("state"))
	if code == "" || state == "" {
		writeJSONError(w, http.StatusBadRequest, "missing code or state parameter")
		return
	}
	cookie, err := r.Cookie(oidcStateCookieName)
	if err != nil || !constantTimeEquals(strings.TrimSpace(cookie.Value), state) {
		writeJSONError(w, http.StatusUnauthorized, "OIDC state cookie mismatch (login CSRF rejected)")
		return
	}
	// Clear single-use state cookie immediately.
	http.SetCookie(w, &http.Cookie{
		Name: oidcStateCookieName, Value: "", Path: "/api/auth/oidc/callback",
		HttpOnly: true, Secure: b.cfg.SecureCookies, SameSite: http.SameSiteLaxMode, MaxAge: -1,
	})
	st, ok, err := b.oidc.store.ConsumeAuthStateOnce(r.Context(), state, b.now().UTC())
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "failed reading OIDC state store")
		return
	}
	if !ok || st.RedirectURI != strings.TrimSpace(b.cfg.OIDC.RedirectURI) {
		writeJSONError(w, http.StatusUnauthorized, "invalid, expired, or already-used OIDC state")
		return
	}
	_, tokenURL, _, err := b.oidc.resolveEndpoints(r.Context())
	if err != nil || tokenURL == "" {
		writeJSONError(w, http.StatusServiceUnavailable, "OIDC token endpoint unavailable")
		return
	}
	idToken, err := b.oidc.exchangeAuthCode(r.Context(), tokenURL, code, st.CodeVerifier, st.RedirectURI)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "OIDC code exchange failed: "+err.Error())
		return
	}
	principal, err := b.oidc.verifyIDToken(r.Context(), idToken, st.Nonce)
	if err != nil {
		writeJSONError(w, http.StatusUnauthorized, "OIDC id_token verification failed: "+err.Error())
		return
	}
	b.completeOIDCLogin(w, r, principal, true)
}

func (b *BFF) issueWebSessionRedirect(w http.ResponseWriter, r *http.Request, op, role, location string) {
	if r != nil {
		if oldCookie, err := r.Cookie(sessionCookieName); err == nil && strings.TrimSpace(oldCookie.Value) != "" {
			b.RevokeSession(oldCookie.Value)
		}
	}
	now := b.now().UTC()
	sess := &webSession{
		ID: randomHex(32), Operator: op, Role: role, CSRFToken: randomHex(32),
		ExpiresAt: now.Add(b.cfg.SessionTTL), LastRevCheck: now,
	}
	b.mu.Lock()
	b.sessions[sess.ID] = sess
	b.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: sess.ID, Path: "/", HttpOnly: true,
		Secure: b.cfg.SecureCookies, SameSite: http.SameSiteStrictMode, Expires: sess.ExpiresAt,
	})
	http.Redirect(w, r, location, http.StatusFound)
}

func (v *oidcVerifier) resolveEndpoints(ctx context.Context) (authURL, tokenURL, jwksURL string, err error) {
	authURL = strings.TrimSpace(v.cfg.AuthorizationEndpoint)
	tokenURL = strings.TrimSpace(v.cfg.TokenEndpoint)
	jwksURL = strings.TrimSpace(v.cfg.JWKSURL)
	if authURL != "" && tokenURL != "" && (jwksURL != "" || len(v.cfg.PinnedJWKSJSON) > 0) {
		return authURL, tokenURL, jwksURL, nil
	}
	v.mu.RLock()
	if v.discAuthURL != "" && v.discTokenURL != "" {
		a, t, j := v.discAuthURL, v.discTokenURL, v.discJWKSURL
		v.mu.RUnlock()
		if authURL == "" { authURL = a }
		if tokenURL == "" { tokenURL = t }
		if jwksURL == "" { jwksURL = j }
		return authURL, tokenURL, jwksURL, nil
	}
	v.mu.RUnlock()

	iss := strings.TrimRight(strings.TrimSpace(v.cfg.Issuer), "/")
	if iss == "" {
		return "", "", "", errors.New("missing OIDC issuer")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, iss+"/.well-known/openid-configuration", nil)
	if err != nil {
		return "", "", "", err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return "", "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", "", fmt.Errorf("discovery HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxOIDCDiscBytes))
	if err != nil {
		return "", "", "", err
	}
	var disc struct {
		AuthorizationEndpoint string `json:"authorization_endpoint"`
		TokenEndpoint         string `json:"token_endpoint"`
		JWKSURI               string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(raw, &disc); err != nil {
		return "", "", "", err
	}
	v.mu.Lock()
	v.discAuthURL, v.discTokenURL, v.discJWKSURL = disc.AuthorizationEndpoint, disc.TokenEndpoint, disc.JWKSURI
	v.mu.Unlock()
	if authURL == "" { authURL = disc.AuthorizationEndpoint }
	if tokenURL == "" { tokenURL = disc.TokenEndpoint }
	if jwksURL == "" { jwksURL = disc.JWKSURI }
	return authURL, tokenURL, jwksURL, nil
}

func (v *oidcVerifier) exchangeAuthCode(ctx context.Context, tokenURL, code, verifier, redirectURI string) (string, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {strings.TrimSpace(v.cfg.ClientID)},
		"code_verifier": {verifier},
	}
	if secret := strings.TrimSpace(v.cfg.ClientSecret); secret != "" {
		form.Set("client_secret", secret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := v.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token endpoint HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxOIDCTokenResp))
	if err != nil {
		return "", err
	}
	var tokResp struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(raw, &tokResp); err != nil || strings.TrimSpace(tokResp.IDToken) == "" {
		return "", errors.New("token endpoint returned no id_token")
	}
	return strings.TrimSpace(tokResp.IDToken), nil
}

func randomURLSafe(nBytes int) string {
	buf := make([]byte, nBytes)
	_, _ = rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

func errString(err error) string {
	if err == nil {
		return "endpoint missing"
	}
	return err.Error()
}
