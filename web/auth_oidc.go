package web

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	defaultOIDCClaim     = "email"
	oidcClockSkew        = 30 * time.Second
	oidcJWKSCacheTTL     = 5 * time.Minute
	oidcJWKSCooldown     = 30 * time.Second
	maxOIDCJWKSBytes     = 256 << 10
	maxOIDCTokenBytes    = 16 << 10
	minOIDCRSAKeyBits    = 2048
)

// OIDCConfig configures Enterprise SSO OIDC authentication for the Operations
// Console BFF. AuthN is verified cryptographically against the IdP JWKS;
// AuthZ ALWAYS remains governed by Vraxter's signed RBAC bindings & revocations.
type OIDCConfig struct {
	Enabled               bool
	Issuer                string
	ClientID              string
	ClientSecret          string
	RedirectURI           string
	AuthorizationEndpoint string
	TokenEndpoint         string
	ClaimPrincipal        string
	RequireEmailVerified  bool
	JWKSURL               string
	PinnedJWKSJSON        []byte
	DisableBootstrap      bool
	HTTPClient            *http.Client
	StateStore            OIDCStateStore
}

type jwkKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
}

type parsedJWK struct {
	key any
	alg string
}

type oidcVerifier struct {
	cfg           OIDCConfig
	now           func() time.Time
	client        *http.Client
	store         OIDCStateStore
	mu            sync.RWMutex
	keys          map[string]parsedJWK
	fetched       time.Time
	lastMissFetch time.Time
	fetchMu       sync.Mutex
	discAuthURL   string
	discTokenURL  string
	discJWKSURL   string
}

func newOIDCVerifier(cfg OIDCConfig, now func() time.Time) *oidcVerifier {
	if strings.TrimSpace(cfg.ClaimPrincipal) == "" {
		cfg.ClaimPrincipal = defaultOIDCClaim
	}
	cli := cfg.HTTPClient
	if cli == nil {
		cli = &http.Client{Timeout: 5 * time.Second}
	}
	store := cfg.StateStore
	if store == nil {
		store = newMemoryOIDCStateStore()
	}
	v := &oidcVerifier{cfg: cfg, now: now, client: cli, store: store, keys: make(map[string]parsedJWK)}
	if len(cfg.PinnedJWKSJSON) > 0 {
		if parsed, err := parseJWKS(cfg.PinnedJWKSJSON); err == nil {
			v.keys, v.fetched = parsed, now().UTC()
		}
	}
	return v
}

func (b *BFF) handleAuthProviders(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	claim := strings.TrimSpace(b.cfg.OIDC.ClaimPrincipal)
	if claim == "" {
		claim = defaultOIDCClaim
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"bootstrap_enabled": !(b.cfg.OIDC.Enabled && b.cfg.OIDC.DisableBootstrap),
		"oidc_enabled":      b.cfg.OIDC.Enabled,
		"oidc_issuer":       strings.TrimSpace(b.cfg.OIDC.Issuer),
		"oidc_client_id":    strings.TrimSpace(b.cfg.OIDC.ClientID),
		"oidc_claim":        claim,
		"oidc_airgap_jwks":  len(b.cfg.OIDC.PinnedJWKSJSON) > 0,
		"oidc_auth_code":    b.cfg.OIDC.Enabled && strings.TrimSpace(b.cfg.OIDC.RedirectURI) != "",
	})
}

func (b *BFF) handleOIDCExchange(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	if !b.cfg.OIDC.Enabled || b.oidc == nil {
		writeJSONError(w, http.StatusNotFound, "OIDC SSO is not enabled on this console")
		return
	}
	var req struct {
		IDToken string `json:"id_token"`
	}
	if err := decodeLimitedJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid OIDC exchange JSON")
		return
	}
	principal, err := b.oidc.verifyIDToken(r.Context(), strings.TrimSpace(req.IDToken), "")
	if err != nil {
		writeJSONError(w, http.StatusUnauthorized, "OIDC authentication failed: "+err.Error())
		return
	}
	b.completeOIDCLogin(w, r, principal, false)
}

func (b *BFF) completeOIDCLogin(w http.ResponseWriter, r *http.Request, principal string, redirectOnSuccess bool) {
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	role, revoked, err := b.resolvePrincipalRole(ctx, principal)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "unable to verify RBAC/revocations against daemon: "+err.Error())
		return
	}
	if revoked {
		writeJSONError(w, http.StatusForbidden, "principal has been revoked")
		return
	}
	if role == "" {
		writeJSONError(w, http.StatusForbidden, "SSO principal is not bound in signed Vraxter RBAC bindings")
		return
	}
	if redirectOnSuccess && !strings.Contains(r.Header.Get("Accept"), "application/json") {
		b.issueWebSessionRedirect(w, r, principal, role, "/")
		return
	}
	b.issueWebSession(w, r, principal, role)
}

func (v *oidcVerifier) verifyIDToken(ctx context.Context, rawToken, expectedNonce string) (string, error) {
	if strings.TrimSpace(v.cfg.Issuer) == "" || strings.TrimSpace(v.cfg.ClientID) == "" {
		return "", errors.New("OIDC issuer and client_id are mandatory (fail-closed)")
	}
	if rawToken == "" || len(rawToken) > maxOIDCTokenBytes {
		return "", errors.New("missing or oversized id_token")
	}
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return "", errors.New("malformed JWT structure")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", errors.New("invalid JWT header encoding")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return "", errors.New("invalid JWT header JSON")
	}
	if hdr.Alg != "RS256" && hdr.Alg != "EdDSA" {
		return "", fmt.Errorf("unsupported JWT algorithm %q", hdr.Alg)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", errors.New("invalid JWT signature encoding")
	}
	jwk, err := v.resolveKey(ctx, hdr.Kid)
	if err != nil {
		return "", err
	}
	if jwk.alg != "" && jwk.alg != hdr.Alg {
		return "", fmt.Errorf("JWK alg %q does not match JWT alg %q", jwk.alg, hdr.Alg)
	}
	if err := verifyJWTSignature(hdr.Alg, jwk.key, []byte(parts[0]+"."+parts[1]), sigBytes); err != nil {
		return "", err
	}
	claimBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", errors.New("invalid JWT claims encoding")
	}
	var claims map[string]any
	if err := json.Unmarshal(claimBytes, &claims); err != nil {
		return "", errors.New("invalid JWT claims JSON")
	}
	principal, exp, iss, err := v.validateClaims(claims, expectedNonce)
	if err != nil {
		return "", err
	}
	// Anti-replay: hash the exact raw JWT (works even without jti), plus iss|jti when present.
	now := v.now().UTC()
	sum := sha256.Sum256([]byte(rawToken))
	hashKey := "sha256:" + hex.EncodeToString(sum[:])
	used, err := v.store.MarkTokenUsedOnce(ctx, hashKey, exp.Add(oidcClockSkew), now)
	if err != nil {
		return "", fmt.Errorf("replay store failure (fail-closed): %w", err)
	}
	if used {
		return "", errors.New("id_token replay detected")
	}
	if jti, _ := claims["jti"].(string); strings.TrimSpace(jti) != "" {
		jtiKey := "jti:" + iss + "|" + strings.TrimSpace(jti)
		usedJTI, err := v.store.MarkTokenUsedOnce(ctx, jtiKey, exp.Add(oidcClockSkew), now)
		if err != nil {
			return "", fmt.Errorf("replay store failure (fail-closed): %w", err)
		}
		if usedJTI {
			return "", errors.New("id_token jti replay detected")
		}
	}
	return principal, nil
}

func (v *oidcVerifier) validateClaims(claims map[string]any, expectedNonce string) (string, time.Time, string, error) {
	now := v.now().UTC()
	wantIss := strings.TrimRight(strings.TrimSpace(v.cfg.Issuer), "/")
	gotIss, _ := claims["iss"].(string)
	gotIss = strings.TrimRight(strings.TrimSpace(gotIss), "/")
	if wantIss == "" || gotIss != wantIss {
		return "", time.Time{}, "", errors.New("issuer mismatch")
	}
	wantAud := strings.TrimSpace(v.cfg.ClientID)
	audOK, multiAud := audienceMatches(claims["aud"], wantAud)
	if wantAud == "" || !audOK {
		return "", time.Time{}, "", errors.New("audience mismatch")
	}
	if multiAud {
		azp, _ := claims["azp"].(string)
		if strings.TrimSpace(azp) != wantAud {
			return "", time.Time{}, "", errors.New("multi-audience token requires matching azp claim")
		}
	}
	exp, ok := claimUnixTime(claims["exp"])
	if !ok {
		return "", time.Time{}, "", errors.New("missing exp claim")
	}
	if now.After(exp.Add(oidcClockSkew)) {
		return "", time.Time{}, "", errors.New("token expired")
	}
	if nbf, ok := claimUnixTime(claims["nbf"]); ok && now.Add(oidcClockSkew).Before(nbf) {
		return "", time.Time{}, "", errors.New("token not yet valid")
	}
	if iat, ok := claimUnixTime(claims["iat"]); ok && now.Add(oidcClockSkew).Before(iat) {
		return "", time.Time{}, "", errors.New("token issued in the future")
	}
	if expectedNonce != "" {
		gotNonce, _ := claims["nonce"].(string)
		if !constantTimeEquals(strings.TrimSpace(gotNonce), expectedNonce) {
			return "", time.Time{}, "", errors.New("nonce mismatch")
		}
	}
	claimName := strings.TrimSpace(v.cfg.ClaimPrincipal)
	if claimName == "" {
		claimName = defaultOIDCClaim
	}
	if claimName == "email" && v.cfg.RequireEmailVerified {
		if verified, _ := claims["email_verified"].(bool); !verified {
			return "", time.Time{}, "", errors.New("email_verified claim must be true")
		}
	}
	principal, _ := claims[claimName].(string)
	principal = strings.TrimSpace(principal)
	if principal == "" {
		return "", time.Time{}, "", fmt.Errorf("missing required principal claim %q", claimName)
	}
	return principal, exp, gotIss, nil
}
