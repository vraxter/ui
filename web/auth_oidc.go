package web

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	defaultOIDCClaim  = "email"
	oidcClockSkew     = 30 * time.Second
	oidcJWKSCacheTTL  = 5 * time.Minute
	maxOIDCJWKSBytes  = 256 << 10
	maxOIDCTokenBytes = 16 << 10
)

// OIDCConfig configures Enterprise SSO OIDC authentication for the Operations
// Console BFF. AuthN is verified cryptographically against the IdP JWKS;
// AuthZ ALWAYS remains governed by Vraxter's signed RBAC bindings & revocations.
type OIDCConfig struct {
	Enabled          bool
	Issuer           string
	ClientID         string
	ClaimPrincipal   string
	JWKSURL          string
	PinnedJWKSJSON   []byte
	DisableBootstrap bool
	HTTPClient       *http.Client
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

type oidcVerifier struct {
	cfg     OIDCConfig
	now     func() time.Time
	client  *http.Client
	mu      sync.RWMutex
	keys    map[string]any
	fetched time.Time
}

func newOIDCVerifier(cfg OIDCConfig, now func() time.Time) *oidcVerifier {
	if strings.TrimSpace(cfg.ClaimPrincipal) == "" {
		cfg.ClaimPrincipal = defaultOIDCClaim
	}
	cli := cfg.HTTPClient
	if cli == nil {
		cli = &http.Client{Timeout: 5 * time.Second}
	}
	v := &oidcVerifier{cfg: cfg, now: now, client: cli, keys: make(map[string]any)}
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
	principal, err := b.oidc.verifyIDToken(r.Context(), strings.TrimSpace(req.IDToken))
	if err != nil {
		writeJSONError(w, http.StatusUnauthorized, "OIDC authentication failed: "+err.Error())
		return
	}
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	role, revoked, _ := b.resolvePrincipalRole(ctx, principal)
	if revoked {
		writeJSONError(w, http.StatusForbidden, "principal has been revoked")
		return
	}
	if role == "" {
		writeJSONError(w, http.StatusForbidden, "SSO principal is not bound in signed Vraxter RBAC bindings")
		return
	}
	b.issueWebSession(w, principal, role)
}

func (v *oidcVerifier) verifyIDToken(ctx context.Context, rawToken string) (string, error) {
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
	key, err := v.resolveKey(ctx, hdr.Kid)
	if err != nil {
		return "", err
	}
	if err := verifyJWTSignature(hdr.Alg, key, []byte(parts[0]+"."+parts[1]), sigBytes); err != nil {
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
	return v.validateClaims(claims)
}

func (v *oidcVerifier) validateClaims(claims map[string]any) (string, error) {
	now := v.now().UTC()
	if iss := strings.TrimSpace(v.cfg.Issuer); iss != "" {
		got, _ := claims["iss"].(string)
		if strings.TrimRight(strings.TrimSpace(got), "/") != strings.TrimRight(iss, "/") {
			return "", errors.New("issuer mismatch")
		}
	}
	if cid := strings.TrimSpace(v.cfg.ClientID); cid != "" && !audienceMatches(claims["aud"], cid) {
		return "", errors.New("audience mismatch")
	}
	exp, ok := claimUnixTime(claims["exp"])
	if !ok {
		return "", errors.New("missing exp claim")
	}
	if now.After(exp.Add(oidcClockSkew)) {
		return "", errors.New("token expired")
	}
	if nbf, ok := claimUnixTime(claims["nbf"]); ok && now.Add(oidcClockSkew).Before(nbf) {
		return "", errors.New("token not yet valid")
	}
	claimName := strings.TrimSpace(v.cfg.ClaimPrincipal)
	if claimName == "" {
		claimName = defaultOIDCClaim
	}
	principal, _ := claims[claimName].(string)
	principal = strings.TrimSpace(principal)
	if principal == "" {
		return "", fmt.Errorf("missing required principal claim %q", claimName)
	}
	return principal, nil
}

func (v *oidcVerifier) resolveKey(ctx context.Context, kid string) (any, error) {
	v.mu.RLock()
	k, ok := selectJWK(v.keys, kid)
	fresh := len(v.keys) > 0 && (len(v.cfg.PinnedJWKSJSON) > 0 || v.now().UTC().Sub(v.fetched) < oidcJWKSCacheTTL)
	v.mu.RUnlock()
	if ok && fresh {
		return k, nil
	}
	raw := v.cfg.PinnedJWKSJSON
	if len(raw) == 0 {
		jwksURL := strings.TrimSpace(v.cfg.JWKSURL)
		if jwksURL == "" {
			return nil, errors.New("no pinned JWKS or JWKS URL configured")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURL, nil)
		if err != nil {
			return nil, err
		}
		resp, err := v.client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("fetch JWKS: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("fetch JWKS: HTTP %d", resp.StatusCode)
		}
		raw, err = io.ReadAll(io.LimitReader(resp.Body, maxOIDCJWKSBytes))
		if err != nil {
			return nil, err
		}
	}
	parsed, err := parseJWKS(raw)
	if err != nil {
		return nil, err
	}
	v.mu.Lock()
	v.keys, v.fetched = parsed, v.now().UTC()
	v.mu.Unlock()
	if k, ok := selectJWK(parsed, kid); ok {
		return k, nil
	}
	return nil, errors.New("signing key not found in JWKS")
}

func selectJWK(keys map[string]any, kid string) (any, bool) {
	if kid != "" {
		k, ok := keys[kid]
		return k, ok
	}
	if len(keys) == 1 {
		for _, k := range keys {
			return k, true
		}
	}
	return nil, false
}

func parseJWKS(raw []byte) (map[string]any, error) {
	var doc struct {
		Keys []jwkKey `json:"keys"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("invalid JWKS JSON: %w", err)
	}
	out := make(map[string]any, len(doc.Keys))
	for i, k := range doc.Keys {
		id := k.Kid
		if id == "" {
			id = fmt.Sprintf("_idx_%d", i)
		}
		switch k.Kty {
		case "RSA":
			nb, err1 := base64.RawURLEncoding.DecodeString(k.N)
			eb, err2 := base64.RawURLEncoding.DecodeString(k.E)
			if err1 == nil && err2 == nil && len(nb) > 0 && len(eb) > 0 {
				if eVal := int(new(big.Int).SetBytes(eb).Int64()); eVal > 1 {
					out[id] = &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: eVal}
				}
			}
		case "OKP":
			if xb, err := base64.RawURLEncoding.DecodeString(k.X); k.Crv == "Ed25519" && err == nil && len(xb) == ed25519.PublicKeySize {
				out[id] = ed25519.PublicKey(xb)
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("JWKS contains no supported RS256 or Ed25519 keys")
	}
	return out, nil
}

func verifyJWTSignature(alg string, key any, signingInput, sig []byte) error {
	switch alg {
	case "RS256":
		pub, ok := key.(*rsa.PublicKey)
		if !ok {
			return errors.New("key type mismatch for RS256")
		}
		sum := sha256.Sum256(signingInput)
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
			return errors.New("invalid RS256 signature")
		}
		return nil
	case "EdDSA":
		pub, ok := key.(ed25519.PublicKey)
		if !ok {
			return errors.New("key type mismatch for EdDSA")
		}
		if !ed25519.Verify(pub, signingInput, sig) {
			return errors.New("invalid EdDSA signature")
		}
		return nil
	default:
		return fmt.Errorf("unsupported algorithm %q", alg)
	}
}

func audienceMatches(raw any, expected string) bool {
	switch a := raw.(type) {
	case string:
		return strings.TrimSpace(a) == expected
	case []any:
		for _, item := range a {
			if s, ok := item.(string); ok && strings.TrimSpace(s) == expected {
				return true
			}
		}
	}
	return false
}

func claimUnixTime(raw any) (time.Time, bool) {
	if n, ok := raw.(float64); ok {
		return time.Unix(int64(n), 0).UTC(), true
	}
	return time.Time{}, false
}
