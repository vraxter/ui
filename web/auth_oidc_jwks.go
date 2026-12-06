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
	"time"
)

func (v *oidcVerifier) resolveKey(ctx context.Context, kid string) (parsedJWK, error) {
	now := v.now().UTC()
	v.mu.RLock()
	k, ok := selectJWK(v.keys, kid)
	fresh := len(v.keys) > 0 && (len(v.cfg.PinnedJWKSJSON) > 0 || now.Sub(v.fetched) < oidcJWKSCacheTTL)
	missCooldown := !v.lastMissFetch.IsZero() && now.Sub(v.lastMissFetch) < oidcJWKSCooldown
	v.mu.RUnlock()
	if ok && fresh {
		return k, nil
	}
	if !ok && fresh && missCooldown && len(v.cfg.PinnedJWKSJSON) == 0 {
		return parsedJWK{}, errors.New("signing key not found in JWKS (refresh cooldown active)")
	}
	// Singleflight JWKS fetch to prevent unknown-kid amplification DoS.
	v.fetchMu.Lock()
	defer v.fetchMu.Unlock()
	now = v.now().UTC()
	v.mu.RLock()
	k, ok = selectJWK(v.keys, kid)
	fresh = len(v.keys) > 0 && (len(v.cfg.PinnedJWKSJSON) > 0 || now.Sub(v.fetched) < oidcJWKSCacheTTL)
	missCooldown = !v.lastMissFetch.IsZero() && now.Sub(v.lastMissFetch) < oidcJWKSCooldown
	v.mu.RUnlock()
	if ok && fresh {
		return k, nil
	}
	if !ok && fresh && missCooldown && len(v.cfg.PinnedJWKSJSON) == 0 {
		return parsedJWK{}, errors.New("signing key not found in JWKS (refresh cooldown active)")
	}

	raw := v.cfg.PinnedJWKSJSON
	if len(raw) == 0 {
		jwksURL := strings.TrimSpace(v.cfg.JWKSURL)
		if jwksURL == "" {
			if _, _, discJWKS, dErr := v.resolveEndpoints(ctx); dErr == nil {
				jwksURL = discJWKS
			}
		}
		if jwksURL == "" {
			return parsedJWK{}, errors.New("no pinned JWKS or JWKS URL configured")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURL, nil)
		if err != nil {
			return parsedJWK{}, err
		}
		resp, err := v.client.Do(req)
		if err != nil {
			return parsedJWK{}, fmt.Errorf("fetch JWKS: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return parsedJWK{}, fmt.Errorf("fetch JWKS: HTTP %d", resp.StatusCode)
		}
		raw, err = io.ReadAll(io.LimitReader(resp.Body, maxOIDCJWKSBytes))
		if err != nil {
			return parsedJWK{}, err
		}
	}
	parsed, err := parseJWKS(raw)
	if err != nil {
		return parsedJWK{}, err
	}
	v.mu.Lock()
	v.keys, v.fetched = parsed, now
	if _, found := selectJWK(parsed, kid); !found {
		v.lastMissFetch = now
	}
	v.mu.Unlock()
	if k, ok := selectJWK(parsed, kid); ok {
		return k, nil
	}
	return parsedJWK{}, errors.New("signing key not found in JWKS")
}

func selectJWK(keys map[string]parsedJWK, kid string) (parsedJWK, bool) {
	if kid != "" {
		k, ok := keys[kid]
		return k, ok
	}
	if len(keys) == 1 {
		for _, k := range keys {
			return k, true
		}
	}
	return parsedJWK{}, false
}

func parseJWKS(raw []byte) (map[string]parsedJWK, error) {
	var doc struct {
		Keys []jwkKey `json:"keys"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("invalid JWKS JSON: %w", err)
	}
	out := make(map[string]parsedJWK, len(doc.Keys))
	for i, k := range doc.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		id := k.Kid
		if id == "" {
			id = fmt.Sprintf("_idx_%d", i)
		}
		switch k.Kty {
		case "RSA":
			nb, err1 := base64.RawURLEncoding.DecodeString(k.N)
			eb, err2 := base64.RawURLEncoding.DecodeString(k.E)
			if err1 == nil && err2 == nil && len(nb) > 0 && len(eb) > 0 {
				nInt := new(big.Int).SetBytes(nb)
				eVal := int(new(big.Int).SetBytes(eb).Int64())
				if nInt.BitLen() >= minOIDCRSAKeyBits && eVal > 1 {
					out[id] = parsedJWK{key: &rsa.PublicKey{N: nInt, E: eVal}, alg: strings.TrimSpace(k.Alg)}
				}
			}
		case "OKP":
			if xb, err := base64.RawURLEncoding.DecodeString(k.X); k.Crv == "Ed25519" && err == nil && len(xb) == ed25519.PublicKeySize {
				out[id] = parsedJWK{key: ed25519.PublicKey(xb), alg: strings.TrimSpace(k.Alg)}
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("JWKS contains no supported RS256 (>=2048-bit) or Ed25519 signing keys")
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

func audienceMatches(raw any, expected string) (matched bool, multi bool) {
	switch a := raw.(type) {
	case string:
		return strings.TrimSpace(a) == expected, false
	case []any:
		multi = len(a) > 1
		for _, item := range a {
			if s, ok := item.(string); ok && strings.TrimSpace(s) == expected {
				return true, multi
			}
		}
	}
	return false, multi
}

func claimUnixTime(raw any) (time.Time, bool) {
	if n, ok := raw.(float64); ok {
		return time.Unix(int64(n), 0).UTC(), true
	}
	return time.Time{}, false
}
