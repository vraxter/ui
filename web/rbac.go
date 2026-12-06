package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
)

const sessionRevocationCheckTTL = 2 * time.Second

type rbacPerm string

const (
	permRead     rbacPerm = "read"
	permOperate  rbacPerm = "operate"
	permIdentity rbacPerm = "identity"
	permPolicy   rbacPerm = "policy"
	permCrypto   rbacPerm = "crypto"
)

var validRoles = map[string]bool{
	"viewer":         true,
	"operator":       true,
	"identity_admin": true,
	"policy_admin":   true,
	"crypto_admin":   true,
	"security_admin": true,
}

func roleAllows(role string, p rbacPerm) bool {
	r := strings.ToLower(strings.TrimSpace(role))
	if p == permRead {
		return validRoles[r]
	}
	if r == "security_admin" {
		return true
	}
	switch p {
	case permOperate:
		return r == "operator"
	case permIdentity:
		return r == "identity_admin"
	case permPolicy:
		return r == "policy_admin"
	case permCrypto:
		return r == "crypto_admin"
	default:
		return false
	}
}

func (b *BFF) isPrincipalRevokedDaemon(ctx context.Context, operator string) (bool, error) {
	revResp, err := b.adminCli.ListRevocations(ctx, &vraxterv1.ListRevocationsRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID, Kind: "principal",
	})
	if err != nil {
		return false, err
	}
	raw := strings.TrimSpace(string(revResp.GetRevocationsJson()))
	if raw == "" || raw == "null" {
		return false, nil
	}
	var revs []struct {
		Subject string `json:"subject"`
	}
	if err := json.Unmarshal(revResp.GetRevocationsJson(), &revs); err != nil {
		return false, errors.New("malformed revocations JSON from daemon")
	}
	for _, rv := range revs {
		if strings.EqualFold(strings.TrimSpace(rv.Subject), operator) {
			return true, nil
		}
	}
	return false, nil
}

// resolvePrincipalRole resolves RBAC role strictly fail-closed (A2-SEC-02).
// Any daemon RPC or JSON parse error returns an error and NEVER falls back to security_admin.
func (b *BFF) resolvePrincipalRole(ctx context.Context, operator string) (string, bool, error) {
	revoked, err := b.isPrincipalRevokedDaemon(ctx, operator)
	if err != nil {
		return "", false, err
	}
	if revoked {
		return "", true, nil
	}
	cfgResp, err := b.configCli.GetConfig(ctx, &vraxterv1.GetConfigRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID,
	})
	if err != nil {
		return "", false, err
	}
	if len(cfgResp.GetConfigJson()) == 0 {
		return "", false, errors.New("empty config returned by daemon")
	}
	var parsed struct {
		Security struct {
			RBAC struct {
				Bindings []struct {
					PrincipalID string `json:"principal_id"`
					Role        string `json:"role"`
				} `json:"bindings"`
			} `json:"rbac"`
		} `json:"security"`
	}
	if err := json.Unmarshal(cfgResp.GetConfigJson(), &parsed); err != nil {
		return "", false, errors.New("malformed config JSON returned by daemon")
	}
	if len(parsed.Security.RBAC.Bindings) == 0 {
		if strings.EqualFold(strings.TrimSpace(operator), "local-admin") {
			return "security_admin", false, nil
		}
		return "", false, nil
	}
	for _, bind := range parsed.Security.RBAC.Bindings {
		if strings.EqualFold(strings.TrimSpace(bind.PrincipalID), operator) && validRoles[strings.ToLower(bind.Role)] {
			return strings.ToLower(bind.Role), false, nil
		}
	}
	return "", false, nil
}

func (b *BFF) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { writeJSONError(w, http.StatusMethodNotAllowed, "POST required"); return }
	if b.cfg.OIDC.Enabled && b.cfg.OIDC.DisableBootstrap {
		writeJSONError(w, http.StatusForbidden, "bootstrap token login is disabled; authenticate via Enterprise SSO (OIDC)")
		return
	}
	var req struct {
		Token    string `json:"token"`
		Operator string `json:"operator"`
	}
	if err := decodeLimitedJSON(r, &req); err != nil { writeJSONError(w, http.StatusBadRequest, "invalid login JSON"); return }
	if !constantTimeEquals(strings.TrimSpace(req.Token), b.token) { writeJSONError(w, http.StatusUnauthorized, "invalid bootstrap token"); return }
	op := strings.TrimSpace(req.Operator)
	if op == "" {
		op = "local-admin"
	}
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	role, revoked, err := b.resolvePrincipalRole(ctx, op)
	if err != nil { writeJSONError(w, http.StatusServiceUnavailable, "unable to verify RBAC/revocations against daemon: "+err.Error()); return }
	if revoked { writeJSONError(w, http.StatusForbidden, "principal has been revoked"); return }
	if role == "" { writeJSONError(w, http.StatusForbidden, "principal is not bound in vertical RBAC bindings"); return }
	b.issueWebSession(w, r, op, role)
}

func (b *BFF) issueWebSession(w http.ResponseWriter, r *http.Request, op, role string) {
	// Session fixation defense: revoke any prior vx_session cookie before issuing a new session.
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
	for id, s := range b.sessions {
		if now.After(s.ExpiresAt) {
			delete(b.sessions, id)
		}
	}
	for id, exp := range b.revoked {
		if now.After(exp) {
			delete(b.revoked, id)
		}
	}
	b.sessions[sess.ID] = sess
	b.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: sess.ID, Path: "/", HttpOnly: true,
		Secure: b.cfg.SecureCookies, SameSite: http.SameSiteStrictMode, Expires: sess.ExpiresAt,
	})
	writeJSON(w, http.StatusOK, b.sessionPayload(sess))
}

func (b *BFF) sessionPayload(sess *webSession) map[string]any {
	return map[string]any{
		"operator":    sess.Operator,
		"role":        sess.Role,
		"csrf_token":  sess.CSRFToken,
		"expires_at":  sess.ExpiresAt.Format(time.RFC3339),
		"tenant_id":   b.cfg.TenantID,
		"vertical_id": b.cfg.VerticalID,
		"permissions": map[string]bool{
			"operate":  roleAllows(sess.Role, permOperate),
			"identity": roleAllows(sess.Role, permIdentity),
			"policy":   roleAllows(sess.Role, permPolicy),
			"crypto":   roleAllows(sess.Role, permCrypto),
		},
	}
}

func (b *BFF) handleMe(w http.ResponseWriter, _ *http.Request, sess *webSession) {
	writeJSON(w, http.StatusOK, b.sessionPayload(sess))
}

func (b *BFF) handleLogout(w http.ResponseWriter, _ *http.Request, sess *webSession) {
	b.RevokeSession(sess.ID)
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: "", Path: "/", HttpOnly: true,
		Secure: b.cfg.SecureCookies, SameSite: http.SameSiteStrictMode, MaxAge: -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"logged_out": true})
}

func (b *BFF) requireAuth(mutating bool, perm rbacPerm, next func(http.ResponseWriter, *http.Request, *webSession)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if mutating && r.Method != http.MethodPost { writeJSONError(w, http.StatusMethodNotAllowed, "POST required"); return }
		if !mutating && r.Method != http.MethodGet { writeJSONError(w, http.StatusMethodNotAllowed, "GET required"); return }
		c, err := r.Cookie(sessionCookieName)
		if err != nil || strings.TrimSpace(c.Value) == "" { writeJSONError(w, http.StatusUnauthorized, "authentication required"); return }
		b.mu.RLock()
		_, isRev := b.revoked[c.Value]
		sess, ok := b.sessions[c.Value]
		var lastCheck time.Time
		if ok { lastCheck = sess.LastRevCheck }
		b.mu.RUnlock()
		if isRev || !ok || sess.Revoked { writeJSONError(w, http.StatusUnauthorized, "session invalid or revoked"); return }
		now := b.now().UTC()
		if now.After(sess.ExpiresAt) {
			b.RevokeSession(sess.ID)
			writeJSONError(w, http.StatusUnauthorized, "session expired")
			return
		}
		// Real-time daemon revocation re-check every 2s (fail-closed, A2-SEC-04).
		if lastCheck.IsZero() || now.Sub(lastCheck) >= sessionRevocationCheckTTL {
			chkCtx, cancel := context.WithTimeout(r.Context(), b.rpcTimeout)
			revoked, revErr := b.isPrincipalRevokedDaemon(chkCtx, sess.Operator)
			cancel()
			if revErr != nil {
				writeJSONError(w, http.StatusServiceUnavailable, "unable to verify revocation status against daemon")
				return
			}
			if revoked {
				b.RevokePrincipal(sess.Operator)
				writeJSONError(w, http.StatusUnauthorized, "principal has been revoked")
				return
			}
			b.mu.Lock()
			sess.LastRevCheck = now
			b.mu.Unlock()
		}
		if mutating {
			gotCSRF := strings.TrimSpace(r.Header.Get(csrfHeaderName))
			if gotCSRF == "" || !constantTimeEquals(gotCSRF, sess.CSRFToken) {
				writeJSONError(w, http.StatusForbidden, "invalid or missing CSRF token")
				return
			}
		}
		if !roleAllows(sess.Role, perm) {
			writeJSONError(w, http.StatusForbidden, "RBAC denied: role "+sess.Role+" lacks "+string(perm)+" authority")
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), principalCtxKey{}, sess.Operator))
		next(w, r, sess)
	}
}
