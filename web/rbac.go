package web

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
)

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

func (b *BFF) resolvePrincipalRole(ctx context.Context, operator string) (string, bool, error) {
	// Check active revocations first (fail closed if principal is revoked in SQLite).
	if revResp, err := b.adminCli.ListRevocations(ctx, &vraxterv1.ListRevocationsRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID, Kind: "principal",
	}); err == nil && len(revResp.GetRevocationsJson()) > 0 {
		var revs []struct {
			Subject string `json:"subject"`
		}
		if json.Unmarshal(revResp.GetRevocationsJson(), &revs) == nil {
			for _, rv := range revs {
				if strings.EqualFold(strings.TrimSpace(rv.Subject), operator) {
					return "", true, nil
				}
			}
		}
	}

	cfgResp, err := b.configCli.GetConfig(ctx, &vraxterv1.GetConfigRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID,
	})
	if err != nil || len(cfgResp.GetConfigJson()) == 0 {
		return "security_admin", false, nil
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
	if json.Unmarshal(cfgResp.GetConfigJson(), &parsed) != nil || len(parsed.Security.RBAC.Bindings) == 0 {
		return "security_admin", false, nil
	}
	for _, bind := range parsed.Security.RBAC.Bindings {
		if strings.EqualFold(strings.TrimSpace(bind.PrincipalID), operator) && validRoles[strings.ToLower(bind.Role)] {
			return strings.ToLower(bind.Role), false, nil
		}
	}
	return "", false, nil
}

func (b *BFF) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	if b.cfg.OIDC.Enabled && b.cfg.OIDC.DisableBootstrap {
		writeJSONError(w, http.StatusForbidden, "bootstrap token login is disabled; authenticate via Enterprise SSO (OIDC)")
		return
	}
	var req struct {
		Token    string `json:"token"`
		Operator string `json:"operator"`
	}
	if err := decodeLimitedJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid login JSON")
		return
	}
	if !constantTimeEquals(strings.TrimSpace(req.Token), b.token) {
		writeJSONError(w, http.StatusUnauthorized, "invalid bootstrap token")
		return
	}
	op := strings.TrimSpace(req.Operator)
	if op == "" {
		op = "local-admin"
	}
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	role, revoked, _ := b.resolvePrincipalRole(ctx, op)
	if revoked {
		writeJSONError(w, http.StatusForbidden, "principal has been revoked")
		return
	}
	if role == "" {
		writeJSONError(w, http.StatusForbidden, "principal is not bound in vertical RBAC bindings")
		return
	}
	b.issueWebSession(w, op, role)
}

func (b *BFF) issueWebSession(w http.ResponseWriter, op, role string) {
	now := b.now().UTC()
	sess := &webSession{
		ID:        randomHex(32),
		Operator:  op,
		Role:      role,
		CSRFToken: randomHex(32),
		ExpiresAt: now.Add(b.cfg.SessionTTL),
	}
	b.mu.Lock()
	b.sessions[sess.ID] = sess
	b.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sess.ID,
		Path:     "/",
		HttpOnly: true,
		Secure:   b.cfg.SecureCookies,
		SameSite: http.SameSiteStrictMode,
		Expires:  sess.ExpiresAt,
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
		if mutating && r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		if !mutating && r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "GET required")
			return
		}
		c, err := r.Cookie(sessionCookieName)
		if err != nil || strings.TrimSpace(c.Value) == "" {
			writeJSONError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		b.mu.RLock()
		isRev := b.revoked[c.Value]
		sess, ok := b.sessions[c.Value]
		b.mu.RUnlock()
		if isRev || !ok || sess.Revoked {
			writeJSONError(w, http.StatusUnauthorized, "session invalid or revoked")
			return
		}
		if b.now().UTC().After(sess.ExpiresAt) {
			b.RevokeSession(sess.ID)
			writeJSONError(w, http.StatusUnauthorized, "session expired")
			return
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

func (b *BFF) handleListRevocations(w http.ResponseWriter, r *http.Request, _ *webSession) {
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.adminCli.ListRevocations(ctx, &vraxterv1.ListRevocationsRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID, Kind: r.URL.Query().Get("kind"),
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeRawJSON(w, http.StatusOK, resp.GetRevocationsJson())
}

func (b *BFF) handleRevoke(w http.ResponseWriter, r *http.Request, _ *webSession) {
	var req struct {
		Kind    string `json:"kind"`
		Subject string `json:"subject"`
		Reason  string `json:"reason"`
	}
	if err := decodeLimitedJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.adminCli.Revoke(ctx, &vraxterv1.RevokeRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID,
		Kind: req.Kind, Subject: req.Subject, Reason: req.Reason,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	switch req.Kind {
	case "principal":
		b.RevokePrincipal(req.Subject)
	case "session":
		b.RevokeSession(req.Subject)
	}
	writeRawJSON(w, http.StatusOK, resp.GetRevocationJson())
}

func (b *BFF) handleConfigHistory(w http.ResponseWriter, r *http.Request, _ *webSession) {
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.adminCli.ConfigHistory(ctx, &vraxterv1.ConfigHistoryRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID, Limit: 25,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeRawJSON(w, http.StatusOK, resp.GetVersionsJson())
}

func (b *BFF) handleConfigDiff(w http.ResponseWriter, r *http.Request, _ *webSession) {
	fromV, _ := strconv.Atoi(r.URL.Query().Get("from"))
	toV, _ := strconv.Atoi(r.URL.Query().Get("to"))
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.adminCli.ConfigDiff(ctx, &vraxterv1.ConfigDiffRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID,
		FromVersion: int32(fromV), ToVersion: int32(toV),
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeRawJSON(w, http.StatusOK, resp.GetDiffsJson())
}

func (b *BFF) handleConfigRollback(w http.ResponseWriter, r *http.Request, _ *webSession) {
	var req struct {
		TargetVersion int    `json:"target_version"`
		Reason        string `json:"reason"`
	}
	if err := decodeLimitedJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.adminCli.ConfigRollback(ctx, &vraxterv1.ConfigRollbackRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID,
		TargetVersion: int32(req.TargetVersion), Reason: req.Reason,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeRawJSON(w, http.StatusOK, resp.GetVersionJson())
}

func (b *BFF) handleApplySignedProposal(w http.ResponseWriter, r *http.Request, _ *webSession) {
	var req struct {
		Proposal json.RawMessage `json:"proposal"`
	}
	if err := decodeLimitedJSON(r, &req); err != nil || len(req.Proposal) == 0 {
		writeJSONError(w, http.StatusBadRequest, "proposal JSON is required")
		return
	}
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	resp, err := b.adminCli.ApplySignedProposal(ctx, &vraxterv1.ApplySignedProposalRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID, ProposalJson: req.Proposal,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeRawJSON(w, http.StatusOK, resp.GetVersionJson())
}
