package web

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	hubclient "github.com/vraxter/hub/client"
)

const defaultHubWebURL = "https://hub.vraxter.io"

func buildHubTLSConfig(caPEM []byte) (*tls.Config, error) {
	if len(caPEM) == 0 {
		return nil, nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("hub root CA PEM contains no valid certificates")
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}, nil
}

func (b *BFF) newHubClient() (*hubclient.Client, error) {
	if strings.TrimSpace(b.cfg.HubRegistryURL) == "" {
		return nil, errors.New("hub registry URL is not configured")
	}
	hubPub, err := decodeEd25519Hex(b.cfg.HubRootPubKeyHex)
	if err != nil {
		return nil, errors.New("invalid hub root public key hex")
	}
	var authorKeys []ed25519.PublicKey
	if ak := strings.TrimSpace(b.cfg.HubAuthorPubKeyHex); ak != "" && !strings.EqualFold(ak, "any") {
		pub, aErr := decodeEd25519Hex(ak)
		if aErr != nil {
			return nil, errors.New("invalid hub author public key hex")
		}
		authorKeys = append(authorKeys, pub)
	}
	tlsCfg, err := buildHubTLSConfig(b.cfg.HubRootCAPEM)
	if err != nil {
		return nil, err
	}
	return hubclient.New(hubclient.Config{
		RegistryURL:      strings.TrimSpace(b.cfg.HubRegistryURL),
		PinnedHubKeys:    []ed25519.PublicKey{hubPub},
		PinnedAuthorKeys: authorKeys,
		TLSConfig:        tlsCfg,
	})
}

func decodeEd25519Hex(raw string) (ed25519.PublicKey, error) {
	b, err := hex.DecodeString(strings.TrimSpace(raw))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("expected 64-char hex Ed25519 public key")
	}
	return ed25519.PublicKey(b), nil
}

func deriveHubWebURL(registryURL string) string {
	trimmed := strings.TrimSpace(registryURL)
	low := strings.ToLower(trimmed)
	if strings.HasPrefix(low, "file://") {
		return ""
	}
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		base := strings.TrimRight(trimmed, "/")
		if strings.HasSuffix(strings.ToLower(base), "/registry") {
			base = base[:len(base)-len("/registry")]
		}
		return base
	}
	return defaultHubWebURL
}

func (b *BFF) handleHubSearch(w http.ResponseWriter, r *http.Request, _ *webSession) {
	hubWebURL := deriveHubWebURL(b.cfg.HubRegistryURL)
	cli, err := b.newHubClient()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"registry_url": b.cfg.HubRegistryURL, "hub_web_url": hubWebURL,
			"available": false, "error": err.Error(), "skills": []any{},
		})
		return
	}
	ctx, cancel := b.rpcCtx(r)
	defer cancel()
	entries, err := cli.Search(ctx, hubclient.SearchFilter{
		Query:     strings.TrimSpace(r.URL.Query().Get("q")),
		Category:  strings.TrimSpace(r.URL.Query().Get("category")),
		TrustTier: strings.TrimSpace(r.URL.Query().Get("trust_tier")),
	})
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"registry_url": b.cfg.HubRegistryURL, "hub_web_url": hubWebURL,
			"available": false, "error": err.Error(), "skills": []any{},
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"registry_url": b.cfg.HubRegistryURL, "hub_web_url": hubWebURL,
		"available": true, "count": len(entries), "skills": entries,
	})
}

func (b *BFF) handleHubInstall(w http.ResponseWriter, r *http.Request, _ *webSession) {
	var req struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if err := decodeLimitedJSON(r, &req); err != nil || strings.TrimSpace(req.Name) == "" {
		writeJSONError(w, http.StatusBadRequest, "skill name is required")
		return
	}
	cli, err := b.newHubClient()
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	ctx, cancel := b.rpcCtx(r)
	defer cancel()

	installedVer := ""
	if listResp, lErr := b.skillCli.ListSkills(ctx, &vraxterv1.ListSkillsRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID,
	}); lErr == nil {
		for _, sk := range listResp.GetSkills() {
			if strings.EqualFold(sk.GetName(), strings.TrimSpace(req.Name)) {
				installedVer = sk.GetVersion()
				break
			}
		}
	}
	verified, err := cli.FetchAndVerify(ctx, strings.TrimSpace(req.Name), strings.TrimSpace(req.Version), installedVer)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	loadResp, err := b.skillCli.LoadBundle(ctx, &vraxterv1.LoadBundleRequest{
		TenantId: b.cfg.TenantID, VerticalId: b.cfg.VerticalID,
		ManifestJson: verified.RawManifest, WasmBytes: verified.WasmBytes,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "installed", "name": loadResp.GetSkill().GetName(),
		"version": loadResp.GetSkill().GetVersion(), "trust_tier": loadResp.GetSkill().GetTrustTier(),
		"wasm_sha256": loadResp.GetSkill().GetWasmSha256(), "author_pubkey": verified.Entry.AuthorPubKey,
		"registry_url": b.cfg.HubRegistryURL,
	})
}
