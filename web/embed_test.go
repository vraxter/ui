package web_test

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/vraxter/ui/theme"
	"github.com/vraxter/ui/web"
)

func TestEmbeddedWebAssets(t *testing.T) {
	t.Parallel()
	assets, err := web.Assets()
	if err != nil {
		t.Fatalf("web.Assets() failed: %v", err)
	}
	raw, err := fs.ReadFile(assets, "index.html")
	if err != nil {
		t.Fatalf("read embedded index.html: %v", err)
	}
	html := string(raw)
	for _, token := range []string{
		theme.HexVoid,
		theme.HexObsidian,
		theme.HexTitaniumDark,
		theme.HexCopper,
		theme.HexSapphireBright,
		theme.HexLedEmerald,
		theme.HexAsh,
	} {
		if !strings.Contains(html, token) {
			t.Errorf("embedded index.html missing calibrated theme token %s", token)
		}
	}
	for _, forbidden := range []string{"fonts.googleapis.com", "cdn.jsdelivr.net", "unpkg.com"} {
		if strings.Contains(html, forbidden) {
			t.Errorf("embedded index.html must not reference external CDN %q", forbidden)
		}
	}
}
