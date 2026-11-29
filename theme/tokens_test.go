package theme_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/alecthomas/chroma/v2"
	"github.com/alecthomas/chroma/v2/styles"

	"github.com/vraxter/ui/theme"
)

func TestCalibratedHexPaletteExactValues(t *testing.T) {
	t.Parallel()
	expected := map[string]string{
		"Void":               "#07080A",
		"Obsidian":           "#0B0D10",
		"TitaniumDark":       "#13161B",
		"TitaniumMid":        "#1C2028",
		"TitaniumLight":      "#2A303C",
		"CopperSpecular":     "#F7D4B2",
		"CopperLight":        "#E2A576",
		"Copper":             "#C87D4B",
		"CopperMid":          "#A65E30",
		"CopperDeep":         "#6E3918",
		"CopperLine":         "#35241A",
		"CopperLineStrong":   "#70533E",
		"SapphireBright":     "#5B8FD9",
		"SapphireMid":        "#2C548E",
		"SapphireDeep":       "#102342",
		"LedEmerald":         "#3CE68A",
		"LedEmeraldGlow":     "#00CC55",
		"LedAmber":           "#F5A623",
		"LedCrimson":         "#FF5252",
		"Ivory":              "#F4F1EA",
		"Stone":              "#B8B5AE",
		"Ash":                "#868991",
		"Slate":              "#454952",
		"TuiBg":              "#08090C",
		"HeaderBg":           "#111318",
		"UserBlockBg":        "#13161B",
		"VraxterBlockBg":     "#111012",
		"SpecialistBlockBg":  "#130F0F",
		"CodeBg":             "#050608",
		"CodeHeaderBg":       "#0B0D10",
		"ApprovalCardBg":     "#14110E",
		"ApprovalShelfBg":    "#171310",
		"AutocompleteBg":     "#0C0E12",
		"AutocompleteSelBg":  "#271E18",
		"CommandDeckBg":      "#0A0C10",
		"FocusPillBg":        "#161920",
		"InputBg":            "#0D1015",
		"InactiveBadgeBg":    "#12151C",
		"SurfaceTelemetryBg": "#102342",
		"SurfaceWarningBg":   "#261B0E",
	}

	tokens := theme.AllTokens()
	if len(tokens) != len(expected) {
		t.Fatalf("expected %d tokens, got %d", len(expected), len(tokens))
	}
	seen := make(map[string]bool, len(tokens))
	for _, tok := range tokens {
		want, ok := expected[tok.Name]
		if !ok {
			t.Errorf("unexpected token %q in AllTokens()", tok.Name)
			continue
		}
		if tok.Hex != want {
			t.Errorf("token %s hex = %s, want %s", tok.Name, tok.Hex, want)
		}
		if !strings.HasPrefix(tok.CSSVar, "--vx-") {
			t.Errorf("token %s CSSVar %q must start with --vx-", tok.Name, tok.CSSVar)
		}
		if tok.Color == nil {
			t.Errorf("token %s Lip Gloss color is nil", tok.Name)
		}
		if tok.Role == "" {
			t.Errorf("token %s has empty semantic role", tok.Name)
		}
		seen[tok.Name] = true
	}
	for name := range expected {
		if !seen[name] {
			t.Errorf("missing expected token %q", name)
		}
	}
	if theme.HexUserBlockBg != theme.HexTitaniumDark {
		t.Errorf("UserBlockBg (%s) must align with TitaniumDark (%s)", theme.HexUserBlockBg, theme.HexTitaniumDark)
	}
	if theme.HexUserBlockBg == theme.HexHeaderBg {
		t.Errorf("UserBlockBg must differ visually from HeaderBg")
	}
}

func TestExportCSSVars(t *testing.T) {
	t.Parallel()
	css := theme.ExportCSSVars()
	if !strings.HasPrefix(css, ":root {\n") || !strings.HasSuffix(css, "}\n") {
		t.Fatalf("ExportCSSVars must wrap definitions in :root { ... }")
	}
	for _, tok := range theme.AllTokens() {
		decl := tok.CSSVar + ": " + tok.Hex + ";"
		if !strings.Contains(css, decl) {
			t.Errorf("ExportCSSVars missing %q", decl)
		}
	}
}

func TestEditorialTypographyContrastCalibration(t *testing.T) {
	t.Parallel()
	darkSurfaces := []struct {
		name string
		hex  string
	}{
		{"Void", theme.HexVoid},
		{"CodeBg", theme.HexCodeBg},
		{"TuiBg", theme.HexTuiBg},
		{"Obsidian", theme.HexObsidian},
		{"HeaderBg", theme.HexHeaderBg},
		{"InputBg", theme.HexInputBg},
	}
	for _, s := range darkSurfaces {
		ratio, err := theme.ContrastRatio(theme.HexAsh, s.hex)
		if err != nil {
			t.Fatalf("ContrastRatio(Ash, %s): %v", s.name, err)
		}
		if ratio < 5.2 {
			t.Errorf("Ash (%s) on %s (%s) contrast = %.2f:1, want >= 5.2:1", theme.HexAsh, s.name, s.hex, ratio)
		}
		ivoryRatio, err := theme.ContrastRatio(theme.HexIvory, s.hex)
		if err != nil {
			t.Fatalf("ContrastRatio(Ivory, %s): %v", s.name, err)
		}
		if ivoryRatio < 14.0 {
			t.Errorf("Ivory on %s contrast = %.2f:1, want >= 14.0:1", s.name, ivoryRatio)
		}
	}

	// Symmetry & invalid hex handling
	r1, err := theme.ContrastRatio(theme.HexIvory, theme.HexVoid)
	if err != nil {
		t.Fatalf("ContrastRatio failed: %v", err)
	}
	r2, err := theme.ContrastRatio(theme.HexVoid, theme.HexIvory)
	if err != nil {
		t.Fatalf("reverse ContrastRatio failed: %v", err)
	}
	if r1 != r2 {
		t.Errorf("ContrastRatio must be symmetric: %v vs %v", r1, r2)
	}
	for _, bad := range []string{"#FFF", "nothex", "#GG0000", "#00GG00", "#0000GG"} {
		if _, err := theme.ContrastRatio(bad, theme.HexVoid); err == nil {
			t.Errorf("expected error for invalid fg hex %q", bad)
		}
		if _, err := theme.ContrastRatio(theme.HexVoid, bad); err == nil {
			t.Errorf("expected error for invalid bg hex %q", bad)
		}
	}
}

func TestChromaStyleXMLAndRegistration(t *testing.T) {
	t.Parallel()
	xmlDoc := theme.ChromaStyleXML()
	if !strings.Contains(xmlDoc, `name="vraxter-obsidian-copper"`) {
		t.Fatalf("Chroma XML missing style name")
	}

	// Verify strictly ZERO out-of-palette hex codes appear in ChromaStyleXML.
	allowed := make(map[string]bool)
	for _, tok := range theme.AllTokens() {
		allowed[strings.ToUpper(tok.Hex)] = true
	}
	hexRe := regexp.MustCompile(`#[0-9A-Fa-f]{6}`)
	found := hexRe.FindAllString(xmlDoc, -1)
	if len(found) == 0 {
		t.Fatal("ChromaStyleXML emitted zero hex colors")
	}
	for _, h := range found {
		if !allowed[strings.ToUpper(h)] {
			t.Errorf("ChromaStyleXML uses uncalibrated external hex %s", h)
		}
	}

	st, err := theme.ChromaStyle()
	if err != nil {
		t.Fatalf("ChromaStyle() failed: %v", err)
	}
	if st.Name != theme.ChromaStyleName {
		t.Fatalf("style.Name = %q, want %q", st.Name, theme.ChromaStyleName)
	}

	// Verify exact token-to-palette mappings on compiled Chroma Style.
	checks := []struct {
		tok  chroma.TokenType
		want string
	}{
		{chroma.Keyword, theme.HexCopperLight},
		{chroma.LiteralString, theme.HexLedEmerald},
		{chroma.NameFunction, theme.HexSapphireBright},
		{chroma.KeywordType, theme.HexSapphireBright},
		{chroma.LiteralNumber, theme.HexCopperSpecular},
		{chroma.NameConstant, theme.HexCopperSpecular},
		{chroma.Name, theme.HexIvory},
		{chroma.Comment, theme.HexAsh},
		{chroma.Error, theme.HexLedCrimson},
	}
	for _, tc := range checks {
		entry := st.Get(tc.tok)
		if !strings.EqualFold(entry.Colour.String(), tc.want) {
			t.Errorf("token %v colour = %s, want %s", tc.tok, entry.Colour.String(), tc.want)
		}
	}
	bg := st.Get(chroma.Background)
	if !strings.EqualFold(bg.Background.String(), theme.HexCodeBg) {
		t.Errorf("Background.Background = %s, want %s", bg.Background.String(), theme.HexCodeBg)
	}

	reg, err := theme.RegisterChromaStyle()
	if err != nil {
		t.Fatalf("RegisterChromaStyle() failed: %v", err)
	}
	if reg == nil || styles.Get(theme.ChromaStyleName) == nil {
		t.Fatalf("expected style %q to be registered in chroma styles", theme.ChromaStyleName)
	}
}
