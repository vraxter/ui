// Package theme is the single source of truth for the Vraxter Obsidian,
// Anodized Titanium & Brushed Copper design system shared across TUI,
// Chroma syntax highlighting, and embedded Web UI assets.
package theme

import (
	"fmt"
	"image/color"
	"math"
	"strconv"
	"strings"

	"charm.land/lipgloss/v2"
)

// TokenFamily classifies design tokens into their calibrated architectural groups.
type TokenFamily string

const (
	FamilyChassis    TokenFamily = "chassis"
	FamilyCopper     TokenFamily = "copper"
	FamilySapphire   TokenFamily = "sapphire"
	FamilyStatusLED  TokenFamily = "status_led"
	FamilyTypography TokenFamily = "typography"
	FamilySurface    TokenFamily = "surface"
)

// Titanium & Obsidian Chassis hex tokens.
const (
	HexVoid          = "#07080A"
	HexObsidian      = "#0B0D10"
	HexTitaniumDark  = "#13161B"
	HexTitaniumMid   = "#1C2028"
	HexTitaniumLight = "#2A303C"
)

// Brushed & Burnished Copper hex tokens.
// Role: Vraxter identity, active focus, focused input border, /slash commands, and @specialists.
const (
	HexCopperSpecular   = "#F7D4B2"
	HexCopperLight      = "#E2A576"
	HexCopper           = "#C87D4B"
	HexCopperMid        = "#A65E30"
	HexCopperDeep       = "#6E3918"
	HexCopperLine       = "#35241A"
	HexCopperLineStrong = "#70533E"
)

// Optical Sapphire hex tokens.
// Role: telemetry, topology, inline code, UDS/mTLS transport, LOCAL_LAN mode, and nominal quotas.
const (
	HexSapphireBright = "#5B8FD9"
	HexSapphireMid    = "#2C548E"
	HexSapphireDeep   = "#102342"
)

// Status Micro-LED hex tokens.
// Role: Emerald = verified/healthy/airgap/approve; Amber = HITL/drift/half-open; Crimson = deny/error/reject.
const (
	HexLedEmerald     = "#3CE68A"
	HexLedEmeraldGlow = "#00CC55"
	HexLedAmber       = "#F5A623"
	HexLedCrimson     = "#FF5252"
)

// Editorial Typography hex tokens.
// Ash is calibrated for >= 5.2:1 contrast on dark surfaces for metadata and placeholders.
// Slate is reserved strictly for subtle borders, dividers, and inactive cursors; never text.
const (
	HexIvory = "#F4F1EA"
	HexStone = "#B8B5AE"
	HexAsh   = "#868991"
	HexSlate = "#454952"
)

// TUI & Semantic Surface hex tokens.
// UserBlockBg aligns with TitaniumDark (#13161B) to separate it cleanly from HeaderBg (#111318).
const (
	HexTuiBg              = "#08090C"
	HexHeaderBg           = "#111318"
	HexUserBlockBg        = "#13161B"
	HexVraxterBlockBg     = "#111012"
	HexSpecialistBlockBg  = "#130F0F"
	HexCodeBg             = "#050608"
	HexCodeHeaderBg       = "#0B0D10"
	HexApprovalCardBg     = "#14110E"
	HexApprovalShelfBg    = "#171310"
	HexAutocompleteBg     = "#0C0E12"
	HexAutocompleteSelBg  = "#271E18"
	HexCommandDeckBg      = "#0A0C10"
	HexFocusPillBg        = "#161920"
	HexInputBg            = "#0D1015"
	HexInactiveBadgeBg    = "#12151C"
	HexSurfaceTelemetryBg = "#102342"
	HexSurfaceWarningBg   = "#261B0E"
)

// Lip Gloss v2 calibrated color instances bound directly to the canonical Hex* constants.
var (
	// Chassis: Titanium & Obsidian
	Void          color.Color = lipgloss.Color(HexVoid)
	Obsidian      color.Color = lipgloss.Color(HexObsidian)
	TitaniumDark  color.Color = lipgloss.Color(HexTitaniumDark)
	TitaniumMid   color.Color = lipgloss.Color(HexTitaniumMid)
	TitaniumLight color.Color = lipgloss.Color(HexTitaniumLight)

	// Brushed & Burnished Copper
	CopperSpecular   color.Color = lipgloss.Color(HexCopperSpecular)
	CopperLight      color.Color = lipgloss.Color(HexCopperLight)
	Copper           color.Color = lipgloss.Color(HexCopper)
	CopperMid        color.Color = lipgloss.Color(HexCopperMid)
	CopperDeep       color.Color = lipgloss.Color(HexCopperDeep)
	CopperLine       color.Color = lipgloss.Color(HexCopperLine)
	CopperLineStrong color.Color = lipgloss.Color(HexCopperLineStrong)

	// Optical Sapphire
	SapphireBright color.Color = lipgloss.Color(HexSapphireBright)
	SapphireMid    color.Color = lipgloss.Color(HexSapphireMid)
	SapphireDeep   color.Color = lipgloss.Color(HexSapphireDeep)

	// Status Micro-LEDs
	LedEmerald     color.Color = lipgloss.Color(HexLedEmerald)
	LedEmeraldGlow color.Color = lipgloss.Color(HexLedEmeraldGlow)
	LedAmber       color.Color = lipgloss.Color(HexLedAmber)
	LedCrimson     color.Color = lipgloss.Color(HexLedCrimson)

	// Editorial Typography
	Ivory color.Color = lipgloss.Color(HexIvory)
	Stone color.Color = lipgloss.Color(HexStone)
	Ash   color.Color = lipgloss.Color(HexAsh)
	Slate color.Color = lipgloss.Color(HexSlate)

	// TUI & Semantic Surfaces
	TuiBg              color.Color = lipgloss.Color(HexTuiBg)
	HeaderBg           color.Color = lipgloss.Color(HexHeaderBg)
	UserBlockBg        color.Color = lipgloss.Color(HexUserBlockBg)
	VraxterBlockBg     color.Color = lipgloss.Color(HexVraxterBlockBg)
	SpecialistBlockBg  color.Color = lipgloss.Color(HexSpecialistBlockBg)
	CodeBg             color.Color = lipgloss.Color(HexCodeBg)
	CodeHeaderBg       color.Color = lipgloss.Color(HexCodeHeaderBg)
	ApprovalCardBg     color.Color = lipgloss.Color(HexApprovalCardBg)
	ApprovalShelfBg    color.Color = lipgloss.Color(HexApprovalShelfBg)
	AutocompleteBg     color.Color = lipgloss.Color(HexAutocompleteBg)
	AutocompleteSelBg  color.Color = lipgloss.Color(HexAutocompleteSelBg)
	CommandDeckBg      color.Color = lipgloss.Color(HexCommandDeckBg)
	FocusPillBg        color.Color = lipgloss.Color(HexFocusPillBg)
	InputBg            color.Color = lipgloss.Color(HexInputBg)
	InactiveBadgeBg    color.Color = lipgloss.Color(HexInactiveBadgeBg)
	SurfaceTelemetryBg color.Color = lipgloss.Color(HexSurfaceTelemetryBg)
	SurfaceWarningBg   color.Color = lipgloss.Color(HexSurfaceWarningBg)
)

// TokenSpec documents one calibrated design token and its CSS custom property.
type TokenSpec struct {
	Name   string
	CSSVar string
	Hex    string
	Family TokenFamily
	Role   string
	Color  color.Color
}

var tokenCatalog = []TokenSpec{
	// Chassis Titanium & Obsidian
	{Name: "Void", CSSVar: "--vx-void", Hex: HexVoid, Family: FamilyChassis, Role: "Deepest chassis backdrop", Color: Void},
	{Name: "Obsidian", CSSVar: "--vx-obsidian", Hex: HexObsidian, Family: FamilyChassis, Role: "Primary dark canvas", Color: Obsidian},
	{Name: "TitaniumDark", CSSVar: "--vx-titanium-dark", Hex: HexTitaniumDark, Family: FamilyChassis, Role: "Anodized dark structural panel", Color: TitaniumDark},
	{Name: "TitaniumMid", CSSVar: "--vx-titanium-mid", Hex: HexTitaniumMid, Family: FamilyChassis, Role: "Elevated titanium container", Color: TitaniumMid},
	{Name: "TitaniumLight", CSSVar: "--vx-titanium-light", Hex: HexTitaniumLight, Family: FamilyChassis, Role: "Machined border and highlight edge", Color: TitaniumLight},

	// Brushed & Burnished Copper
	{Name: "CopperSpecular", CSSVar: "--vx-copper-specular", Hex: HexCopperSpecular, Family: FamilyCopper, Role: "Specular highlight, numeric constants", Color: CopperSpecular},
	{Name: "CopperLight", CSSVar: "--vx-copper-light", Hex: HexCopperLight, Family: FamilyCopper, Role: "Keywords, /slash commands, @specialists", Color: CopperLight},
	{Name: "Copper", CSSVar: "--vx-copper", Hex: HexCopper, Family: FamilyCopper, Role: "Primary Vraxter identity & active focus", Color: Copper},
	{Name: "CopperMid", CSSVar: "--vx-copper-mid", Hex: HexCopperMid, Family: FamilyCopper, Role: "Burnished secondary accent", Color: CopperMid},
	{Name: "CopperDeep", CSSVar: "--vx-copper-deep", Hex: HexCopperDeep, Family: FamilyCopper, Role: "Pressed copper shadow", Color: CopperDeep},
	{Name: "CopperLine", CSSVar: "--vx-copper-line", Hex: HexCopperLine, Family: FamilyCopper, Role: "Subtle copper rule", Color: CopperLine},
	{Name: "CopperLineStrong", CSSVar: "--vx-copper-line-strong", Hex: HexCopperLineStrong, Family: FamilyCopper, Role: "Focused input border & strong copper rule", Color: CopperLineStrong},

	// Optical Sapphire
	{Name: "SapphireBright", CSSVar: "--vx-sapphire-bright", Hex: HexSapphireBright, Family: FamilySapphire, Role: "Telemetry, topology, types/functions, UDS/mTLS", Color: SapphireBright},
	{Name: "SapphireMid", CSSVar: "--vx-sapphire-mid", Hex: HexSapphireMid, Family: FamilySapphire, Role: "LOCAL_LAN mode & nominal quota meter", Color: SapphireMid},
	{Name: "SapphireDeep", CSSVar: "--vx-sapphire-deep", Hex: HexSapphireDeep, Family: FamilySapphire, Role: "Deep telemetry badge fill", Color: SapphireDeep},

	// Status Micro-LEDs
	{Name: "LedEmerald", CSSVar: "--vx-led-emerald", Hex: HexLedEmerald, Family: FamilyStatusLED, Role: "Verified, healthy, airgap, approve", Color: LedEmerald},
	{Name: "LedEmeraldGlow", CSSVar: "--vx-led-emerald-glow", Hex: HexLedEmeraldGlow, Family: FamilyStatusLED, Role: "Active emerald micro-LED glow", Color: LedEmeraldGlow},
	{Name: "LedAmber", CSSVar: "--vx-led-amber", Hex: HexLedAmber, Family: FamilyStatusLED, Role: "HITL attention, drift, half-open circuit", Color: LedAmber},
	{Name: "LedCrimson", CSSVar: "--vx-led-crimson", Hex: HexLedCrimson, Family: FamilyStatusLED, Role: "Deny, error, reject", Color: LedCrimson},

	// Editorial Typography
	{Name: "Ivory", CSSVar: "--vx-ivory", Hex: HexIvory, Family: FamilyTypography, Role: "Primary editorial text", Color: Ivory},
	{Name: "Stone", CSSVar: "--vx-stone", Hex: HexStone, Family: FamilyTypography, Role: "Secondary body text", Color: Stone},
	{Name: "Ash", CSSVar: "--vx-ash", Hex: HexAsh, Family: FamilyTypography, Role: "Metadata & placeholders (>= 5.2:1 contrast)", Color: Ash},
	{Name: "Slate", CSSVar: "--vx-slate", Hex: HexSlate, Family: FamilyTypography, Role: "Subtle borders, dividers & inactive cursors only (never text)", Color: Slate},

	// TUI & Semantic Surfaces
	{Name: "TuiBg", CSSVar: "--vx-tui-bg", Hex: HexTuiBg, Family: FamilySurface, Role: "Root terminal canvas background", Color: TuiBg},
	{Name: "HeaderBg", CSSVar: "--vx-header-bg", Hex: HexHeaderBg, Family: FamilySurface, Role: "Top status bar background", Color: HeaderBg},
	{Name: "UserBlockBg", CSSVar: "--vx-user-block-bg", Hex: HexUserBlockBg, Family: FamilySurface, Role: "Operator turn block (aligned with TitaniumDark)", Color: UserBlockBg},
	{Name: "VraxterBlockBg", CSSVar: "--vx-vraxter-block-bg", Hex: HexVraxterBlockBg, Family: FamilySurface, Role: "Vraxter core response block", Color: VraxterBlockBg},
	{Name: "SpecialistBlockBg", CSSVar: "--vx-specialist-block-bg", Hex: HexSpecialistBlockBg, Family: FamilySurface, Role: "Specialist delegation block", Color: SpecialistBlockBg},
	{Name: "CodeBg", CSSVar: "--vx-code-bg", Hex: HexCodeBg, Family: FamilySurface, Role: "Code fence & Chroma surface", Color: CodeBg},
	{Name: "CodeHeaderBg", CSSVar: "--vx-code-header-bg", Hex: HexCodeHeaderBg, Family: FamilySurface, Role: "Code block language header", Color: CodeHeaderBg},
	{Name: "ApprovalCardBg", CSSVar: "--vx-approval-card-bg", Hex: HexApprovalCardBg, Family: FamilySurface, Role: "HITL approval ticket surface", Color: ApprovalCardBg},
	{Name: "ApprovalShelfBg", CSSVar: "--vx-approval-shelf-bg", Hex: HexApprovalShelfBg, Family: FamilySurface, Role: "Pending HITL shelf container", Color: ApprovalShelfBg},
	{Name: "AutocompleteBg", CSSVar: "--vx-autocomplete-bg", Hex: HexAutocompleteBg, Family: FamilySurface, Role: "Slash/mention menu surface", Color: AutocompleteBg},
	{Name: "AutocompleteSelBg", CSSVar: "--vx-autocomplete-sel-bg", Hex: HexAutocompleteSelBg, Family: FamilySurface, Role: "Selected autocomplete row", Color: AutocompleteSelBg},
	{Name: "CommandDeckBg", CSSVar: "--vx-command-deck-bg", Hex: HexCommandDeckBg, Family: FamilySurface, Role: "Bottom command deck container", Color: CommandDeckBg},
	{Name: "FocusPillBg", CSSVar: "--vx-focus-pill-bg", Hex: HexFocusPillBg, Family: FamilySurface, Role: "Active mode/focus pill surface", Color: FocusPillBg},
	{Name: "InputBg", CSSVar: "--vx-input-bg", Hex: HexInputBg, Family: FamilySurface, Role: "Prompt composer field background", Color: InputBg},
	{Name: "InactiveBadgeBg", CSSVar: "--vx-inactive-badge-bg", Hex: HexInactiveBadgeBg, Family: FamilySurface, Role: "Muted inactive status badge", Color: InactiveBadgeBg},
	{Name: "SurfaceTelemetryBg", CSSVar: "--vx-surface-telemetry-bg", Hex: HexSurfaceTelemetryBg, Family: FamilySurface, Role: "Telemetry highlight surface", Color: SurfaceTelemetryBg},
	{Name: "SurfaceWarningBg", CSSVar: "--vx-surface-warning-bg", Hex: HexSurfaceWarningBg, Family: FamilySurface, Role: "Warning & HITL banner surface", Color: SurfaceWarningBg},
}

// AllTokens returns a defensive copy of the complete calibrated token catalog.
func AllTokens() []TokenSpec {
	out := make([]TokenSpec, len(tokenCatalog))
	copy(out, tokenCatalog)
	return out
}

// ExportCSSVars renders all calibrated design tokens as CSS custom properties
// under :root { --vx-... } for direct consumption by the embedded Web UI.
func ExportCSSVars() string {
	var b strings.Builder
	b.WriteString(":root {\n")
	var lastFamily TokenFamily
	for _, tok := range tokenCatalog {
		if tok.Family != lastFamily {
			if lastFamily != "" {
				b.WriteString("\n")
			}
			fmt.Fprintf(&b, "  /* %s */\n", tok.Family)
			lastFamily = tok.Family
		}
		fmt.Fprintf(&b, "  %s: %s;\n", tok.CSSVar, tok.Hex)
	}
	b.WriteString("}\n")
	return b.String()
}

// ContrastRatio computes the WCAG 2.1 contrast ratio between two #RRGGBB hex colors.
func ContrastRatio(fgHex, bgHex string) (float64, error) {
	l1, err := relativeLuminance(fgHex)
	if err != nil {
		return 0, err
	}
	l2, err := relativeLuminance(bgHex)
	if err != nil {
		return 0, err
	}
	if l1 < l2 {
		l1, l2 = l2, l1
	}
	return (l1 + 0.05) / (l2 + 0.05), nil
}

func relativeLuminance(hexColor string) (float64, error) {
	h := strings.TrimPrefix(strings.TrimSpace(hexColor), "#")
	if len(h) != 6 {
		return 0, fmt.Errorf("invalid hex color %q: expected 6 hex digits", hexColor)
	}
	r, err := strconv.ParseUint(h[0:2], 16, 8)
	if err != nil {
		return 0, fmt.Errorf("invalid red channel in %q: %w", hexColor, err)
	}
	g, err := strconv.ParseUint(h[2:4], 16, 8)
	if err != nil {
		return 0, fmt.Errorf("invalid green channel in %q: %w", hexColor, err)
	}
	b, err := strconv.ParseUint(h[4:6], 16, 8)
	if err != nil {
		return 0, fmt.Errorf("invalid blue channel in %q: %w", hexColor, err)
	}
	return 0.2126*linearizeChannel(r) + 0.7152*linearizeChannel(g) + 0.0722*linearizeChannel(b), nil
}

func linearizeChannel(c uint64) float64 {
	s := float64(c) / 255.0
	if s <= 0.03928 {
		return s / 12.92
	}
	return math.Pow((s+0.055)/1.055, 2.4)
}
