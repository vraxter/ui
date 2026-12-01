package tui

import (
	"fmt"
	"math"
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/vraxter/ui/rpc"
	"github.com/vraxter/ui/theme"
)

var heroSigilRows = []string{
	`\    /\    /`,
	` \  /  \  / `,
	`  \/    \/  `,
	`  /\    /\  `,
	` /  \  /  \ `,
	`/    \/    \`,
}

// renderTopBar renders Zone 1: 1-line Transport & Scope status bar.
func (m Model) renderTopBar(width int) string {
	ledColor := theme.LedEmerald
	if m.lastErr != nil {
		ledColor = theme.LedCrimson
	} else if m.streaming {
		ledColor = theme.LedAmber
	}
	led := lipgloss.NewStyle().Foreground(ledColor).Bold(true).Render("●")
	title := lipgloss.NewStyle().Foreground(theme.Ivory).Bold(true).Render("VRAXTER WORKSTATION")
	ver := lipgloss.NewStyle().Foreground(theme.CopperLight).Render(" // TUI v1.0")
	sep := lipgloss.NewStyle().Foreground(theme.Slate).Render(" │ ")

	transportText := formatTransportLabel(m.client)
	transport := lipgloss.NewStyle().Foreground(theme.SapphireBright).Render(transportText)
	left := " " + led + " " + title + ver + sep + transport

	vertical := strings.ToUpper(defaultDash(m.scope.VerticalID))
	scopePill := pill(
		fmt.Sprintf("[TENANT: %s · %s]", m.scope.TenantID, vertical),
		theme.HexIvory,
		theme.HexTitaniumMid,
		true,
	)
	isoLabel, isoFg, isoBg := isolationBadge(m.metrics.IsolationMode)
	isoPill := pill("["+isoLabel+"]", isoFg, isoBg, true)
	right := scopePill + " " + isoPill + " "

	return joinHorizontalGap(left, right, theme.HexHeaderBg, width)
}

// renderTelemetryRibbon renders Zone 2: 1-line Live Telemetry Ribbon.
func (m Model) renderTelemetryRibbon(width int) string {
	sessLabel := shortID(m.activeSessionID, "detached")
	mode := m.metrics.Mode
	if mode == "" {
		mode = "fast"
	}
	used := m.metrics.TokensUsed
	maxTok := m.metrics.TokensMax
	if maxTok <= 0 {
		maxTok = 32000
	}
	pct := int(math.Round(m.tokenRatioPos * 100))
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	barColor := theme.SapphireBright
	if m.tokenRatioPos >= 0.85 {
		barColor = theme.LedCrimson
	} else if m.tokenRatioPos >= 0.65 {
		barColor = theme.LedAmber
	}
	bar := lipgloss.NewStyle().Foreground(barColor).Render(quotaBar(m.tokenRatioPos, 5))

	ledgerBadge := lipgloss.NewStyle().Foreground(theme.LedEmerald).Bold(true).Render("OK")
	if !m.metrics.LedgerValid && m.health != nil {
		ledgerBadge = lipgloss.NewStyle().Foreground(theme.LedCrimson).Bold(true).Render("ERR")
	}

	lbl := lipgloss.NewStyle().Foreground(theme.Ash)
	val := lipgloss.NewStyle().Foreground(theme.Ivory)
	sap := lipgloss.NewStyle().Foreground(theme.SapphireBright)
	div := lipgloss.NewStyle().Foreground(theme.Slate).Render(" │ ")

	parts := []string{
		lbl.Render(" Session: ") + val.Render(sessLabel),
		lbl.Render("Mode: ") + sap.Render(mode),
		lbl.Render("TKN: ") + val.Render(fmt.Sprintf("%d/%d ", used, maxTok)) + bar + lbl.Render(fmt.Sprintf(" (%d%%)", pct)),
		lbl.Render("OODA: ") + sap.Render(fmt.Sprintf("F %d/%d · S %d/%d", m.metrics.FastQueueDepth, m.metrics.FastQueueCap, m.metrics.SlowQueueDepth, m.metrics.SlowQueueCap)),
		lbl.Render("Ledger: ") + val.Render(fmt.Sprintf("#%d ", m.metrics.LedgerSeq)) + ledgerBadge,
	}
	return paintSurface(strings.Join(parts, div), theme.HexObsidian, width)
}

// renderHeroCard renders Zone 3: Collapsible Hero Card with horizontal 6-row XX sigil,
// operator greeting block, CopperLine vertical divider, and Active Routing tips.
func (m Model) renderHeroCard(width int) string {
	innerW := max(width-6, 48)
	sigilW := 14
	idW := max(min((innerW-sigilW-5)*44/100, 38), 24)
	rightW := max(innerW-sigilW-idW-5, 24)

	sigilStyle := lipgloss.NewStyle().Foreground(theme.CopperLight).Bold(true)
	sigilLines := make([]string, len(heroSigilRows))
	for i, row := range heroSigilRows {
		sigilLines[i] = sigilStyle.Render(row)
	}
	sigilCol := lipgloss.NewStyle().Width(sigilW).Render(strings.Join(sigilLines, "\n"))

	var statusLine string
	if m.streaming {
		statusLine = lipgloss.NewStyle().Foreground(theme.LedAmber).Bold(true).Render("━ ● ") +
			m.spinner.View() + " " +
			lipgloss.NewStyle().Foreground(theme.CopperSpecular).Bold(true).Render("Vraxter is Thinking...")
	} else if m.lastErr != nil {
		statusLine = lipgloss.NewStyle().Foreground(theme.LedCrimson).Bold(true).Render("━ ● Daemon Link Degraded")
	} else {
		statusLine = lipgloss.NewStyle().Foreground(theme.LedEmerald).Bold(true).Render("━ ● System Ready") +
			lipgloss.NewStyle().Foreground(theme.Ash).Render(" | Zero-Egress")
	}

	idLines := []string{
		lipgloss.NewStyle().Foreground(theme.CopperSpecular).Bold(true).Render("SOVEREIGN EXECUTION-TRUST KERNEL"),
		lipgloss.NewStyle().Foreground(theme.Ivory).Bold(true).Render(fmt.Sprintf("Welcome back, %s!", m.operatorName)),
		lipgloss.NewStyle().Foreground(theme.Ash).Render("Session: " + shortID(m.activeSessionID, "detached (run /new)")),
		lipgloss.NewStyle().Foreground(theme.Stone).Render("Scope:   " + m.scope.TenantID + " / " + defaultDash(m.scope.VerticalID)),
		"",
		statusLine,
	}
	idCol := lipgloss.NewStyle().Width(idW).Render(strings.Join(idLines, "\n"))

	divider := lipgloss.NewStyle().Foreground(theme.CopperLine).
		Render(strings.TrimSuffix(strings.Repeat("│\n", len(heroSigilRows)), "\n"))

	cmdSt := lipgloss.NewStyle().Foreground(theme.CopperLight).Bold(true)
	descSt := lipgloss.NewStyle().Foreground(theme.Stone)
	metaSt := lipgloss.NewStyle().Foreground(theme.Ash)
	sapSt := lipgloss.NewStyle().Foreground(theme.SapphireBright)

	engineSummary := "Deterministic Fast-Path (0 LLM tokens)"
	if m.metrics.Mode == "cognitive" {
		engineSummary = fmt.Sprintf("%s/%s · Circuit: %s", defaultDash(m.metrics.Provider), defaultDash(m.metrics.Model), defaultDash(m.metrics.CircuitState))
	}

	rightLines := []string{
		lipgloss.NewStyle().Foreground(theme.Copper).Bold(true).Render("TIPS FOR GETTING STARTED & ACTIVE ROUTING"),
		cmdSt.Render("/plan <task>") + descSt.Render("  Signed .VRX strategy (PlanGate)"),
		cmdSt.Render("/audit") + descSt.Render("        Verify Ed25519 hash-chain & dual sink"),
		cmdSt.Render("/topo [node]") + descSt.Render("  Inspect TopologyStore & Blast Radius"),
		metaSt.Render("Vault: ") + sapSt.Render("SQLite WAL + AES-256-GCM") +
			metaSt.Render(" · NetShield: ") + lipgloss.NewStyle().Foreground(theme.LedEmerald).Render("Zero-DNS"),
		metaSt.Render("Engine: ") + descSt.Render(engineSummary),
	}
	rightCol := lipgloss.NewStyle().Width(rightW).Render(strings.Join(rightLines, "\n"))

	combined := lipgloss.JoinHorizontal(lipgloss.Top, sigilCol, "  ", idCol, " ", divider, " ", rightCol)
	return solidBox(combined, theme.HexTitaniumDark, theme.HexCopperLineStrong, width, 2)
}

func formatTransportLabel(client *rpc.Client) string {
	if client == nil {
		return "DISCONNECTED"
	}
	ep := client.Endpoint()
	switch client.Transport() {
	case rpc.TransportUDS:
		trimmed := strings.TrimPrefix(ep, "unix://")
		if len(trimmed) > 34 {
			trimmed = "…" + trimmed[len(trimmed)-33:]
		}
		return "UDS: " + trimmed
	case rpc.TransportMTLS:
		return "mTLS 1.3: " + strings.TrimPrefix(ep, "mtls://")
	default:
		return "LOCAL: " + ep
	}
}

func isolationBadge(mode string) (label, fgHex, bgHex string) {
	switch strings.ToUpper(strings.TrimSpace(mode)) {
	case "LOCAL_LAN":
		return "LOCAL_LAN", theme.HexSapphireBright, theme.HexSurfaceTelemetryBg
	case "HYBRID":
		return "HYBRID", theme.HexLedAmber, theme.HexSurfaceWarningBg
	default:
		return "AIRGAP: STRICT", theme.HexLedEmerald, theme.HexTitaniumDark
	}
}

func shortID(id, fallback string) string {
	s := strings.TrimSpace(id)
	if s == "" {
		return fallback
	}
	if len(s) > 14 {
		return s[:14] + "…"
	}
	return s
}

func defaultDash(v string) string {
	if strings.TrimSpace(v) == "" {
		return "-"
	}
	return v
}
