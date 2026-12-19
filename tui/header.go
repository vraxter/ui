package tui

import (
	"fmt"
	"math"
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/vraxter/ui/rpc"
	"github.com/vraxter/ui/theme"
)

const (
	brandMicroMark    = "─●─"
	brandCompactSigil = "═(●)═"
)

// renderTopBar renders Zone 1: dual-chrome top header bar with UDS, Tenant pill, and Airgap LED.
func (m Model) renderTopBar(width int) string {
	ledColor := theme.LedEmerald
	if m.lastErr != nil {
		ledColor = theme.LedCrimson
	} else if m.streaming {
		ledColor = theme.LedAmber
	}
	led := lipgloss.NewStyle().Foreground(ledColor).Bold(true).Render("━")
	title := lipgloss.NewStyle().Foreground(theme.Ivory).Bold(true).Render("VRAXTER WORKSTATION")
	ver := lipgloss.NewStyle().Foreground(theme.Ash).Render(" // TUI")
	sep := lipgloss.NewStyle().Foreground(theme.Slate).Render("  │  ")

	vertical := strings.ToUpper(defaultDash(m.scope.VerticalID))
	scopePill := pill(
		fmt.Sprintf("TENANT: %s · %s", m.scope.TenantID, vertical),
		theme.HexCopperLight,
		theme.HexTitaniumDark,
		false,
	)
	isoLabel, isoFg, _ := isolationBadge(m.metrics.IsolationMode)
	isoBadge := lipgloss.NewStyle().Foreground(lipgloss.Color(isoFg)).Render("●") + " " +
		lipgloss.NewStyle().Foreground(theme.Stone).Render(isoLabel)
	right := scopePill + "   " + isoBadge + "  "

	prefix := "  " + led + "  " + title + ver + sep
	maxTransport := max(width-lipgloss.Width(prefix)-lipgloss.Width(right)-2, 12)
	transportText := formatTransportLabel(m.client, maxTransport)
	transport := lipgloss.NewStyle().Foreground(theme.Stone).Render(transportText)
	left := prefix + transport

	return joinHorizontalGap(left, right, theme.HexObsidian, width)
}

// renderTelemetryRibbon renders Zone 2: muted Session / Mode / TKN / OODA / Ledger ribbon.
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
	pct := max(min(int(math.Round(m.tokenRatioPos*100)), 100), 0)

	barColor := theme.Copper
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
	val := lipgloss.NewStyle().Foreground(theme.Stone)
	accent := lipgloss.NewStyle().Foreground(theme.CopperLight)
	div := lipgloss.NewStyle().Foreground(theme.Slate).Render(" │ ")

	parts := []string{
		lbl.Render("  Session: ") + val.Render(sessLabel),
		lbl.Render("Mode: ") + accent.Render(mode),
		lbl.Render("TKN: ") + val.Render(fmt.Sprintf("%d/%d ", used, maxTok)) + bar + lbl.Render(fmt.Sprintf(" (%d%%)", pct)),
		lbl.Render("OODA: ") + val.Render(fmt.Sprintf("F %d/%d · S %d/%d", m.metrics.FastQueueDepth, m.metrics.FastQueueCap, m.metrics.SlowQueueDepth, m.metrics.SlowQueueCap)),
		lbl.Render("Ledger: ") + val.Render(fmt.Sprintf("#%d ", m.metrics.LedgerSeq)) + ledgerBadge,
	}
	return paintSurface(strings.Join(parts, div), theme.HexTuiBg, width)
}

// renderHeroCard renders Zone 3: Sophisticated Kernel compact bordered Hero
// featuring the Eclipse Singularity sigil, live status/spinner, engine, and vault.
func (m Model) renderHeroCard(width int) string {
	margin := outerGutter(width)
	boxW := max(width-(2*margin), 48)
	innerW := max(boxW-4, 40)

	sigil := lipgloss.NewStyle().Foreground(theme.Copper).Bold(true).Render(brandCompactSigil)
	greet := lipgloss.NewStyle().Foreground(theme.Ivory).Bold(true).Render(fmt.Sprintf("Welcome back, %s!", m.operatorName))
	div := lipgloss.NewStyle().Foreground(theme.Slate).Render(" │ ")

	makeStatus := func(compact bool) string {
		if m.streaming {
			return m.spinner.View() + " " +
				lipgloss.NewStyle().Foreground(theme.CopperLight).Bold(true).Render("Vraxter is Thinking...")
		}
		if m.lastErr != nil {
			return lipgloss.NewStyle().Foreground(theme.LedCrimson).Bold(true).Render("● ") +
				lipgloss.NewStyle().Foreground(theme.Stone).Render("Daemon Degraded")
		}
		posture := "Allowlist"
		if strings.Contains(strings.ToUpper(m.metrics.IsolationMode), "AIRGAP") {
			posture = "Zero-Egress"
		}
		if compact {
			return lipgloss.NewStyle().Foreground(theme.LedEmerald).Bold(true).Render("● ") +
				lipgloss.NewStyle().Foreground(theme.Stone).Render("Ready · "+posture)
		}
		return lipgloss.NewStyle().Foreground(theme.LedEmerald).Bold(true).Render("━ ● ") +
			lipgloss.NewStyle().Foreground(theme.Stone).Render("System Ready · "+posture)
	}

	engineLabel := lipgloss.NewStyle().Foreground(theme.LedEmerald).Render("Deterministic Fast-Path") +
		lipgloss.NewStyle().Foreground(theme.CopperLight).Render(" [0 tok]")
	if m.metrics.Mode == "cognitive" {
		engineLabel = lipgloss.NewStyle().Foreground(theme.LedEmerald).Render(defaultDash(m.metrics.Provider)+"/"+defaultDash(m.metrics.Model)) +
			lipgloss.NewStyle().Foreground(theme.CopperLight).Render(" ["+defaultDash(m.metrics.CircuitState)+"]")
	}

	left := sigil + "  " + greet + div + makeStatus(false)
	right := lipgloss.NewStyle().Foreground(theme.Ash).Render("Active: ") + engineLabel +
		div + lipgloss.NewStyle().Foreground(theme.Ash).Render("SQLite AES-256-GCM")

	if lipgloss.Width(left)+lipgloss.Width(right)+2 > innerW {
		left = sigil + " " + greet + div + makeStatus(true)
		right = lipgloss.NewStyle().Foreground(theme.Ash).Render("Active: ") + engineLabel +
			div + lipgloss.NewStyle().Foreground(theme.Ash).Render("AES-256-GCM")
	}

	var body string
	if lipgloss.Width(left)+lipgloss.Width(right)+2 <= innerW {
		body = joinHorizontalGap(left, right, theme.HexObsidian, innerW)
	} else {
		body = left + "\n" + right
	}
	hero := solidBox(body, theme.HexObsidian, theme.HexCopperLine, boxW, 1)
	return insetSurface(hero, theme.HexTuiBg, width, margin)
}

func outerGutter(width int) int {
	if width >= 100 {
		return 2
	}
	return 1
}

func formatTransportLabel(client *rpc.Client, maxWidth int) string {
	if client == nil {
		return "DISCONNECTED"
	}
	ep := client.Endpoint()
	var prefix, body string
	switch client.Transport() {
	case rpc.TransportUDS:
		prefix = "UDS: "
		body = strings.TrimPrefix(ep, "unix://")
	case rpc.TransportMTLS:
		prefix = "mTLS 1.3: "
		body = strings.TrimPrefix(ep, "mtls://")
	default:
		prefix = "LOCAL: "
		body = ep
	}
	budget := max(maxWidth-len(prefix), 8)
	if len(body) > budget {
		body = "…" + body[len(body)-(budget-1):]
	}
	return prefix + body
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
