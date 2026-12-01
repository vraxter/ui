package tui

import (
	"fmt"
	"math"
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/vraxter/ui/theme"
)

func (m Model) showHero() bool {
	return m.heroVisible && m.height >= 20
}

func (m Model) renderWorkspace(totalWidth int) string {
	leftW, rightW := m.paneWidths(totalWidth)
	vpBody := paintSurface(m.viewport.View(), theme.HexTuiBg, max(leftW-1, 10))
	sb := renderScrollbar(m.viewport.Height(), m.viewport.ScrollPercent(), m.viewport.TotalLineCount(), m.viewport.Height())
	transcript := lipgloss.JoinHorizontal(lipgloss.Top, vpBody, sb)
	statusLine := m.renderViewportStatusLine(leftW)
	leftPane := transcript + "\n" + statusLine

	if !m.inspectorOpen || rightW <= 0 {
		return leftPane
	}
	insp := m.renderInspector(rightW, m.viewport.Height()+1)
	return lipgloss.JoinHorizontal(lipgloss.Top, leftPane, " ", insp)
}

func (m Model) paneWidths(totalWidth int) (leftW, rightW int) {
	if !m.inspectorOpen || totalWidth < 80 {
		return totalWidth, 0
	}
	rightW = max(totalWidth*35/100, 28)
	leftW = max(totalWidth-rightW-1, 36)
	return leftW, rightW
}

func (m *Model) syncLayout() {
	w := max(m.width, 48)
	h := max(m.height, 16)
	leftW, _ := m.paneWidths(w)

	composerW := max(w-6, 20)
	m.composer.SetWidth(composerW)
	lines := min(max(m.composer.LineCount(), minComposerLines), maxComposerLines)
	if dyn := m.composer.Height(); dyn > lines && dyn <= maxComposerLines {
		lines = dyn
	}
	m.composer.SetHeight(lines)

	chromeH := 2 + 1 // topBar + telemetryRibbon + viewportStatusLine
	if m.showHero() {
		chromeH += lipgloss.Height(m.renderHeroCard(w))
	}
	chromeH += lipgloss.Height(m.renderCommandDeck(w))

	vpH := max(h-chromeH, 4)
	m.viewport.SetWidth(max(leftW-1, 20))
	m.viewport.SetHeight(vpH)
}

func (m *Model) rebuildViewport(snapBottom bool) {
	w := max(m.viewport.Width(), 24)
	if len(m.entries) == 0 {
		m.viewport.SetContent(m.renderEmptyDashboard(w))
		return
	}
	blocks := make([]string, 0, len(m.entries))
	for _, e := range m.entries {
		blocks = append(blocks, renderFeedEntry(e, w))
	}
	m.viewport.SetContent(strings.Join(blocks, "\n\n"))
	if snapBottom {
		m.viewport.GotoBottom()
		m.scrollPos = float64(m.viewport.YOffset())
		m.scrollTarget = m.scrollPos
		m.scrollVel = 0
	}
}

// renderEmptyDashboard renders the structured 2-column Telemetry & Quick Launch
// workstation card when the transcript feed is empty.
func (m Model) renderEmptyDashboard(width int) string {
	boxW := min(max(width-2, 48), 116)
	innerW := max(boxW-8, 38)
	col1W := max(innerW*48/100, 20)
	col2W := max(innerW-col1W-3, 20)

	hdr := lipgloss.NewStyle().Foreground(theme.CopperSpecular).Bold(true).
		Render("// WORKSTATION TELEMETRY & QUICK LAUNCH")
	lbl := lipgloss.NewStyle().Foreground(theme.Ash)
	val := lipgloss.NewStyle().Foreground(theme.Ivory).Bold(true)
	sap := lipgloss.NewStyle().Foreground(theme.SapphireBright).Bold(true)
	em := lipgloss.NewStyle().Foreground(theme.LedEmerald).Bold(true)
	cmd := lipgloss.NewStyle().Foreground(theme.CopperLight).Bold(true)
	desc := lipgloss.NewStyle().Foreground(theme.Stone)

	isoLabel, isoFg, _ := isolationBadge(m.metrics.IsolationMode)
	isoVal := lipgloss.NewStyle().Foreground(lipgloss.Color(isoFg)).Bold(true).Render(isoLabel)

	col1 := lipgloss.NewStyle().Width(col1W).Render(strings.Join([]string{
		lipgloss.NewStyle().Foreground(theme.Copper).Bold(true).Render("KERNEL STATE"),
		lbl.Render("Transport:  ") + sap.Render(formatTransportLabel(m.client)),
		lbl.Render("Isolation:  ") + isoVal,
		lbl.Render("Vault:      ") + val.Render("SQLite WAL + AES-256-GCM"),
		lbl.Render("Forensics:  ") + em.Render("Ed25519 + RFC 8785") + lbl.Render(fmt.Sprintf(" (#%d)", m.metrics.LedgerSeq)),
	}, "\n"))

	div := lipgloss.NewStyle().Foreground(theme.CopperLine).
		Render(strings.TrimSuffix(strings.Repeat("│\n", 5), "\n"))

	col2 := lipgloss.NewStyle().Width(col2W).Render(strings.Join([]string{
		lipgloss.NewStyle().Foreground(theme.Copper).Bold(true).Render("OPERATIVE COMMANDS"),
		cmd.Render("/plan <objetivo>") + desc.Render("  Estrategia .VRX multi-fase"),
		cmd.Render("/audit") + desc.Render("            Verificacion criptografica del ledger"),
		cmd.Render("/topo") + desc.Render("             Inspector de topologia y blast radius"),
		cmd.Render("Ctrl+B") + desc.Render("            Alternar panel tactico lateral"),
	}, "\n"))

	cols := lipgloss.JoinHorizontal(lipgloss.Top, col1, " ", div, " ", col2)
	accented := leftAccent(hdr+"\n\n"+cols, theme.HexObsidian, theme.HexCopper, max(boxW-4, 42))
	return "\n " + strings.ReplaceAll(solidBox(accented, theme.HexObsidian, theme.HexTitaniumLight, boxW, 1), "\n", "\n ")
}

func (m *Model) appendEntry(e feedEntry) {
	m.entries = append(m.entries, e)
	m.rebuildViewport(true)
}

func (m *Model) stepSprings() {
	if math.Abs(m.scrollPos-m.scrollTarget) > 0.05 || math.Abs(m.scrollVel) > 0.05 {
		m.scrollPos, m.scrollVel = m.scrollSpring.Update(m.scrollPos, m.scrollVel, m.scrollTarget)
		m.viewport.SetYOffset(int(math.Round(m.scrollPos)))
	}
	if math.Abs(m.tokenRatioPos-m.tokenRatioTgt) > 0.002 || math.Abs(m.tokenRatioVel) > 0.002 {
		m.tokenRatioPos, m.tokenRatioVel = m.tokenSpring.Update(m.tokenRatioPos, m.tokenRatioVel, m.tokenRatioTgt)
	}
}

func (m *Model) updateTokenTarget() {
	maxTok := m.metrics.TokensMax
	if maxTok <= 0 {
		maxTok = 32000
	}
	ratio := float64(m.metrics.TokensUsed) / float64(maxTok)
	m.tokenRatioTgt = math.Max(0, math.Min(1, ratio))
}
