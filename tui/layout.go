package tui

import (
	"fmt"
	"math"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/ui/theme"
)

func (m Model) showHero() bool {
	return m.heroVisible && m.height >= 20
}

func (m Model) workspaceOriginY() int {
	y := 2
	if m.showHero() {
		y += lipgloss.Height(m.renderHeroCard(max(m.width, 48)))
	}
	return y
}

// inspectorBounds returns the exact 0-based screen rect (x, y, w, h) of the Inspector panel.
func (m Model) inspectorBounds() (inspX, inspY, inspW, inspH int) {
	w := max(m.width, 48)
	margin := outerGutter(w)
	innerTotal := max(w-(2*margin), 44)
	leftW, rightW := m.paneWidths(innerTotal)
	if !m.inspectorOpen || rightW <= 0 {
		return 0, 0, 0, 0
	}
	return margin + leftW + 1, m.workspaceOriginY(), rightW, m.viewport.Height()
}

func (m Model) renderWorkspace(totalWidth int) string {
	margin := outerGutter(totalWidth)
	innerTotal := max(totalWidth-(2*margin), 44)
	leftW, rightW := m.paneWidths(innerTotal)

	vpW := max(leftW, 10)
	rawVP := m.viewport.View()
	if !m.sel.isEmpty() {
		rawVP = applySelectionHighlight(rawVP, m.viewport.YOffset(), m.sel, vpW)
	}
	leftPane := paintSurface(rawVP, theme.HexTuiBg, vpW)

	var combined string
	if !m.inspectorOpen || rightW <= 0 {
		combined = leftPane
	} else {
		insp := m.renderInspector(rightW, m.viewport.Height())
		combined = lipgloss.JoinHorizontal(lipgloss.Top, leftPane, " ", insp)
	}
	return insetSurface(combined, theme.HexTuiBg, totalWidth, margin)
}

func (m Model) paneWidths(totalWidth int) (leftW, rightW int) {
	if !m.inspectorOpen || totalWidth < 80 {
		return totalWidth, 0
	}
	rightW = min(max(totalWidth*35/100, 28), 44)
	leftW = max(totalWidth-rightW-1, 36)
	return leftW, rightW
}

func (m *Model) syncLayout() {
	w := max(m.width, 48)
	h := max(m.height, 16)
	margin := outerGutter(w)
	innerTotal := max(w-(2*margin), 44)
	leftW, _ := m.paneWidths(innerTotal)

	composerW := max(innerTotal-8, 20)
	m.composer.SetWidth(composerW)
	lines := min(max(m.composer.LineCount(), minComposerLines), maxComposerLines)
	if dyn := m.composer.Height(); dyn > lines && dyn <= maxComposerLines {
		lines = dyn
	}
	m.composer.SetHeight(lines)

	chromeH := 2 // topBar + telemetryRibbon (statusLineMode: hidden)
	if m.showHero() {
		chromeH += lipgloss.Height(m.renderHeroCard(w))
	}
	chromeH += lipgloss.Height(m.renderCommandDeck(w))

	vpH := max(h-chromeH, 4)
	m.viewport.SetWidth(max(leftW, 20))
	m.viewport.SetHeight(vpH)
}

func (m *Model) rebuildViewport(snapBottom bool) {
	w := max(m.viewport.Width(), 24)
	var content string
	if len(m.entries) == 0 {
		content = m.renderEmptyDashboard(w)
	} else {
		blocks := make([]string, 0, len(m.entries))
		for _, e := range m.entries {
			blocks = append(blocks, renderFeedEntry(e, w))
		}
		content = "\n" + strings.Join(blocks, "\n\n")
	}
	m.viewport.SetContent(content)
	m.vpPlainLines = strings.Split(ansi.Strip(content), "\n")
	m.codeCopyTargets = indexCodeCopyTargets(m.entries, m.vpPlainLines)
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
	innerW := max(width-5, 38)
	col1W := min(max(innerW*48/100, 22), 54)
	col2W := min(max(innerW-col1W-5, 22), 54)

	hdr := lipgloss.NewStyle().Foreground(theme.Copper).Bold(true).Render(brandMicroMark+" ") +
		lipgloss.NewStyle().Foreground(theme.CopperLight).Bold(true).Render("WORKSTATION TELEMETRY & QUICK LAUNCH")
	lbl := lipgloss.NewStyle().Foreground(theme.Ash)
	val := lipgloss.NewStyle().Foreground(theme.Ivory)
	em := lipgloss.NewStyle().Foreground(theme.LedEmerald)
	cmd := lipgloss.NewStyle().Foreground(theme.Stone).Bold(true)
	desc := lipgloss.NewStyle().Foreground(theme.Ash)

	isoLabel, isoFg, _ := isolationBadge(m.metrics.IsolationMode)
	isoVal := lipgloss.NewStyle().Foreground(lipgloss.Color(isoFg)).Render(isoLabel)

	col1 := lipgloss.NewStyle().Width(col1W).Render(strings.Join([]string{
		lipgloss.NewStyle().Foreground(theme.Copper).Bold(true).Render("KERNEL STATE"),
		lbl.Render("Transport:  ") + val.Render(formatTransportLabel(m.client, max(col1W-12, 16))),
		lbl.Render("Isolation:  ") + isoVal,
		lbl.Render("Vault:      ") + val.Render("SQLite WAL + AES-256-GCM"),
		lbl.Render("Forensics:  ") + em.Render("Ed25519 + RFC 8785") + lbl.Render(fmt.Sprintf(" (#%d)", m.metrics.LedgerSeq)),
	}, "\n"))

	div := lipgloss.NewStyle().Foreground(theme.CopperLine).
		Render(strings.TrimSuffix(strings.Repeat("│\n", 5), "\n"))

	col2 := lipgloss.NewStyle().Width(col2W).Render(strings.Join([]string{
		lipgloss.NewStyle().Foreground(theme.Copper).Bold(true).Render("OPERATIVE COMMANDS"),
		cmd.Render("/plan <task>") + desc.Render("   Signed Execution Plan (PlanGate)"),
		cmd.Render("/audit") + desc.Render("         Verify Ed25519 dual-sink ledger"),
		cmd.Render("/topo [node]") + desc.Render("   Topology & blast-radius graph"),
		cmd.Render("Ctrl+B") + desc.Render("         Toggle elevated side inspector"),
	}, "\n"))

	cols := lipgloss.JoinHorizontal(lipgloss.Top, col1, "  ", div, "  ", col2)
	return "\n" + thinLeftGuide("\n"+hdr+"\n\n"+cols+"\n", theme.HexTuiBg, theme.HexCopperLine, width)
}

func (m *Model) appendEntry(e feedEntry) {
	m.entries = append(m.entries, e)
	m.rebuildViewport(true)
}

func (m *Model) upsertStrategyEntry(p *vraxterv1.ExecutionPlan) {
	if p == nil {
		return
	}
	for i := len(m.entries) - 1; i >= 0; i-- {
		if m.entries[i].Kind == entryStrategy && m.entries[i].Plan != nil {
			if (p.GetPlanId() != "" && m.entries[i].Plan.GetPlanId() == p.GetPlanId()) ||
				(p.GetPlanHash() != "" && m.entries[i].Plan.GetPlanHash() == p.GetPlanHash()) {
				m.entries[i].Plan = p
				m.rebuildViewport(true)
				return
			}
		}
	}
	m.appendEntry(feedEntry{Kind: entryStrategy, Timestamp: time.Now(), Plan: p})
}

func (m *Model) markInFlightStrategyFailed() {
	for i := len(m.entries) - 1; i >= 0; i-- {
		if m.entries[i].Kind == entryStrategy && m.entries[i].Plan != nil {
			st := strings.ToLower(strings.TrimSpace(m.entries[i].Plan.GetStatus()))
			if st == "" || st == "pending" || st == "pending_confirmation" || st == "approved" || st == "executing" {
				m.entries[i].Plan.Status = "failed"
				m.rebuildViewport(true)
			}
			return
		}
	}
}

func (m *Model) stepSprings() {
	m.scrollPos, m.scrollVel = m.scrollSpring.Update(m.scrollPos, m.scrollVel, m.scrollTarget)
	targetOff := int(math.Round(m.scrollPos))
	if targetOff < 0 {
		targetOff = 0
	}
	if m.viewport.YOffset() != targetOff {
		m.viewport.SetYOffset(targetOff)
	}
	m.tokenRatioPos, m.tokenRatioVel = m.tokenSpring.Update(m.tokenRatioPos, m.tokenRatioVel, m.tokenRatioTgt)
}

func (m *Model) updateTokenTarget() {
	if m.metrics.TokensMax > 0 {
		m.tokenRatioTgt = math.Max(0, math.Min(1, float64(m.metrics.TokensUsed)/float64(m.metrics.TokensMax)))
	} else {
		m.tokenRatioTgt = 0
	}
}

// hardwareCursor computes exact screen coordinates for Bubble Tea v2's native
// blinking Copper bar cursor, avoiding ConPTY white blocks on maximize.
func (m Model) hardwareCursor(width int, middle string) *tea.Cursor {
	margin := outerGutter(width)
	topRows := 2
	if m.showHero() {
		topRows += lipgloss.Height(m.renderHeroCard(width))
	}
	topRows += lipgloss.Height(middle)
	if len(m.acItems) > 0 && !m.streaming && m.activeHITL == nil {
		topRows += lipgloss.Height(m.renderAutocompleteOverlay(width))
	}
	topRows += lipgloss.Height(m.renderTopRail(width))

	if m.activeHITL != nil && m.amending {
		x := margin + 3 + len("> FEEDBACK: ") + lipgloss.Width(m.amendInput)
		y := topRows + 3
		c := tea.NewCursor(x, y)
		c.Shape = tea.CursorBar
		c.Color = theme.Copper
		c.Blink = true
		return c
	}
	if m.streaming || m.activeHITL != nil || m.focus != focusComposer {
		return nil
	}
	c := m.composer.Cursor()
	if c == nil {
		return nil
	}
	c.X += margin + 3
	c.Y += topRows + 1
	c.Shape = tea.CursorBar
	c.Color = theme.Copper
	c.Blink = true
	return c
}
