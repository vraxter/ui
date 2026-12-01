package tui

import (
	"fmt"
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/vraxter/ui/theme"
)

// renderCommandDeck composes the Autocomplete Overlay (when active),
// Top Rail, Input Shelf / Locked Shelf / Decision Bridge, and Bottom Rail.
func (m Model) renderCommandDeck(width int) string {
	var sections []string
	if len(m.acItems) > 0 && !m.streaming && m.activeHITL == nil {
		sections = append(sections, m.renderAutocompleteOverlay(width))
	}
	sections = append(sections,
		m.renderTopRail(width),
		m.renderInputShelf(width),
		m.renderBottomRail(width),
	)
	return strings.Join(sections, "\n")
}

// renderAutocompleteOverlay renders the floating /command or @specialist picker above the deck.
func (m Model) renderAutocompleteOverlay(width int) string {
	innerW := max(width-6, 36)
	hdr := lipgloss.NewStyle().Foreground(theme.CopperLight).Bold(true).Render("AUTOCOMPLETE OVERLAY")
	hint := lipgloss.NewStyle().Foreground(theme.Ash).Render("UP/DOWN select · TAB/ENTER complete · ESC dismiss")
	rows := []string{joinHorizontalGap(hdr, hint, theme.HexAutocompleteBg, innerW)}

	maxShow := min(len(m.acItems), 6)
	for i := 0; i < maxShow; i++ {
		item := m.acItems[i]
		selected := i == m.acIndex
		rowBg := theme.HexAutocompleteBg
		badge := pill("STANDBY", theme.HexAsh, theme.HexInactiveBadgeBg, false)
		cmdFg := theme.HexCopperLight
		if selected {
			rowBg = theme.HexAutocompleteSelBg
			badge = pill("[SELECTED ENTER]", theme.HexCopperSpecular, theme.HexCopperDeep, true)
			cmdFg = theme.HexCopperSpecular
		}
		left := lipgloss.NewStyle().Foreground(lipgloss.Color(cmdFg)).Bold(true).Width(18).Render(item.Token) +
			lipgloss.NewStyle().Foreground(theme.Stone).Render(item.Description)
		rows = append(rows, joinHorizontalGap(left, badge, rowBg, innerW))
	}
	return solidBox(strings.Join(rows, "\n"), theme.HexAutocompleteBg, theme.HexCopperLineStrong, width, 1)
}

// renderTopRail renders the contextual shortcut strip, center execution capsule, and right FOCUS pill.
func (m Model) renderTopRail(width int) string {
	var shortcuts string
	if m.activeHITL != nil {
		shortcuts = lipgloss.NewStyle().Foreground(theme.CopperSpecular).Render(" LEFT/RIGHT NAVIGATE · ENTER CONFIRM · ESC REJECT")
	} else {
		shortcuts = lipgloss.NewStyle().Foreground(theme.Ash).Render(" ^B INSPECTOR · ^H HERO · /? HELP · Shift+ENTER NEWLINE · ^C QUIT")
	}

	var center string
	switch {
	case m.activeHITL != nil:
		center = pill("■ AWAITING APPROVAL", theme.HexLedAmber, theme.HexSurfaceWarningBg, true)
	case m.streaming:
		n := max(m.metrics.ActiveRunners, 1)
		center = pill(fmt.Sprintf("● %d RUNNING", n), theme.HexSapphireBright, theme.HexSurfaceTelemetryBg, true)
	default:
		center = pill("● IDLE · READY", theme.HexLedEmerald, theme.HexInactiveBadgeBg, false)
	}

	focusText := fmt.Sprintf("│ FOCUS: %s │", string(m.focus))
	right := pill(focusText, theme.HexCopperLight, theme.HexFocusPillBg, true) + " "

	lw := lipgloss.Width(shortcuts)
	cw := lipgloss.Width(center)
	rw := lipgloss.Width(right)
	rem := width - lw - cw - rw
	if rem < 2 {
		return joinHorizontalGap(shortcuts, center+" "+right, theme.HexCommandDeckBg, width)
	}
	leftGap := rem / 2
	rightGap := rem - leftGap
	line := shortcuts + strings.Repeat(" ", leftGap) + center + strings.Repeat(" ", rightGap) + right
	return paintSurface(line, theme.HexCommandDeckBg, width)
}

// renderInputShelf switches deterministically between active composer,
// streaming lock banner, and the HITL Decision Bridge.
func (m Model) renderInputShelf(width int) string {
	if m.activeHITL != nil {
		return m.renderDecisionBridge(width)
	}
	if m.streaming {
		inner := m.spinner.View() + "  " +
			lipgloss.NewStyle().Foreground(theme.LedAmber).Bold(true).Render("INPUT LOCKED · STREAMING") +
			lipgloss.NewStyle().Foreground(theme.Ash).Render("  ·  "+defaultDash(m.streamStage))
		return solidBox(inner, theme.HexInputBg, theme.HexCopperLine, width, 2)
	}

	borderHex := theme.HexTitaniumLight
	if m.focus == focusComposer {
		borderHex = theme.HexCopperLineStrong
	}
	return solidBox(styleVirtualCursor(m.composer.View()), theme.HexInputBg, borderHex, width, 1)
}

// styleVirtualCursor converts bubbles/v2's reverse-video virtual cursor into an
// explicit Void (#07080A) foreground on CopperSpecular (#F7D4B2) background so
// the blinking block cursor renders identically across Windows Terminal and Unix TTYs.
func styleVirtualCursor(s string) string {
	const reverseCopper = "\x1b[7;38;2;247;212;178m"
	explicit := fgSeq(theme.HexVoid) + bgSeq(theme.HexCopperSpecular)
	return strings.ReplaceAll(s, reverseCopper, explicit)
}

// renderDecisionBridge renders the interactive HITL approval shelf with
// keyboard/mouse-navigable ACCEPT, DENY, and AMEND buttons (+ feedback sub-input).
func (m Model) renderDecisionBridge(width int) string {
	innerW := max(width-6, 40)
	acceptBtn := decisionButton("✓ ACCEPT / PROCEED [ENTER]", m.decisionIdx == decisionAccept, theme.HexLedEmerald)
	rejectBtn := decisionButton("x DENY / REJECT [ESC]", m.decisionIdx == decisionReject, theme.HexLedCrimson)
	amendBtn := decisionButton("* AMEND", m.decisionIdx == decisionAmend, theme.HexCopperSpecular)

	row := strings.Join([]string{acceptBtn, "  ", rejectBtn, "  ", amendBtn}, "")
	hint := lipgloss.NewStyle().Foreground(theme.Ash).Render(shortID(m.activeHITL.Identifier, "pending"))
	top := joinHorizontalGap(row, hint, theme.HexApprovalShelfBg, innerW)

	lines := []string{top}
	if m.amending {
		prompt := lipgloss.NewStyle().Foreground(theme.CopperSpecular).Bold(true).Render("▸ FEEDBACK: ")
		cursorBlock := lipgloss.NewStyle().Foreground(theme.Void).Background(theme.CopperSpecular).Render(" ")
		val := lipgloss.NewStyle().Foreground(theme.Ivory).Render(m.amendInput) + cursorBlock
		lines = append(lines, "", prompt+val)
	}
	return solidBox(strings.Join(lines, "\n"), theme.HexApprovalShelfBg, theme.HexCopperSpecular, width, 2)
}

func decisionButton(label string, active bool, activeFg string) string {
	if active {
		return pill(label, activeFg, theme.HexAutocompleteSelBg, true)
	}
	return pill(label, theme.HexStone, theme.HexInactiveBadgeBg, false)
}

// renderBottomRail renders the copyright footer and offline license indicator.
func (m Model) renderBottomRail(width int) string {
	copyText := lipgloss.NewStyle().Foreground(theme.Ash).Render("© 2026 Vraxter · Sovereign Execution-Trust Kernel")
	licText := lipgloss.NewStyle().Foreground(theme.LedEmerald).Render("● "+defaultDash(m.metrics.LicenseStatus)) + " "

	cw := lipgloss.Width(copyText)
	lw := lipgloss.Width(licText)
	leftPad := max((width-cw)/2, 1)
	rightGap := max(width-leftPad-cw-lw, 1)
	if leftPad+cw+rightGap+lw > width {
		return joinHorizontalGap(" "+copyText, licText, theme.HexVoid, width)
	}
	line := strings.Repeat(" ", leftPad) + copyText + strings.Repeat(" ", rightGap) + licText
	return paintSurface(line, theme.HexVoid, width)
}

// renderViewportStatusLine renders the LN X/Y · SCROLL Z% strip below the transcript.
func (m Model) renderViewportStatusLine(width int) string {
	total := max(m.viewport.TotalLineCount(), 1)
	cur := min(m.viewport.YOffset()+1, total)
	pct := int(m.viewport.ScrollPercent() * 100)
	left := lipgloss.NewStyle().Foreground(theme.Ash).Render(
		fmt.Sprintf(" LN %d/%d · SCROLL %d%%", cur, total, pct),
	)
	right := lipgloss.NewStyle().Foreground(theme.Ash).Render(
		fmt.Sprintf("%d entries ", len(m.entries)),
	)
	return joinHorizontalGap(left, right, theme.HexTuiBg, width)
}
