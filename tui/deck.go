package tui

import (
	"fmt"
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/vraxter/ui/theme"
)

// renderCommandDeck composes the Autocomplete Overlay (when active),
// minimal Command Rail (no top divider), compact framed Input Shelf / Outline
// Decision Bridge, and 2-column split Footer.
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

// renderAutocompleteOverlay renders the borderless elevated /command & @specialist picker.
func (m Model) renderAutocompleteOverlay(width int) string {
	margin := outerGutter(width)
	boxW := max(width-(2*margin), 48)
	innerW := max(boxW-4, 36)
	hdr := lipgloss.NewStyle().Foreground(theme.CopperLight).Bold(true).Render("AUTOCOMPLETE OVERLAY")
	hint := lipgloss.NewStyle().Foreground(theme.Ash).Render("UP/DOWN · TAB/ENTER · ESC")
	rows := []string{"  " + joinHorizontalGap(hdr, hint, theme.HexTitaniumDark, innerW)}

	maxShow := min(len(m.acItems), 6)
	for i := 0; i < maxShow; i++ {
		item := m.acItems[i]
		selected := i == m.acIndex
		rowBg := theme.HexTitaniumDark
		badge := lipgloss.NewStyle().Foreground(theme.Slate).Render("STANDBY")
		cmdFg := theme.HexCopperLight
		if selected {
			rowBg = theme.HexAutocompleteSelBg
			badge = pill("[SELECTED ENTER]", theme.HexVoid, theme.HexCopper, true)
			cmdFg = theme.HexCopperSpecular
		}
		left := lipgloss.NewStyle().Foreground(lipgloss.Color(cmdFg)).Bold(true).Width(18).Render(item.Token) +
			lipgloss.NewStyle().Foreground(theme.Stone).Render(item.Description)
		rows = append(rows, "  "+joinHorizontalGap(left, badge, rowBg, innerW))
	}
	panel := paintSurface(strings.Join(rows, "\n"), theme.HexTitaniumDark, boxW)
	return insetSurface(panel, theme.HexTuiBg, width, margin)
}

// renderTopRail renders essential muted shortcuts, centered live status/spinner
// (or copy toast), and right FOCUS pill with zero top divider line.
func (m Model) renderTopRail(width int) string {
	margin := outerGutter(width)
	innerW := max(width-(2*margin), 44)

	var shortcuts string
	if m.activeHITL != nil {
		shortcuts = lipgloss.NewStyle().Foreground(theme.CopperLight).Render("LEFT/RIGHT NAVIGATE · ENTER CONFIRM · ESC REJECT")
	} else {
		shortcuts = lipgloss.NewStyle().Foreground(theme.Ash).Render("^B INSPECTOR · ^H HERO · ^Y COPY · ^C QUIT")
	}

	var center string
	switch {
	case m.activeCopyToast() != "":
		center = lipgloss.NewStyle().Foreground(theme.LedEmerald).Bold(true).Render("● ") +
			lipgloss.NewStyle().Foreground(theme.Stone).Render(m.activeCopyToast())
	case m.activeHITL != nil:
		center = pill("AWAITING APPROVAL", theme.HexVoid, theme.HexLedAmber, true)
	case m.streaming:
		n := max(m.metrics.ActiveRunners, 1)
		center = m.spinner.View() + " " +
			lipgloss.NewStyle().Foreground(theme.CopperSpecular).Bold(true).Render(fmt.Sprintf("%d RUNNING", n))
	case m.nativeSelect:
		center = pill("NATIVE SELECT [F2]", theme.HexVoid, theme.HexSapphireBright, true)
	default:
		center = lipgloss.NewStyle().Foreground(theme.LedEmerald).Render("●") + " " +
			lipgloss.NewStyle().Foreground(theme.Ash).Render("IDLE · READY")
	}

	focusText := fmt.Sprintf("FOCUS: %s", string(m.focus))
	right := pill(focusText, theme.HexStone, theme.HexFocusPillBg, false)

	lw := lipgloss.Width(shortcuts)
	cw := lipgloss.Width(center)
	rw := lipgloss.Width(right)
	rem := innerW - lw - cw - rw
	var bar string
	if rem < 2 {
		bar = joinHorizontalGap(shortcuts, center+"  "+right, theme.HexTuiBg, innerW)
	} else {
		leftGap := rem / 2
		rightGap := rem - leftGap
		bar = paintSurface(shortcuts+strings.Repeat(" ", leftGap)+center+strings.Repeat(" ", rightGap)+right, theme.HexTuiBg, innerW)
	}
	return insetSurface(bar, theme.HexTuiBg, width, margin)
}

// renderInputShelf switches deterministically between compact framed composer,
// Eclipse Singularity streaming lock banner, and the Outline Decision Bridge.
func (m Model) renderInputShelf(width int) string {
	margin := outerGutter(width)
	boxW := max(width-(2*margin), 48)
	if m.activeHITL != nil {
		return insetSurface(m.renderDecisionBridge(boxW), theme.HexTuiBg, width, margin)
	}
	if m.streaming {
		innerW := max(boxW-6, 32)
		left := m.spinner.View() + "  " +
			lipgloss.NewStyle().Foreground(theme.Stone).Render(defaultDash(m.streamStage))
		badge := pill("INPUT LOCKED · STREAMING", theme.HexAsh, theme.HexInactiveBadgeBg, false)
		row := joinHorizontalGap(left, badge, theme.HexInputBg, innerW)
		return insetSurface(solidBox(row, theme.HexInputBg, theme.HexCopperLine, boxW, 2), theme.HexTuiBg, width, margin)
	}

	borderHex := theme.HexTitaniumMid
	if m.focus == focusComposer {
		borderHex = theme.HexCopperLine
	}
	box := solidBox(renderComposerWithSelection(m.composer, m.inputSel), theme.HexInputBg, borderHex, boxW, 2)
	return insetSurface(box, theme.HexTuiBg, width, margin)
}

// renderDecisionBridge renders the minimal outline HITL/PlanGate approval shelf.
func (m Model) renderDecisionBridge(boxW int) string {
	innerW := max(boxW-6, 40)
	acceptBtn := outlineDecisionButton("[+] ACCEPT [ENTER]", m.decisionIdx == decisionAccept, theme.HexLedEmerald)
	rejectBtn := outlineDecisionButton("[x] DENY [ESC]", m.decisionIdx == decisionReject, theme.HexLedCrimson)
	amendBtn := outlineDecisionButton("[~] AMEND", m.decisionIdx == decisionAmend, theme.HexCopperLight)

	row := strings.Join([]string{acceptBtn, "  ", rejectBtn, "  ", amendBtn}, "")
	hint := lipgloss.NewStyle().Foreground(theme.Ash).Render(shortID(m.activeHITL.Identifier, "pending"))
	top := joinHorizontalGap(row, hint, theme.HexApprovalShelfBg, innerW)

	lines := []string{top}
	if m.amending {
		prompt := lipgloss.NewStyle().Foreground(theme.CopperLight).Bold(true).Render("> FEEDBACK: ")
		val := lipgloss.NewStyle().Foreground(theme.Ivory).Render(m.amendInput)
		lines = append(lines, "", prompt+val)
	}
	return solidBox(strings.Join(lines, "\n"), theme.HexApprovalShelfBg, theme.HexCopperLine, boxW, 2)
}

func outlineDecisionButton(label string, active bool, activeFg string) string {
	if active {
		return lipgloss.NewStyle().
			Foreground(lipgloss.Color(activeFg)).
			Background(theme.ApprovalShelfBg).
			Bold(true).
			Render("│ " + label + " │")
	}
	return lipgloss.NewStyle().
		Foreground(theme.Stone).
		Background(theme.ApprovalShelfBg).
		Render("  " + label + "  ")
}

// renderBottomRail renders the 2-column split footer (copyright left, license right, no divider).
func (m Model) renderBottomRail(width int) string {
	margin := outerGutter(width)
	innerW := max(width-(2*margin), 44)
	copyText := lipgloss.NewStyle().Foreground(theme.Ash).Render("© 2026 Vraxter · Sovereign Execution-Trust Kernel")
	licText := lipgloss.NewStyle().Foreground(theme.LedEmerald).Render("●") + " " +
		lipgloss.NewStyle().Foreground(theme.Ash).Render(defaultDash(m.metrics.LicenseStatus))
	bar := joinHorizontalGap(copyText, licText, theme.HexTuiBg, innerW)
	return insetSurface(bar, theme.HexTuiBg, width, margin)
}
