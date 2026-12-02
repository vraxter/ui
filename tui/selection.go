package tui

import (
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/atotto/clipboard"
	"github.com/charmbracelet/x/ansi"

	"github.com/vraxter/ui/theme"
)

type textPos struct {
	row int // 0-based line index inside full viewport content
	col int // 0-based visual column inside viewport
}

type codeCopyTarget struct {
	row  int    // 0-based line index in viewport content
	x0   int    // inclusive 0-based visual column of [COPY] pill
	x1   int    // inclusive 0-based visual column of [COPY] pill
	code string // raw unhighlighted code snippet
}

// indexCodeCopyTargets locates every rendered [COPY] code-block pill in plainLines
// and pairs it deterministically with its fenced code snippet from entries.
func indexCodeCopyTargets(entries []feedEntry, plainLines []string) []codeCopyTarget {
	var rawCodes []string
	for _, e := range entries {
		if e.Kind != entrySupervisor && e.Kind != entrySpecialist {
			continue
		}
		for _, seg := range splitFencedMarkdown(e.Body) {
			if seg.isCode {
				rawCodes = append(rawCodes, strings.TrimRight(seg.body, "\n"))
			}
		}
	}
	if len(rawCodes) == 0 {
		return nil
	}
	var targets []codeCopyTarget
	codeIdx := 0
	for row := 1; row < len(plainLines) && codeIdx < len(rawCodes); row++ {
		line := plainLines[row]
		if !strings.Contains(line, "[COPY]") {
			continue
		}
		if !strings.Contains(plainLines[row-1], "────────────") {
			continue
		}
		if !strings.Contains(line, " line") {
			continue
		}
		idx := strings.LastIndex(line, "[COPY]")
		if idx < 0 {
			continue
		}
		colStart := ansi.StringWidth(line[:idx])
		targets = append(targets, codeCopyTarget{
			row:  row,
			x0:   max(colStart-1, 0),
			x1:   colStart + len("[COPY]"),
			code: rawCodes[codeIdx],
		})
		codeIdx++
	}
	return targets
}

type textSelection struct {
	active   bool
	dragging bool
	anchor   textPos
	end      textPos
}

func (s textSelection) ordered() (start, finish textPos) {
	if s.anchor.row < s.end.row || (s.anchor.row == s.end.row && s.anchor.col <= s.end.col) {
		return s.anchor, s.end
	}
	return s.end, s.anchor
}

func (s textSelection) isEmpty() bool {
	return !s.active || (s.anchor.row == s.end.row && s.anchor.col == s.end.col)
}

// copyToClipboard writes text to the OS clipboard (native Win32/macOS/X11)
// and also emits an OSC 52 Bubble Tea command for remote/SSH terminals.
func copyToClipboardCmd(text string) tea.Cmd {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	return tea.Batch(
		tea.SetClipboard(text),
		func() tea.Msg {
			err := clipboard.WriteAll(text)
			return clipboardCopiedMsg{
				chars: len([]rune(text)),
				err:   err,
			}
		},
	)
}

type clipboardCopiedMsg struct {
	chars int
	err   error
}

// extractSelectedText slices plain (ANSI-stripped) text from the rendered viewport lines.
func extractSelectedText(plainLines []string, sel textSelection) string {
	if sel.isEmpty() || len(plainLines) == 0 {
		return ""
	}
	start, finish := sel.ordered()
	if start.row < 0 {
		start.row = 0
	}
	if finish.row >= len(plainLines) {
		finish.row = len(plainLines) - 1
	}
	if start.row > finish.row {
		return ""
	}
	var out []string
	for r := start.row; r <= finish.row; r++ {
		runes := []rune(plainLines[r])
		c0, c1 := 0, len(runes)
		if r == start.row {
			c0 = clampInt(start.col, 0, len(runes))
		}
		if r == finish.row {
			c1 = clampInt(finish.col+1, 0, len(runes))
		}
		if c0 > c1 {
			c0, c1 = c1, c0
		}
		segment := strings.TrimRight(string(runes[c0:c1]), " ")
		out = append(out, segment)
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}

// applySelectionHighlight highlights the active mouse drag range over the visible
// viewport slice so operators see immediate visual feedback while selecting text.
func applySelectionHighlight(visibleView string, yOffset int, sel textSelection, width int) string {
	if sel.isEmpty() {
		return visibleView
	}
	start, finish := sel.ordered()
	lines := strings.Split(visibleView, "\n")
	hlBg := bgSeq(theme.HexCopperDeep)
	hlFg := fgSeq(theme.HexIvory)
	normBg := bgSeq(theme.HexTuiBg)
	normFg := fgSeq(theme.HexStone)

	for i, rawLine := range lines {
		absRow := yOffset + i
		if absRow < start.row || absRow > finish.row {
			continue
		}
		plain := []rune(ansi.Strip(rawLine))
		if len(plain) == 0 {
			continue
		}
		c0, c1 := 0, len(plain)
		if absRow == start.row {
			c0 = clampInt(start.col, 0, len(plain))
		}
		if absRow == finish.row {
			c1 = clampInt(finish.col+1, 0, len(plain))
		}
		if c0 >= c1 {
			continue
		}
		before := string(plain[:c0])
		mid := string(plain[c0:c1])
		after := string(plain[c1:])
		rebuilt := normBg + normFg + before + hlBg + hlFg + mid + "\x1b[0m" + normBg + normFg + after
		lines[i] = paintSurface(rebuilt, theme.HexTuiBg, width)
	}
	return strings.Join(lines, "\n")
}

func (m *Model) latestAssistantText(codeOnly bool) string {
	for i := len(m.entries) - 1; i >= 0; i-- {
		e := m.entries[i]
		if e.Kind != entrySupervisor && e.Kind != entrySpecialist {
			continue
		}
		if !codeOnly {
			return strings.TrimSpace(e.Body)
		}
		for _, seg := range splitFencedMarkdown(e.Body) {
			if seg.isCode && strings.TrimSpace(seg.body) != "" {
				return strings.TrimSpace(seg.body)
			}
		}
	}
	return ""
}

func (m *Model) setCopyToast(msg string) {
	m.copyToast = msg
	m.copyToastUntil = time.Now().Add(3 * time.Second)
}

func (m Model) activeCopyToast() string {
	if m.copyToast != "" && time.Now().Before(m.copyToastUntil) {
		return m.copyToast
	}
	return ""
}

func (m *Model) handleClipboardCopied(msg clipboardCopiedMsg) {
	if msg.err != nil {
		m.setCopyToast(fmt.Sprintf("OSC52 copied %d chars", msg.chars))
		return
	}
	m.setCopyToast(fmt.Sprintf("Copied %d chars to clipboard", msg.chars))
}

func (m Model) handleMouseMotion(msg tea.MouseMotionMsg) (tea.Model, tea.Cmd) {
	if m.inputSel.dragging {
		idx := m.inputClickIndex(msg.Mouse().X, msg.Mouse().Y)
		m.inputSel.end = idx
		setComposerCaret(&m.composer, idx)
		return m, nil
	}
	if !m.sel.dragging {
		return m, nil
	}
	mouse := msg.Mouse()
	margin := outerGutter(max(m.width, 48))
	vpTop := m.workspaceOriginY()
	relY := clampInt(mouse.Y-vpTop, 0, max(m.viewport.Height()-1, 0))
	relX := clampInt(mouse.X-margin, 0, max(m.viewport.Width()-1, 0))
	m.sel.end = textPos{
		row: m.viewport.YOffset() + relY,
		col: relX,
	}
	return m, nil
}

func (m Model) handleMouseRelease(msg tea.MouseReleaseMsg) (tea.Model, tea.Cmd) {
	if m.inputSel.dragging {
		m.inputSel.dragging = false
		if m.inputSel.isEmpty() {
			m.inputSel = inputSelection{}
		}
		return m, nil
	}
	if !m.sel.dragging {
		return m, nil
	}
	m.sel.dragging = false
	selected := extractSelectedText(m.vpPlainLines, m.sel)
	if selected == "" {
		m.sel = textSelection{}
		return m, nil
	}
	return m, copyToClipboardCmd(selected)
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
