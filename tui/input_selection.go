package tui

import (
	"strings"

	"charm.land/bubbles/v2/textarea"
	tea "charm.land/bubbletea/v2"
	"github.com/atotto/clipboard"

	"github.com/vraxter/ui/theme"
)

type inputSelection struct {
	active   bool
	dragging bool
	anchor   int // 0-based rune offset in composer.Value()
	end      int // 0-based rune offset in composer.Value()
}

func (s inputSelection) ordered() (int, int) {
	if s.anchor <= s.end {
		return s.anchor, s.end
	}
	return s.end, s.anchor
}

func (s inputSelection) isEmpty() bool {
	return !s.active || s.anchor == s.end
}

func (s inputSelection) selectedText(val string) string {
	if s.isEmpty() {
		return ""
	}
	runes := []rune(val)
	a, b := s.ordered()
	a = clampInt(a, 0, len(runes))
	b = clampInt(b, 0, len(runes))
	return string(runes[a:b])
}

func composerCaretIndex(ta textarea.Model) int {
	lines := strings.Split(ta.Value(), "\n")
	row := clampInt(ta.Line(), 0, max(len(lines)-1, 0))
	idx := 0
	for i := 0; i < row; i++ {
		idx += len([]rune(lines[i])) + 1 // +1 for '\n'
	}
	col := clampInt(ta.Column(), 0, len([]rune(lines[row])))
	return idx + col
}

func setComposerCaret(ta *textarea.Model, targetIdx int) {
	runes := []rune(ta.Value())
	targetIdx = clampInt(targetIdx, 0, len(runes))
	prefix := string(runes[:targetIdx])
	targetRow := strings.Count(prefix, "\n")
	lastNL := strings.LastIndex(prefix, "\n")
	targetCol := len([]rune(prefix[lastNL+1:]))

	ta.MoveToBegin()
	for i := 0; i < targetRow; i++ {
		ta.CursorDown()
	}
	ta.SetCursorColumn(targetCol)
}

func (m *Model) replaceComposerSelection(replacement string) {
	val := m.composer.Value()
	runes := []rune(val)
	a, b := m.inputSel.ordered()
	a = clampInt(a, 0, len(runes))
	b = clampInt(b, 0, len(runes))
	rep := []rune(replacement)
	next := make([]rune, 0, len(runes)-(b-a)+len(rep))
	next = append(next, runes[:a]...)
	next = append(next, rep...)
	next = append(next, runes[b:]...)

	m.composer.SetValue(string(next))
	setComposerCaret(&m.composer, a+len(rep))
	m.inputSel = inputSelection{}
	m.acItems = filterAutocomplete(m.composer.Value())
	m.syncLayout()
}

// handleInputSelectionKey supports Ctrl+A, Shift+Arrow/Home/End, Ctrl+C/X/V,
// and selection-aware delete/typing inside the composer.
func (m *Model) handleInputSelectionKey(msg tea.KeyPressMsg) (handled bool, cmd tea.Cmd) {
	k := msg.String()
	val := m.composer.Value()
	nRunes := len([]rune(val))

	switch k {
	case "ctrl+a":
		if nRunes > 0 {
			m.inputSel = inputSelection{active: true, anchor: 0, end: nRunes}
			setComposerCaret(&m.composer, nRunes)
		}
		return true, nil

	case "shift+left", "shift+right", "shift+home", "shift+end":
		cur := composerCaretIndex(m.composer)
		if !m.inputSel.active {
			m.inputSel = inputSelection{active: true, anchor: cur, end: cur}
		}
		next := cur
		switch k {
		case "shift+left":
			next = max(cur-1, 0)
		case "shift+right":
			next = min(cur+1, nRunes)
		case "shift+home":
			next = 0
		case "shift+end":
			next = nRunes
		}
		m.inputSel.end = next
		setComposerCaret(&m.composer, next)
		return true, nil

	case "ctrl+x":
		if !m.inputSel.isEmpty() {
			txt := m.inputSel.selectedText(val)
			m.replaceComposerSelection("")
			return true, copyToClipboardCmd(txt)
		}
		return false, nil

	case "ctrl+v":
		pasted, err := clipboard.ReadAll()
		if err != nil || pasted == "" {
			return true, nil
		}
		pasted = strings.ReplaceAll(pasted, "\r\n", "\n")
		if !m.inputSel.isEmpty() {
			m.replaceComposerSelection(pasted)
		} else {
			m.composer.InsertString(pasted)
			m.acItems = filterAutocomplete(m.composer.Value())
			m.syncLayout()
		}
		return true, nil
	}

	if m.inputSel.isEmpty() {
		return false, nil
	}

	switch k {
	case "backspace", "delete":
		m.replaceComposerSelection("")
		return true, nil
	case "esc":
		m.inputSel = inputSelection{}
		return true, nil
	case "left", "right", "home", "end", "up", "down":
		a, b := m.inputSel.ordered()
		m.inputSel = inputSelection{}
		if k == "left" {
			setComposerCaret(&m.composer, a)
		} else if k == "right" {
			setComposerCaret(&m.composer, b)
		}
		return true, nil
	default:
		if txt := msg.Key().Text; txt != "" {
			m.replaceComposerSelection(txt)
			return true, nil
		}
	}
	return false, nil
}

// renderComposerWithSelection overlays a CopperDeep selection highlight across
// the selected rune span inside the composer so input selection is unmistakably visible.
func renderComposerWithSelection(ta textarea.Model, sel inputSelection) string {
	if sel.isEmpty() || ta.Value() == "" {
		return ta.View()
	}
	a, b := sel.ordered()
	lines := strings.Split(ta.Value(), "\n")
	promptFg := fgSeq(theme.HexCopperSpecular)
	textFg := fgSeq(theme.HexIvory)
	bg := bgSeq(theme.HexInputBg)
	hlBg := bgSeq(theme.HexCopperDeep)

	var out []string
	offset := 0
	for li, line := range lines {
		prompt := "  "
		if li == 0 {
			prompt = "\x1b[1m" + promptFg + "> \x1b[22m"
		}
		runes := []rune(line)
		lineStart := offset
		lineEnd := offset + len(runes)
		offset = lineEnd + 1

		s0 := clampInt(a-lineStart, 0, len(runes))
		s1 := clampInt(b-lineStart, 0, len(runes))
		if s0 >= s1 {
			out = append(out, bg+prompt+bg+textFg+line)
		} else {
			pre := string(runes[:s0])
			mid := string(runes[s0:s1])
			post := string(runes[s1:])
			out = append(out, bg+prompt+bg+textFg+pre+hlBg+textFg+mid+"\x1b[0m"+bg+textFg+post)
		}
	}
	return strings.Join(out, "\n")
}

// inputClickIndex maps a terminal (mouseX, mouseY) click inside the Input Shelf
// to a flat rune index in composer.Value().
func (m Model) inputClickIndex(mouseX, mouseY int) int {
	val := m.composer.Value()
	if val == "" {
		return 0
	}
	margin := outerGutter(max(m.width, 48))
	// Input line 0 text begins after: outer margin + border '│'(1) + padH(2) + prompt "> "(2)
	textCol := max(mouseX-(margin+5), 0)
	lines := strings.Split(val, "\n")
	inputTopY := m.height - lipglossHeightSafe(m.renderBottomRail(max(m.width, 48))) - m.composer.Height() - 2
	row := clampInt(mouseY-(inputTopY+1), 0, len(lines)-1)
	idx := 0
	for i := 0; i < row; i++ {
		idx += len([]rune(lines[i])) + 1
	}
	return idx + clampInt(textCol, 0, len([]rune(lines[row])))
}

func lipglossHeightSafe(s string) int {
	if s == "" {
		return 0
	}
	return strings.Count(s, "\n") + 1
}
