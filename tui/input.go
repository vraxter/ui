package tui

import (
	"math"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
)

func (m Model) handleKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	k := msg.String()
	switch k {
	case "ctrl+c":
		if m.focus == focusComposer && !m.inputSel.isEmpty() {
			txt := m.inputSel.selectedText(m.composer.Value())
			return m, copyToClipboardCmd(txt)
		}
		if txt := extractSelectedText(m.vpPlainLines, m.sel); txt != "" {
			m.sel = textSelection{}
			return m, copyToClipboardCmd(txt)
		}
		m.quitting = true
		return m, tea.Quit
	case "ctrl+b":
		m.inspectorOpen = !m.inspectorOpen
		if m.inspectorOpen {
			m.focus = focusInspector
			m.composer.Blur()
		} else if m.activeHITL != nil {
			m.focus = focusDecision
			m.composer.Blur()
		} else {
			m.focus = focusComposer
			_ = m.composer.Focus()
		}
		m.syncLayout()
		m.rebuildViewport(false)
		return m, nil
	case "ctrl+h":
		m.heroUserPinned = true
		m.heroVisible = !m.heroVisible
		m.syncLayout()
		return m, nil
	case "ctrl+y":
		if txt := extractSelectedText(m.vpPlainLines, m.sel); txt != "" {
			m.sel = textSelection{}
			return m, copyToClipboardCmd(txt)
		}
		if txt := m.latestAssistantText(false); txt != "" {
			return m, copyToClipboardCmd(txt)
		}
		m.setCopyToast("Nothing to copy yet")
		return m, nil
	case "f2":
		m.nativeSelect = !m.nativeSelect
		m.sel = textSelection{}
		if m.nativeSelect {
			m.setCopyToast("Native terminal select ON (press F2 to return)")
		} else {
			m.setCopyToast("Interactive mouse + drag-copy ON")
		}
		return m, nil
	case "pgup":
		m.scrollBy(-max(m.viewport.Height()/2, 3))
		return m, nil
	case "pgdown":
		m.scrollBy(max(m.viewport.Height()/2, 3))
		return m, nil
	}

	if m.activeHITL != nil {
		return m.handleDecisionKey(msg)
	}

	if m.focus == focusInspector && m.inspectorOpen && m.composer.Value() == "" {
		switch k {
		case "1":
			m.inspectorTab = tabTopo
			return m, nil
		case "2":
			m.inspectorTab = tabRoom
			return m, nil
		case "3":
			m.inspectorTab = tabSysQuota
			return m, nil
		case "tab":
			m.inspectorTab = (m.inspectorTab + 1) % 3
			return m, nil
		case "esc":
			m.focus = focusComposer
			return m, m.composer.Focus()
		}
	}

	if m.streaming {
		return m, nil
	}
	if m.focus != focusComposer {
		m.focus = focusComposer
	}
	if !m.composer.Focused() {
		_ = m.composer.Focus()
	}
	return m.handleComposerKey(msg)
}

func (m Model) handleDecisionKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	k := msg.String()
	if m.amending {
		switch k {
		case "esc":
			m.amending = false
			m.amendInput = ""
			m.syncLayout()
			return m, nil
		case "enter":
			feedback := strings.TrimSpace(m.amendInput)
			m.amending = false
			m.amendInput = ""
			cmd := m.resolveActiveHITL(false, "amended: "+feedback)
			if feedback != "" {
				m.appendEntry(feedEntry{
					Kind:      entryNotice,
					Author:    "AMEND FEEDBACK",
					Body:      feedback,
					Severity:  "warn",
					Timestamp: time.Now(),
				})
			}
			m.syncLayout()
			return m, cmd
		case "backspace":
			if len(m.amendInput) > 0 {
				runes := []rune(m.amendInput)
				m.amendInput = string(runes[:len(runes)-1])
			}
			return m, nil
		default:
			if txt := msg.Key().Text; txt != "" {
				m.amendInput += txt
			}
			return m, nil
		}
	}

	switch k {
	case "left", "h":
		m.decisionIdx = (m.decisionIdx + 2) % 3
		return m, nil
	case "right", "l", "tab":
		m.decisionIdx = (m.decisionIdx + 1) % 3
		return m, nil
	case "esc":
		return m, m.resolveActiveHITL(false, "rejected via Esc")
	case "enter":
		switch m.decisionIdx {
		case decisionAccept:
			return m, m.resolveActiveHITL(true, "accepted in Decision Bridge")
		case decisionReject:
			return m, m.resolveActiveHITL(false, "denied in Decision Bridge")
		case decisionAmend:
			m.amending = true
			m.syncLayout()
			return m, nil
		}
	}
	return m, nil
}

func (m Model) handleComposerKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	k := msg.String()

	if len(m.acItems) > 0 {
		switch k {
		case "up":
			m.acIndex = (m.acIndex - 1 + len(m.acItems)) % len(m.acItems)
			return m, nil
		case "down":
			m.acIndex = (m.acIndex + 1) % len(m.acItems)
			return m, nil
		case "esc":
			m.acItems = nil
			m.acIndex = 0
			m.syncLayout()
			return m, nil
		case "tab":
			updated := applyAutocomplete(m.composer.Value(), m.acItems[m.acIndex])
			m.composer.SetValue(updated)
			m.acItems = filterAutocomplete(updated)
			m.acIndex = 0
			m.syncLayout()
			return m, nil
		case "enter":
			item := m.acItems[m.acIndex]
			completed := applyAutocomplete(m.composer.Value(), item)
			m.acItems = nil
			m.acIndex = 0
			if strings.HasSuffix(item.Insert, " ") {
				m.composer.SetValue(completed)
				m.syncLayout()
				return m, nil
			}
			m.composer.Reset()
			m.syncLayout()
			return m, m.dispatchInput(completed)
		}
	}

	switch k {
	case "tab":
		if m.inspectorOpen {
			m.focus = focusInspector
		}
		return m, nil
	case "shift+enter", "alt+enter", "ctrl+j":
		m.composer.InsertString("\n")
		m.syncLayout()
		return m, nil
	case "enter":
		raw := m.composer.Value()
		m.composer.Reset()
		m.acItems = nil
		m.acIndex = 0
		m.syncLayout()
		return m, m.dispatchInput(raw)
	}

	if handled, selCmd := m.handleInputSelectionKey(msg); handled {
		return m, selCmd
	}

	var cmd tea.Cmd
	m.composer, cmd = m.composer.Update(msg)
	m.acItems = filterAutocomplete(m.composer.Value())
	if m.acIndex >= len(m.acItems) {
		m.acIndex = 0
	}
	m.syncLayout()
	return m, cmd
}

func (m Model) handleMouseWheel(msg tea.MouseWheelMsg) (tea.Model, tea.Cmd) {
	switch msg.Mouse().Button {
	case tea.MouseWheelUp:
		m.scrollBy(-3)
	case tea.MouseWheelDown:
		m.scrollBy(3)
	}
	return m, nil
}

func (m Model) handleMouseClick(msg tea.MouseClickMsg) (tea.Model, tea.Cmd) {
	mouse := msg.Mouse()
	if mouse.Button != tea.MouseLeft {
		return m, nil
	}
	m.sel = textSelection{}
	m.inputSel = inputSelection{}
	margin := outerGutter(max(m.width, 48))

	// 1. Outline Decision Bridge buttons (exact offset from margin + box border/pad)
	if m.activeHITL != nil && mouse.Y >= m.height-4 {
		relX := mouse.X - (margin + 3)
		switch {
		case relX >= 0 && relX < 23:
			m.decisionIdx = decisionAccept
			return m, m.resolveActiveHITL(true, "accepted via mouse")
		case relX >= 23 && relX < 43:
			m.decisionIdx = decisionReject
			return m, m.resolveActiveHITL(false, "denied via mouse")
		case relX >= 43:
			m.decisionIdx = decisionAmend
			m.amending = true
			m.syncLayout()
			return m, nil
		}
	}

	// 2. Borderless elevated Inspector — exact 1-column hit-testing on tab pills
	if m.inspectorOpen {
		inspX, inspY, inspW, inspH := m.inspectorBounds()
		if inspW > 0 && mouse.X >= inspX && mouse.X < inspX+inspW && mouse.Y >= inspY && mouse.Y < inspY+inspH {
			m.focus = focusInspector
			m.composer.Blur()
			// Allow clicks on the tab pill row (inspY) and divider row (inspY+1)
			if mouse.Y <= inspY+1 {
				ranges := inspectorTabRanges(inspX, max(inspW-2, 20))
				tabs := [3]inspectorTab{tabTopo, tabRoom, tabSysQuota}
				for i, r := range ranges {
					if mouse.X >= r[0] && mouse.X <= r[1] {
						m.inspectorTab = tabs[i]
						break
					}
				}
			}
			return m, nil
		}
	}

	// 3. Transcript viewport — clickable code [COPY] pill OR live drag-to-copy selection
	vpTop := m.workspaceOriginY()
	vpBot := vpTop + m.viewport.Height()
	vpLeft := margin
	vpRight := margin + m.viewport.Width()
	if mouse.Y >= vpTop && mouse.Y < vpBot && mouse.X >= vpLeft && mouse.X < vpRight {
		pos := textPos{
			row: m.viewport.YOffset() + (mouse.Y - vpTop),
			col: mouse.X - vpLeft,
		}
		for _, tgt := range m.codeCopyTargets {
			if tgt.row == pos.row && pos.col >= tgt.x0 && pos.col <= tgt.x1 {
				return m, copyToClipboardCmd(tgt.code)
			}
		}
		m.sel = textSelection{active: true, dragging: true, anchor: pos, end: pos}
		return m, nil
	}

	// 4. Clicking composer positions caret and starts live input drag-selection
	if m.activeHITL == nil && !m.streaming && mouse.Y >= m.height-m.composer.Height()-3 {
		m.focus = focusComposer
		_ = m.composer.Focus()
		idx := m.inputClickIndex(mouse.X, mouse.Y)
		setComposerCaret(&m.composer, idx)
		m.inputSel = inputSelection{active: true, dragging: true, anchor: idx, end: idx}
	}
	return m, nil
}

func (m *Model) scrollBy(delta int) {
	maxOff := max(m.viewport.TotalLineCount()-m.viewport.Height(), 0)
	next := math.Max(0, math.Min(float64(maxOff), m.scrollTarget+float64(delta)))
	m.scrollTarget = next
}
