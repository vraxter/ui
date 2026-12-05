package tui

import (
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
)

// handleOpsMsg dispatches P1 operational RPC messages (skills, playbooks, audit queries).
func (m *Model) handleOpsMsg(msg tea.Msg) (bool, tea.Cmd) {
	switch msg := msg.(type) {
	case skillsListedMsg:
		m.handleSkillsListed(msg)
		return true, nil
	case playbooksSearchedMsg:
		m.handlePlaybooksSearched(msg)
		return true, nil
	case playbookSavedMsg:
		m.handlePlaybookSaved(msg)
		return true, nil
	case auditQueriedMsg:
		m.handleAuditQueried(msg)
		return true, nil
	default:
		return m.handleP2Msg(msg)
	}
}

func (m *Model) handleSkillsListed(msg skillsListedMsg) {
	if msg.err != nil {
		m.appendEntry(feedEntry{Kind: entryNotice, Author: "SKILLS ERROR", Body: msg.err.Error(), Severity: "error", Timestamp: time.Now()})
		return
	}
	if len(msg.skills) == 0 {
		m.appendEntry(feedEntry{Kind: entryNotice, Author: "LOADED SKILLS", Body: "No WASM skills currently loaded in active scope.", Severity: "info", Timestamp: time.Now()})
		return
	}
	var lines []string
	for _, s := range msg.skills {
		lines = append(lines, fmt.Sprintf("• %s@%s  [%s]  sha256:%s",
			s.GetName(), defaultDash(s.GetVersion()), strings.ToUpper(defaultDash(s.GetTrustTier())), shortID(s.GetWasmSha256(), "-")))
	}
	m.appendEntry(feedEntry{Kind: entryNotice, Author: fmt.Sprintf("LOADED WASM SKILLS (%d)", len(msg.skills)), Body: strings.Join(lines, "\n"), Severity: "ok", Timestamp: time.Now()})
}

func (m *Model) handlePlaybooksSearched(msg playbooksSearchedMsg) {
	if msg.err != nil {
		m.appendEntry(feedEntry{Kind: entryNotice, Author: "PLAYBOOKS ERROR", Body: msg.err.Error(), Severity: "error", Timestamp: time.Now()})
		return
	}
	if len(msg.playbooks) == 0 {
		m.appendEntry(feedEntry{Kind: entryNotice, Author: "PLAYBOOKS", Body: fmt.Sprintf("No verified playbooks matched %q.", msg.query), Severity: "info", Timestamp: time.Now()})
		return
	}
	var lines []string
	for _, pb := range msg.playbooks {
		tags := ""
		if len(pb.GetTags()) > 0 {
			tags = " [" + strings.Join(pb.GetTags(), ", ") + "]"
		}
		lines = append(lines, fmt.Sprintf("• %s%s — %s (by %s)",
			pb.GetTitle(), tags, shortID(pb.GetPlaybookId(), "-"), defaultDash(pb.GetVerifiedBy())))
	}
	m.appendEntry(feedEntry{Kind: entryNotice, Author: fmt.Sprintf("VERIFIED PLAYBOOKS (%d)", len(msg.playbooks)), Body: strings.Join(lines, "\n"), Severity: "ok", Timestamp: time.Now()})
}

func (m *Model) handlePlaybookSaved(msg playbookSavedMsg) {
	if msg.err != nil {
		m.appendEntry(feedEntry{Kind: entryNotice, Author: "PLAYBOOK PROMOTE FAILED", Body: msg.err.Error(), Severity: "error", Timestamp: time.Now()})
		return
	}
	pb := msg.playbook
	if pb == nil {
		return
	}
	m.appendEntry(feedEntry{
		Kind:      entryNotice,
		Author:    "PLAYBOOK PROMOTED",
		Body:      fmt.Sprintf("%s (%s) indexed in offline FTS5 & sealed in AuditLedger", pb.GetTitle(), shortID(pb.GetPlaybookId(), "-")),
		Severity:  "ok",
		Timestamp: time.Now(),
	})
}

func (m *Model) handleAuditQueried(msg auditQueriedMsg) {
	if msg.err != nil {
		m.appendEntry(feedEntry{Kind: entryNotice, Author: "AUDIT QUERY FAILED", Body: msg.err.Error(), Severity: "error", Timestamp: time.Now()})
		return
	}
	if len(msg.entries) == 0 {
		m.appendEntry(feedEntry{Kind: entryNotice, Author: "AUDIT LOG", Body: "No matching forensic ledger entries found.", Severity: "info", Timestamp: time.Now()})
		return
	}
	var lines []string
	for _, e := range msg.entries {
		lines = append(lines, fmt.Sprintf("• #%d [%s] %s — %s", e.GetSeq(), e.GetKind(), defaultDash(e.GetPrincipalId()), e.GetSummary()))
	}
	m.appendEntry(feedEntry{Kind: entryNotice, Author: fmt.Sprintf("FORENSIC AUDIT LOG (%d entries)", len(msg.entries)), Body: strings.Join(lines, "\n"), Severity: "info", Timestamp: time.Now()})
}

func (m *Model) recordEmittedArtifacts(arts []*vraxterv1.ArtifactOutput) {
	if len(arts) == 0 {
		return
	}
	m.artifacts = append(m.artifacts, arts...)
	var lines []string
	for _, a := range arts {
		lines = append(lines, fmt.Sprintf("• %s (%s · %s · sha256:%s)",
			a.GetFilename(), formatBytes(uint64(max(a.GetByteSize(), 0))), defaultDash(a.GetMediaType()), shortID(a.GetSha256(), "-")))
	}
	m.appendEntry(feedEntry{Kind: entryNotice, Author: fmt.Sprintf("EMITTED ARTIFACTS (%d)", len(arts)), Body: strings.Join(lines, "\n"), Severity: "ok", Timestamp: time.Now()})
}

func (m *Model) listArtifactsNotice() tea.Cmd {
	if len(m.artifacts) == 0 {
		m.appendEntry(feedEntry{Kind: entryNotice, Author: "SESSION ARTIFACTS", Body: "No artifacts emitted in this session yet.", Severity: "info", Timestamp: time.Now()})
		return nil
	}
	var lines []string
	for _, a := range m.artifacts {
		lines = append(lines, fmt.Sprintf("• %s (%s · sha256:%s) -> %s",
			a.GetFilename(), formatBytes(uint64(max(a.GetByteSize(), 0))), shortID(a.GetSha256(), "-"), defaultDash(a.GetStoragePath())))
	}
	m.appendEntry(feedEntry{Kind: entryNotice, Author: fmt.Sprintf("SESSION ARTIFACTS (%d)", len(m.artifacts)), Body: strings.Join(lines, "\n"), Severity: "ok", Timestamp: time.Now()})
	return nil
}
