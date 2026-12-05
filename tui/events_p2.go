package tui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
)

// handleP2Msg renders P1/P2/P4 objective, direct-skill, config, and revocation responses.
func (m *Model) handleP2Msg(msg tea.Msg) (bool, tea.Cmd) {
	switch msg := msg.(type) {
	case capabilitiesListedMsg:
		m.handleCapabilitiesListed(msg)
		return true, nil
	case objectivesListedMsg:
		m.handleObjectivesListed(msg)
		return true, nil
	case skillExecutedMsg:
		m.handleSkillExecuted(msg)
		return true, fetchSnapshotCmd(m.ctx, m.client)
	case objectiveMutatedMsg:
		m.handleObjectiveMutated(msg)
		return true, fetchSnapshotCmd(m.ctx, m.client)
	case evidenceExportedMsg:
		m.handleEvidenceExported(msg)
		return true, nil
	case configHistoryMsg:
		m.handleConfigHistory(msg)
		return true, nil
	case configDiffMsg:
		m.handleConfigDiff(msg)
		return true, nil
	case configRolledBackMsg:
		m.handleConfigRolledBack(msg)
		return true, fetchSnapshotCmd(m.ctx, m.client)
	case revocationsListedMsg:
		m.handleRevocationsListed(msg)
		return true, nil
	case revocationCreatedMsg:
		m.handleRevocationCreated(msg)
		return true, fetchSnapshotCmd(m.ctx, m.client)
	default:
		return false, nil
	}
}

func (m *Model) handleCapabilitiesListed(msg capabilitiesListedMsg) {
	if msg.err != nil {
		m.appendEntry(feedEntry{Kind: entryNotice, Author: "CAPABILITIES ERROR", Body: msg.err.Error(), Severity: "error", Timestamp: time.Now()})
		return
	}
	m.metrics.CapabilitiesCount = len(msg.capabilities)
	if len(msg.capabilities) == 0 {
		m.appendEntry(feedEntry{Kind: entryNotice, Author: "CAPABILITY REGISTRY", Body: "No capabilities discovered in active scope.", Severity: "info", Timestamp: time.Now()})
		return
	}
	var lines []string
	for _, c := range msg.capabilities {
		mode := "MUTATING"
		if c.ReadOnly {
			mode = "READ-ONLY"
		}
		lines = append(lines, fmt.Sprintf("• %s  [%s · %s · risk:%s]  provider:%s@%s",
			c.CapabilityID, strings.ToUpper(defaultDash(c.TrustTier)), mode, defaultDash(c.RiskClass), defaultDash(c.ProviderName), defaultDash(c.ProviderVersion)))
	}
	m.appendEntry(feedEntry{Kind: entryNotice, Author: fmt.Sprintf("CAPABILITY REGISTRY (%d)", len(msg.capabilities)), Body: strings.Join(lines, "\n"), Severity: "ok", Timestamp: time.Now()})
}

func (m *Model) handleObjectivesListed(msg objectivesListedMsg) {
	if msg.err != nil {
		m.appendEntry(feedEntry{Kind: entryNotice, Author: "OBJECTIVES ERROR", Body: msg.err.Error(), Severity: "error", Timestamp: time.Now()})
		return
	}
	m.metrics.ObjectivesCount = len(msg.objectives)
	if len(msg.objectives) == 0 {
		m.appendEntry(feedEntry{Kind: entryNotice, Author: "OBJECTIVES", Body: "No persistent Objectives recorded in active scope.", Severity: "info", Timestamp: time.Now()})
		return
	}
	var lines []string
	for _, o := range msg.objectives {
		line := fmt.Sprintf("• %s  [%s · plan v%d]  %s", o.ObjectiveID, strings.ToUpper(o.Status), o.ActivePlanVer, defaultDash(o.Title))
		if strings.TrimSpace(o.FailureReason) != "" {
			line += " — " + o.FailureReason
		}
		lines = append(lines, line)
	}
	m.appendEntry(feedEntry{Kind: entryNotice, Author: fmt.Sprintf("PERSISTENT OBJECTIVES (%d)", len(msg.objectives)), Body: strings.Join(lines, "\n"), Severity: "ok", Timestamp: time.Now()})
}

func (m *Model) handleSkillExecuted(msg skillExecutedMsg) {
	if msg.err != nil {
		m.appendEntry(feedEntry{Kind: entryNotice, Author: "SKILL EXEC FAILED", Body: fmt.Sprintf("%s: %s", msg.skillName, msg.err.Error()), Severity: "error", Timestamp: time.Now()})
		return
	}
	pretty := prettyJSONSnippet(msg.resultJSON, 18)
	m.appendEntry(feedEntry{
		Kind:      entrySupervisor,
		Author:    "SKILL:" + msg.skillName,
		Body:      fmt.Sprintf("Direct Wazero execution succeeded for `%s`:\n\n```json\n%s\n```", msg.skillName, pretty),
		Timestamp: time.Now(),
	})
}

func (m *Model) handleObjectiveMutated(msg objectiveMutatedMsg) {
	if msg.err != nil {
		m.appendEntry(feedEntry{Kind: entryNotice, Author: "OBJECTIVE " + msg.action + " FAILED", Body: msg.err.Error(), Severity: "error", Timestamp: time.Now()})
		return
	}
	pretty := prettyJSONSnippet(msg.resultJSON, 12)
	m.appendEntry(feedEntry{
		Kind:      entryNotice,
		Author:    "OBJECTIVE " + msg.action + " OK",
		Body:      pretty,
		Severity:  "ok",
		Timestamp: time.Now(),
	})
}

func (m *Model) handleEvidenceExported(msg evidenceExportedMsg) {
	if msg.err != nil {
		m.appendEntry(feedEntry{Kind: entryNotice, Author: "EVIDENCE EXPORT FAILED", Body: msg.err.Error(), Severity: "error", Timestamp: time.Now()})
		return
	}
	var hdr struct {
		SchemaVersion    string `json:"schema_version"`
		VerificationMode string `json:"verification_mode"`
		ObjectiveID      string `json:"objective_id"`
		BundleHash       string `json:"bundle_hash"`
		Signature        string `json:"signature"`
	}
	_ = json.Unmarshal(msg.bundleJSON, &hdr)
	summary := fmt.Sprintf(
		"Signed forensic EvidenceBundle for `%s`:\n- **Schema**: `%s`\n- **Verification Mode**: `%s`\n- **Bundle Hash**: `%s`\n- **Ed25519 Signature**: `%s`\n- **Size**: %d bytes\n\n```json\n%s\n```",
		defaultDash(hdr.ObjectiveID),
		defaultDash(hdr.SchemaVersion),
		defaultDash(hdr.VerificationMode),
		shortID(hdr.BundleHash, "-"),
		shortID(hdr.Signature, "-"),
		len(msg.bundleJSON),
		prettyJSONSnippet(msg.bundleJSON, 20),
	)
	m.appendEntry(feedEntry{Kind: entrySupervisor, Author: "EVIDENCE", Body: summary, Timestamp: time.Now()})
}

func (m *Model) handleConfigHistory(msg configHistoryMsg) {
	if msg.err != nil {
		m.appendEntry(feedEntry{Kind: entryNotice, Author: "CONFIG HISTORY ERROR", Body: msg.err.Error(), Severity: "error", Timestamp: time.Now()})
		return
	}
	if len(msg.versions) == 0 {
		m.appendEntry(feedEntry{Kind: entryNotice, Author: "CONFIG HISTORY", Body: "No canonical config versions recorded yet.", Severity: "info", Timestamp: time.Now()})
		return
	}
	m.metrics.ConfigVersion = msg.versions[0].Version
	m.metrics.ConfigValidation = msg.versions[0].ValidationStatus
	var lines []string
	for _, v := range msg.versions {
		lines = append(lines, fmt.Sprintf("• v%d (prev v%d)  [%s]  by %s  cfg:%s  %s",
			v.Version, v.PrevVersion, strings.ToUpper(defaultDash(v.ValidationStatus)),
			defaultDash(v.Author), shortID(v.ConfigHash, "-"), defaultDash(v.Reason)))
	}
	m.appendEntry(feedEntry{Kind: entryNotice, Author: fmt.Sprintf("CANONICAL CONFIG HISTORY (%d)", len(msg.versions)), Body: strings.Join(lines, "\n"), Severity: "ok", Timestamp: time.Now()})
}

func (m *Model) handleConfigDiff(msg configDiffMsg) {
	if msg.err != nil {
		m.appendEntry(feedEntry{Kind: entryNotice, Author: "CONFIG DIFF ERROR", Body: msg.err.Error(), Severity: "error", Timestamp: time.Now()})
		return
	}
	if len(msg.diffs) == 0 {
		m.appendEntry(feedEntry{Kind: entryNotice, Author: fmt.Sprintf("CONFIG DIFF v%d -> v%d", msg.fromVer, msg.toVer), Body: "No semantic differences between canonical versions.", Severity: "info", Timestamp: time.Now()})
		return
	}
	var lines []string
	for _, d := range msg.diffs {
		lines = append(lines, fmt.Sprintf("• [%s] %s: %s -> %s", strings.ToUpper(d.Change), d.Path, defaultDash(d.Before), defaultDash(d.After)))
	}
	m.appendEntry(feedEntry{Kind: entryNotice, Author: fmt.Sprintf("CONFIG DIFF v%d -> v%d (%d changes)", msg.fromVer, msg.toVer, len(msg.diffs)), Body: strings.Join(lines, "\n"), Severity: "info", Timestamp: time.Now()})
}

func (m *Model) handleConfigRolledBack(msg configRolledBackMsg) {
	if msg.err != nil {
		m.appendEntry(feedEntry{Kind: entryNotice, Author: "CONFIG ROLLBACK FAILED", Body: msg.err.Error(), Severity: "error", Timestamp: time.Now()})
		return
	}
	m.metrics.ConfigVersion = msg.version.Version
	m.metrics.ConfigValidation = msg.version.ValidationStatus
	m.appendEntry(feedEntry{
		Kind:      entryNotice,
		Author:    "CONFIG ROLLBACK APPLIED",
		Body:      fmt.Sprintf("Active canonical config is now v%d (hash:%s · %s)", msg.version.Version, shortID(msg.version.ConfigHash, "-"), defaultDash(msg.version.Reason)),
		Severity:  "ok",
		Timestamp: time.Now(),
	})
}

func (m *Model) handleRevocationsListed(msg revocationsListedMsg) {
	if msg.err != nil {
		m.appendEntry(feedEntry{Kind: entryNotice, Author: "REVOCATIONS ERROR", Body: msg.err.Error(), Severity: "error", Timestamp: time.Now()})
		return
	}
	m.metrics.RevocationsCount = len(msg.revocations)
	if len(msg.revocations) == 0 {
		m.appendEntry(feedEntry{Kind: entryNotice, Author: "REVOCATIONS", Body: "No active revocations in SQLite store.", Severity: "info", Timestamp: time.Now()})
		return
	}
	var lines []string
	for _, r := range msg.revocations {
		lines = append(lines, fmt.Sprintf("• %s [%s] subject=%s  by %s — %s",
			shortID(r.RevocationID, "-"), strings.ToUpper(r.Kind), r.Subject, defaultDash(r.RevokedBy), defaultDash(r.Reason)))
	}
	m.appendEntry(feedEntry{Kind: entryNotice, Author: fmt.Sprintf("ACTIVE REVOCATIONS (%d)", len(msg.revocations)), Body: strings.Join(lines, "\n"), Severity: "warn", Timestamp: time.Now()})
}

func (m *Model) handleRevocationCreated(msg revocationCreatedMsg) {
	if msg.err != nil {
		m.appendEntry(feedEntry{Kind: entryNotice, Author: "REVOCATION FAILED", Body: msg.err.Error(), Severity: "error", Timestamp: time.Now()})
		return
	}
	m.metrics.RevocationsCount++
	m.appendEntry(feedEntry{
		Kind:      entryNotice,
		Author:    "PRINCIPAL / CREDENTIAL REVOKED",
		Body:      fmt.Sprintf("Revoked %s %q (id:%s) — active streams closed immediately.", msg.record.Kind, msg.record.Subject, shortID(msg.record.RevocationID, "-")),
		Severity:  "warn",
		Timestamp: time.Now(),
	})
}

func prettyJSONSnippet(raw []byte, maxLines int) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "{}"
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, trimmed, "", "  "); err != nil {
		return string(trimmed)
	}
	lines := strings.Split(buf.String(), "\n")
	if maxLines > 0 && len(lines) > maxLines {
		lines = append(lines[:maxLines], fmt.Sprintf("... (%d more lines)", len(lines)-maxLines))
	}
	return strings.Join(lines, "\n")
}
