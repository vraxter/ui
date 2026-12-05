package tui

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/vraxter/ui/rpc"
)

// dispatchP2Slash routes P1/P2/P4 objective, skill-exec, and governance slash commands.
func (m *Model) dispatchP2Slash(cmd, arg string) (bool, tea.Cmd) {
	switch cmd {
	case "/capabilities":
		return true, listCapabilitiesCmd(m.ctx, m.client)
	case "/objectives":
		return true, listObjectivesCmd(m.ctx, m.client, strings.TrimSpace(arg), 25)
	case "/run":
		return true, m.dispatchRunSkill(arg)
	case "/evidence":
		if strings.TrimSpace(arg) == "" {
			m.warnUsage("Provide an Objective ID: /evidence <objective-id>")
			return true, nil
		}
		return true, exportEvidenceCmd(m.ctx, m.client, strings.TrimSpace(arg))
	case "/resume":
		if strings.TrimSpace(arg) == "" {
			m.warnUsage("Provide an Objective ID: /resume <objective-id>")
			return true, nil
		}
		return true, resumeObjectiveCmd(m.ctx, m.client, strings.TrimSpace(arg))
	case "/abort":
		parts := strings.Fields(arg)
		if len(parts) == 0 {
			m.warnUsage("Provide an Objective ID: /abort <objective-id> [reason]")
			return true, nil
		}
		reason := strings.TrimSpace(strings.TrimPrefix(arg, parts[0]))
		return true, abortObjectiveCmd(m.ctx, m.client, parts[0], reason)
	case "/config-history":
		return true, configHistoryCmd(m.ctx, m.client, 15)
	case "/config-diff":
		parts := strings.Fields(arg)
		if len(parts) < 2 {
			m.warnUsage("Usage: /config-diff <fromVersion> <toVersion>")
			return true, nil
		}
		v1, err1 := strconv.Atoi(parts[0])
		v2, err2 := strconv.Atoi(parts[1])
		if err1 != nil || err2 != nil || v1 <= 0 || v2 <= 0 {
			m.warnUsage("Versions must be positive integers: /config-diff 1 2")
			return true, nil
		}
		return true, configDiffCmd(m.ctx, m.client, int32(v1), int32(v2))
	case "/config-rollback":
		parts := strings.Fields(arg)
		if len(parts) == 0 {
			m.warnUsage("Usage: /config-rollback <version> [reason]")
			return true, nil
		}
		ver, err := strconv.Atoi(parts[0])
		if err != nil || ver <= 0 {
			m.warnUsage("Target version must be a positive integer: /config-rollback 1 [reason]")
			return true, nil
		}
		reason := strings.TrimSpace(strings.TrimPrefix(arg, parts[0]))
		return true, configRollbackCmd(m.ctx, m.client, int32(ver), reason)
	case "/revocations":
		return true, listRevocationsCmd(m.ctx, m.client, strings.TrimSpace(arg))
	case "/revoke":
		parts := strings.Fields(arg)
		if len(parts) < 2 {
			m.warnUsage("Usage: /revoke <principal|cert_serial|public_key|session> <subject> [reason]")
			return true, nil
		}
		reason := strings.TrimSpace(strings.Join(parts[2:], " "))
		return true, revokeCmd(m.ctx, m.client, parts[0], parts[1], reason)
	default:
		return false, nil
	}
}

func (m *Model) warnUsage(body string) {
	m.appendEntry(feedEntry{
		Kind:      entryNotice,
		Author:    "USAGE",
		Body:      body,
		Severity:  "warn",
		Timestamp: time.Now(),
	})
}

func (m *Model) dispatchRunSkill(arg string) tea.Cmd {
	trimmed := strings.TrimSpace(arg)
	if trimmed == "" {
		m.warnUsage("Usage: /run <skill-name> [json-input]")
		return nil
	}
	skillName := trimmed
	rawJSON := []byte("{}")
	if idx := strings.IndexAny(trimmed, " \t"); idx > 0 {
		skillName = strings.TrimSpace(trimmed[:idx])
		payload := strings.TrimSpace(trimmed[idx+1:])
		if payload != "" {
			if !json.Valid([]byte(payload)) {
				m.warnUsage(fmt.Sprintf("Invalid JSON input for /run %s: %s", skillName, payload))
				return nil
			}
			rawJSON = []byte(payload)
		}
	}
	m.appendEntry(feedEntry{
		Kind:      entryNotice,
		Author:    "DIRECT SKILL EXECUTION",
		Body:      fmt.Sprintf("Invoking SkillService.ExecuteSkill(%q) directly in Wazero sandbox (zero LLM)...", skillName),
		Severity:  "info",
		Timestamp: time.Now(),
	})
	return executeSkillCmd(m.ctx, m.client, skillName, rawJSON)
}

func listCapabilitiesCmd(parent context.Context, client *rpc.Client) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return capabilitiesListedMsg{err: rpc.ErrUnavailable}
		}
		ctx, cancel := context.WithTimeout(parent, 8*time.Second)
		defer cancel()
		caps, err := client.ListCapabilities(ctx)
		return capabilitiesListedMsg{capabilities: caps, err: err}
	}
}

func listObjectivesCmd(parent context.Context, client *rpc.Client, status string, limit int32) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return objectivesListedMsg{err: rpc.ErrUnavailable}
		}
		ctx, cancel := context.WithTimeout(parent, 8*time.Second)
		defer cancel()
		objs, err := client.ListObjectives(ctx, status, limit)
		return objectivesListedMsg{objectives: objs, err: err}
	}
}

func executeSkillCmd(parent context.Context, client *rpc.Client, name string, input []byte) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return skillExecutedMsg{skillName: name, err: rpc.ErrUnavailable}
		}
		ctx, cancel := context.WithTimeout(parent, 30*time.Second)
		defer cancel()
		out, err := client.ExecuteSkill(ctx, name, input)
		return skillExecutedMsg{skillName: name, resultJSON: out, err: err}
	}
}

func exportEvidenceCmd(parent context.Context, client *rpc.Client, objID string) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return evidenceExportedMsg{objectiveID: objID, err: rpc.ErrUnavailable}
		}
		ctx, cancel := context.WithTimeout(parent, 10*time.Second)
		defer cancel()
		raw, err := client.ExportEvidence(ctx, objID)
		return evidenceExportedMsg{objectiveID: objID, bundleJSON: raw, err: err}
	}
}

func resumeObjectiveCmd(parent context.Context, client *rpc.Client, objID string) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return objectiveMutatedMsg{action: "RESUME", err: rpc.ErrUnavailable}
		}
		ctx, cancel := context.WithTimeout(parent, 30*time.Second)
		defer cancel()
		raw, err := client.ResumeObjective(ctx, objID)
		return objectiveMutatedMsg{action: "RESUME", resultJSON: raw, err: err}
	}
}

func abortObjectiveCmd(parent context.Context, client *rpc.Client, objID, reason string) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return objectiveMutatedMsg{action: "ABORT", err: rpc.ErrUnavailable}
		}
		ctx, cancel := context.WithTimeout(parent, 15*time.Second)
		defer cancel()
		raw, err := client.AbortObjective(ctx, objID, reason)
		return objectiveMutatedMsg{action: "ABORT", resultJSON: raw, err: err}
	}
}

func configHistoryCmd(parent context.Context, client *rpc.Client, limit int32) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return configHistoryMsg{err: rpc.ErrUnavailable}
		}
		ctx, cancel := context.WithTimeout(parent, 8*time.Second)
		defer cancel()
		vers, err := client.ConfigHistory(ctx, limit)
		return configHistoryMsg{versions: vers, err: err}
	}
}

func configDiffCmd(parent context.Context, client *rpc.Client, v1, v2 int32) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return configDiffMsg{fromVer: v1, toVer: v2, err: rpc.ErrUnavailable}
		}
		ctx, cancel := context.WithTimeout(parent, 8*time.Second)
		defer cancel()
		diffs, err := client.ConfigDiff(ctx, v1, v2)
		return configDiffMsg{fromVer: v1, toVer: v2, diffs: diffs, err: err}
	}
}

func configRollbackCmd(parent context.Context, client *rpc.Client, ver int32, reason string) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return configRolledBackMsg{err: rpc.ErrUnavailable}
		}
		ctx, cancel := context.WithTimeout(parent, 10*time.Second)
		defer cancel()
		rec, err := client.ConfigRollback(ctx, ver, reason)
		return configRolledBackMsg{version: rec, err: err}
	}
}

func listRevocationsCmd(parent context.Context, client *rpc.Client, kind string) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return revocationsListedMsg{err: rpc.ErrUnavailable}
		}
		ctx, cancel := context.WithTimeout(parent, 8*time.Second)
		defer cancel()
		revs, err := client.ListRevocations(ctx, kind)
		return revocationsListedMsg{revocations: revs, err: err}
	}
}

func revokeCmd(parent context.Context, client *rpc.Client, kind, subject, reason string) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return revocationCreatedMsg{err: rpc.ErrUnavailable}
		}
		ctx, cancel := context.WithTimeout(parent, 10*time.Second)
		defer cancel()
		rec, err := client.Revoke(ctx, kind, subject, reason)
		return revocationCreatedMsg{record: rec, err: err}
	}
}
