package tui

import (
	"context"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/vraxter/ui/rpc"
)

func listSkillsCmd(parent context.Context, client *rpc.Client) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return skillsListedMsg{err: rpc.ErrUnavailable}
		}
		ctx, cancel := context.WithTimeout(parent, 6*time.Second)
		defer cancel()
		skills, err := client.ListSkills(ctx)
		return skillsListedMsg{skills: skills, err: err}
	}
}

func searchPlaybooksCmd(parent context.Context, client *rpc.Client, query string, limit int) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return playbooksSearchedMsg{query: query, err: rpc.ErrUnavailable}
		}
		ctx, cancel := context.WithTimeout(parent, 6*time.Second)
		defer cancel()
		pbs, err := client.SearchPlaybooks(ctx, query, limit)
		return playbooksSearchedMsg{query: query, playbooks: pbs, err: err}
	}
}

func promoteSessionCmd(parent context.Context, client *rpc.Client, sessionID, title string) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return playbookSavedMsg{err: rpc.ErrUnavailable}
		}
		ctx, cancel := context.WithTimeout(parent, 10*time.Second)
		defer cancel()
		_, _ = client.CloseSession(ctx, sessionID)
		pb, err := client.PromoteSession(ctx, sessionID, title, "", nil)
		return playbookSavedMsg{playbook: pb, err: err}
	}
}

func queryAuditCmd(parent context.Context, client *rpc.Client, kind string, limit int32) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return auditQueriedMsg{err: rpc.ErrUnavailable}
		}
		ctx, cancel := context.WithTimeout(parent, 8*time.Second)
		defer cancel()
		entries, err := client.QueryAudit(ctx, kind, 0, limit)
		return auditQueriedMsg{entries: entries, err: err}
	}
}
