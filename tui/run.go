package tui

import (
	"context"
	"errors"
	"fmt"

	tea "charm.land/bubbletea/v2"

	"github.com/vraxter/ui/rpc"
	"github.com/vraxter/ui/theme"
)

// Run connects to vraxterd (unless opts.Client is already provided), registers
// Vraxter's first-party Chroma syntax theme, and executes the Bubble Tea v2
// operator workstation. This is the primary embedding entrypoint for `vraxter tui`.
func Run(ctx context.Context, opts Options) error {
	if ctx == nil {
		ctx = context.Background()
	}
	norm, err := opts.Normalize()
	if err != nil {
		return err
	}
	if _, err := theme.RegisterChromaStyle(); err != nil {
		return fmt.Errorf("register chroma theme: %w", err)
	}

	client := norm.Client
	if client == nil {
		var dialErr error
		client, dialErr = rpc.Dial(ctx, norm.Transport)
		if dialErr != nil {
			return dialErr
		}
		defer client.Close()
	}

	model := NewModel(ctx, client, norm)
	progOpts := append([]tea.ProgramOption{tea.WithContext(ctx)}, norm.ProgramOptions...)
	prog := tea.NewProgram(model, progOpts...)
	if _, err := prog.Run(); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}
