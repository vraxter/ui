package rpc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
)

// TelemetryStreamOptions configures resilience behavior for SubscribeTelemetry.
type TelemetryStreamOptions struct {
	Reconnect      bool
	InitialBackoff time.Duration
	MaxBackoff     time.Duration
	MaxRetries     int // 0 means unlimited retries while ctx is active
}

// ConverseStream opens SessionService.ConverseStream, delivers every
// ConverseProgressEvent to onEvent, and returns the terminal ConverseResponse.
func (c *Client) ConverseStream(
	ctx context.Context,
	req *vraxterv1.ConverseRequest,
	onEvent func(*vraxterv1.ConverseProgressEvent) error,
) (*vraxterv1.ConverseResponse, error) {
	if req == nil || strings.TrimSpace(req.GetMessage()) == "" {
		return nil, fmt.Errorf("SessionService.ConverseStream: %w: message is required", ErrInvalidArgument)
	}
	scoped := &vraxterv1.ConverseRequest{
		TenantId:             defaultIfEmpty(req.GetTenantId(), c.scope.TenantID),
		VerticalId:           defaultIfEmpty(req.GetVerticalId(), c.scope.VerticalID),
		SessionId:            strings.TrimSpace(req.GetSessionId()),
		Message:              req.GetMessage(),
		ModelProfileOverride: strings.TrimSpace(req.GetModelProfileOverride()),
		PlanMode:             strings.TrimSpace(req.GetPlanMode()),
	}
	stream, err := c.Sessions.ConverseStream(ctx, scoped)
	if err != nil {
		return nil, sanitizeRPCError("SessionService.ConverseStream", err)
	}
	return consumeConverseStream(ctx, "SessionService.ConverseStream", stream, onEvent)
}

// ResolvePlan approves or rejects a persisted ExecutionPlan and streams all
// resulting execution progress events until completion.
func (c *Client) ResolvePlan(
	ctx context.Context,
	sessionID, planID string,
	approved bool,
	onEvent func(*vraxterv1.ConverseProgressEvent) error,
) (*vraxterv1.ConverseResponse, error) {
	sid := strings.TrimSpace(sessionID)
	pid := strings.TrimSpace(planID)
	if sid == "" || pid == "" {
		return nil, fmt.Errorf("SessionService.ResolvePlan: %w: sessionID and planID are required", ErrInvalidArgument)
	}
	stream, err := c.Sessions.ResolvePlan(ctx, &vraxterv1.ResolvePlanRequest{
		TenantId:   c.scope.TenantID,
		VerticalId: c.scope.VerticalID,
		SessionId:  sid,
		PlanId:     pid,
		Approved:   approved,
	})
	if err != nil {
		return nil, sanitizeRPCError("SessionService.ResolvePlan", err)
	}
	return consumeConverseStream(ctx, "SessionService.ResolvePlan", stream, onEvent)
}

type converseProgressReceiver interface {
	Recv() (*vraxterv1.ConverseProgressEvent, error)
}

func consumeConverseStream(
	ctx context.Context,
	op string,
	stream converseProgressReceiver,
	onEvent func(*vraxterv1.ConverseProgressEvent) error,
) (*vraxterv1.ConverseResponse, error) {
	var finalResp *vraxterv1.ConverseResponse
	for {
		ev, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return finalResp, nil
		}
		if err != nil {
			if ctx.Err() != nil {
				return finalResp, sanitizeRPCError(op, ctx.Err())
			}
			return finalResp, sanitizeRPCError(op, err)
		}
		if ev == nil {
			continue
		}
		if ev.GetFinalResponse() != nil {
			finalResp = ev.GetFinalResponse()
		}
		if onEvent != nil {
			if cbErr := onEvent(ev); cbErr != nil {
				return finalResp, cbErr
			}
		}
	}
}

// SubscribeTelemetry subscribes to scoped real-time TelemetryEvent updates.
// When opts.Reconnect is true, transient disconnects retry with capped exponential
// backoff while immediately aborting on non-retryable auth/scope failures or ctx cancellation.
func (c *Client) SubscribeTelemetry(
	ctx context.Context,
	opts TelemetryStreamOptions,
	onEvent func(*vraxterv1.TelemetryEvent) error,
) error {
	if onEvent == nil {
		return fmt.Errorf("EventService.SubscribeTelemetry: %w: callback is required", ErrInvalidArgument)
	}
	backoff := opts.InitialBackoff
	if backoff <= 0 {
		backoff = 200 * time.Millisecond
	}
	maxBackoff := opts.MaxBackoff
	if maxBackoff < backoff {
		maxBackoff = 5 * time.Second
	}

	attempt := 0
	for {
		if ctx.Err() != nil {
			return nil
		}
		err := c.runTelemetryOnce(ctx, onEvent)
		if err == nil {
			// Stream closed cleanly (EOF) or canceled by caller.
			if ctx.Err() != nil || !opts.Reconnect {
				return nil
			}
		} else {
			if ctx.Err() != nil {
				return nil
			}
			if !opts.Reconnect || !isRetryableStreamError(err) {
				return err
			}
		}

		attempt++
		if opts.MaxRetries > 0 && attempt > opts.MaxRetries {
			if err != nil {
				return err
			}
			return fmt.Errorf("EventService.SubscribeTelemetry: %w", ErrUnavailable)
		}

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func (c *Client) runTelemetryOnce(ctx context.Context, onEvent func(*vraxterv1.TelemetryEvent) error) error {
	stream, err := c.Events.SubscribeTelemetry(ctx, &vraxterv1.SubscribeTelemetryRequest{
		TenantId:   c.scope.TenantID,
		VerticalId: c.scope.VerticalID,
	})
	if err != nil {
		return sanitizeRPCError("EventService.SubscribeTelemetry", err)
	}
	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return sanitizeRPCError("EventService.SubscribeTelemetry", err)
		}
		if msg == nil || msg.GetEvent() == nil {
			continue
		}
		if cbErr := onEvent(msg.GetEvent()); cbErr != nil {
			return cbErr
		}
	}
}

func isRetryableStreamError(err error) bool {
	return errors.Is(err, ErrUnavailable) || errors.Is(err, ErrDeadlineExceeded)
}
