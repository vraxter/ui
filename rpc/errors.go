package rpc

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Sanitized sentinel errors returned across the rpc package.
var (
	ErrInvalidConfig      = errors.New("rpc: invalid configuration")
	ErrTransportPolicy    = errors.New("rpc: transport security policy violation")
	ErrUnauthenticated    = errors.New("rpc: unauthenticated peer")
	ErrPermissionDenied   = errors.New("rpc: permission denied")
	ErrNotFound           = errors.New("rpc: resource not found")
	ErrInvalidArgument    = errors.New("rpc: invalid argument")
	ErrAborted            = errors.New("rpc: optimistic concurrency conflict")
	ErrFailedPrecondition = errors.New("rpc: precondition failed")
	ErrResourceExhausted  = errors.New("rpc: resource exhausted")
	ErrUnavailable        = errors.New("rpc: daemon unavailable")
	ErrCanceled           = errors.New("rpc: operation canceled")
	ErrDeadlineExceeded   = errors.New("rpc: deadline exceeded")
	ErrInternal           = errors.New("rpc: internal daemon error")
)

func sanitizeRPCError(op string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("%s: %w", op, ErrCanceled)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%s: %w", op, ErrDeadlineExceeded)
	}
	st, ok := status.FromError(err)
	if !ok {
		return fmt.Errorf("%s: %w", op, ErrUnavailable)
	}
	detail := scrubErrorDetail(st.Message())
	var sentinel error
	switch st.Code() {
	case codes.Unauthenticated:
		sentinel = ErrUnauthenticated
	case codes.PermissionDenied:
		sentinel = ErrPermissionDenied
	case codes.NotFound:
		sentinel = ErrNotFound
	case codes.InvalidArgument:
		sentinel = ErrInvalidArgument
	case codes.Aborted:
		sentinel = ErrAborted
	case codes.FailedPrecondition:
		sentinel = ErrFailedPrecondition
	case codes.ResourceExhausted:
		sentinel = ErrResourceExhausted
	case codes.Canceled:
		sentinel = ErrCanceled
	case codes.DeadlineExceeded:
		sentinel = ErrDeadlineExceeded
	case codes.Unavailable:
		sentinel = ErrUnavailable
	default:
		sentinel = ErrInternal
	}
	if detail == "" {
		return fmt.Errorf("%s: %w", op, sentinel)
	}
	return fmt.Errorf("%s: %w: %s", op, sentinel, detail)
}

func scrubErrorDetail(msg string) string {
	clean := strings.TrimSpace(msg)
	if clean == "" {
		return ""
	}
	lower := strings.ToLower(clean)
	for _, forbidden := range []string{"-----begin", "private key", "bearer ", "authorization:"} {
		if strings.Contains(lower, forbidden) {
			return "redacted"
		}
	}
	if len(clean) > 240 {
		clean = clean[:240]
	}
	return clean
}
