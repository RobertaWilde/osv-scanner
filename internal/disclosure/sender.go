package disclosure

import (
	"context"
	"errors"
)

// Sender delivers one notification to a party. Implementations must respect
// ctx so the coordinator's latency budget remains enforceable.
type Sender interface {
	Send(ctx context.Context, notification Notification) error
}

// SenderFunc adapts a function to the Sender interface.
type SenderFunc func(context.Context, Notification) error

// Send calls the underlying function.
func (f SenderFunc) Send(ctx context.Context, notification Notification) error {
	if f == nil {
		return errors.New("disclosure: nil sender function")
	}

	return f(ctx, notification)
}
