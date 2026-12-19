package myssh

import (
	"context"
	"errors"
	"testing"
)

func TestWaitForSSHSessionKeepsDialContextAliveUntilSessionEnds(t *testing.T) {
	dialCtx, cancelDial := context.WithCancel(context.Background())
	sessionErr := errors.New("session closed")

	got := waitForSSHSession(func() error {
		if err := dialCtx.Err(); err != nil {
			t.Fatalf("dial context was canceled while SSH session was still active: %v", err)
		}
		return sessionErr
	}, cancelDial)

	if !errors.Is(got, sessionErr) {
		t.Fatalf("waitForSSHSession error = %v, want %v", got, sessionErr)
	}
	if !errors.Is(dialCtx.Err(), context.Canceled) {
		t.Fatalf("dial context error after session end = %v, want context.Canceled", dialCtx.Err())
	}
}

func TestWaitForSSHSessionCancelsDialContextWhenWaitReturnsNormally(t *testing.T) {
	dialCtx, cancelDial := context.WithCancel(context.Background())

	if err := waitForSSHSession(func() error {
		if dialCtx.Err() != nil {
			t.Fatalf("dial context canceled before session wait returned: %v", dialCtx.Err())
		}
		return nil
	}, cancelDial); err != nil {
		t.Fatalf("waitForSSHSession returned unexpected error: %v", err)
	}

	if !errors.Is(dialCtx.Err(), context.Canceled) {
		t.Fatalf("dial context error after session end = %v, want context.Canceled", dialCtx.Err())
	}
}
