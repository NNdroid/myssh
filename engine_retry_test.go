package myssh

import (
	"context"
	"testing"
	"time"
)

func TestAutoSSHRetryDelayUsesCappedExponentialBackoff(t *testing.T) {
	cases := []struct {
		attempt int
		want    time.Duration
	}{
		{attempt: -1, want: 3 * time.Second},
		{attempt: 0, want: 3 * time.Second},
		{attempt: 1, want: 3 * time.Second},
		{attempt: 2, want: 6 * time.Second},
		{attempt: 3, want: 12 * time.Second},
		{attempt: 4, want: 24 * time.Second},
		{attempt: 5, want: 48 * time.Second},
		{attempt: 6, want: 60 * time.Second},
		{attempt: 20, want: 60 * time.Second},
	}
	for _, tc := range cases {
		if got := autoSSHRetryDelay(tc.attempt); got != tc.want {
			t.Errorf("autoSSHRetryDelay(%d) = %s, want %s", tc.attempt, got, tc.want)
		}
	}
}

func TestNotifyNetworkChangedWakesRetryWaitImmediately(t *testing.T) {
	drainNetworkNotify()
	networkResetPending.Store(false)
	t.Cleanup(func() {
		drainNetworkNotify()
		networkResetPending.Store(false)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	done := make(chan bool, 1)
	go func() {
		woke, ok := waitRetryOrNetworkChange(ctx, 30*time.Second)
		done <- (woke && ok)
	}()

	time.Sleep(20 * time.Millisecond)
	notifyNetworkChanged()

	select {
	case woke := <-done:
		if !woke {
			t.Fatal("expected waitRetryOrNetworkChange to wake on network change")
		}
	case <-ctx.Done():
		t.Fatal("notifyNetworkChanged did not wake backoff timer promptly")
	}
}

func TestNotifyNetworkChangedCancelsInFlightDial(t *testing.T) {
	generation, _ := beginEngineGeneration()
	drainNetworkNotify()
	networkResetPending.Store(false)
	t.Cleanup(func() {
		clearActiveDialCancel(generation)
		markEngineGenerationStopped(generation)
		drainNetworkNotify()
		networkResetPending.Store(false)
	})

	dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
	setActiveDialCancel(generation, dialCancel)

	notifyNetworkChanged()

	select {
	case <-dialCtx.Done():
	case <-time.After(500 * time.Millisecond):
		t.Fatal("notifyNetworkChanged did not cancel active dial context promptly")
	}
	if !networkResetPending.Load() {
		t.Fatal("expected networkResetPending to stay true after network change")
	}
}
