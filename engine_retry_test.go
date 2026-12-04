package myssh

import (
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
