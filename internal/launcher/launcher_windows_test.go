//go:build windows

package launcher

import (
	"testing"
	"time"
)

func TestBackoffDoublesUpToAMinute(t *testing.T) {
	want := []time.Duration{0, time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second,
		16 * time.Second, 32 * time.Second, time.Minute, time.Minute, time.Minute}
	for failures, w := range want {
		if got := backoff(failures); got != w {
			t.Errorf("backoff(%d) = %v, want %v", failures, got, w)
		}
	}
}

func TestUserSessionsSkipsSessionZero(t *testing.T) {
	sessions, err := userSessions()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sessions {
		if s == 0 {
			t.Fatal("session 0 is where services run; no user agent belongs there")
		}
	}
}
