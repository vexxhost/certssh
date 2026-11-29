package logfile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "agent.log")
	l, err := Open(path, 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"first line\n", "second line\n", "third line\n"} {
		if _, err := l.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	cur, _ := os.ReadFile(path)
	old, _ := os.ReadFile(path + ".1")
	if string(cur) != "third line\n" || string(old) != "second line\n" {
		t.Fatalf("current %q, previous %q", cur, old)
	}

	// Reopening appends and counts what is already there.
	l, err = Open(path, 20)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = l.Write([]byte("fourth line\n"))
	_ = l.Close()
	if cur, _ := os.ReadFile(path); !strings.HasPrefix(string(cur), "fourth") {
		t.Fatalf("did not rotate on reopen: %q", cur)
	}
}
