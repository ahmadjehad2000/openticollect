package logbuf

import (
	"io"
	"log/slog"
	"testing"
)

func TestBufferKeepsNewestFirstAndCaps(t *testing.T) {
	b := New(3)
	log := slog.New(b.Handler(slog.NewTextHandler(io.Discard, nil)))
	for _, m := range []string{"one", "two", "three", "four"} {
		log.Info(m)
	}
	got := b.Entries()
	if len(got) != 3 || got[0].Message != "four" || got[2].Message != "two" {
		t.Fatalf("entries = %+v; want the 3 newest, newest first", got)
	}
}
