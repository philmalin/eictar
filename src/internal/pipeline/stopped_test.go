package pipeline

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/philmalin/eictar/src/internal/format"
)

// TestStoppedRunTellsStoppedFromFailed: once the emitter has failed, AddMeta
// and AddFile return an error that is ErrStopped and the error of the run,
// and that reads as the error of the run.
func TestStoppedRunTellsStoppedFromFailed(t *testing.T) {
	boom := errors.New("disk full")
	b := New(Config{
		Workers: 1, ChunkSize: 512, Budget: NewBudget(1 << 20), SpillThreshold: 1 << 20,
		Emit: func(*format.Member, io.WriterTo) error { return boom },
	})
	b.Start()
	m := format.Member{Path: "a", Type: format.TypeDir}
	if err := b.AddMeta(m); err != nil {
		t.Fatalf("first AddMeta: %v", err)
	}
	for deadline := time.Now().Add(10 * time.Second); b.Err() == nil; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the emitter error was not recorded")
		}
	}
	for name, err := range map[string]error{
		"AddMeta": b.AddMeta(m),
		"AddFile": b.AddFile(m, bytes.NewReader([]byte("x")), nil),
	} {
		if !errors.Is(err, ErrStopped) || !errors.Is(err, boom) || err.Error() != boom.Error() {
			t.Errorf("%s = %v, want ErrStopped wrapping %v", name, err, boom)
		}
	}
	if err := b.Finish(); !errors.Is(err, boom) || errors.Is(err, ErrStopped) {
		t.Errorf("Finish = %v, want the error of the run alone", err)
	}
}
