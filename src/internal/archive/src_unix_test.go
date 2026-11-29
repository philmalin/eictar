//go:build unix

package archive

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestFollowedLinkToAFIFODoesNotWait: under -h, the open of the target of a
// link does not wait on a FIFO that the link points to after the walk. It
// opened with no O_NONBLOCK, and a backup stopped for ever with no message
// (doc/Security_Audit_Pass_2.eml, finding 39). Now the open returns, and
// the check of the opened file refuses the FIFO.
func TestFollowedLinkToAFIFODoesNotWait(t *testing.T) {
	dir := t.TempDir()
	file, fifo, link := filepath.Join(dir, "f"), filepath.Join(dir, "p"), filepath.Join(dir, "l")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("no FIFO here: %v", err)
	}
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	walked, err := os.Stat(link) // what the walk saw under -h
	if err != nil {
		t.Fatal(err)
	}
	// After the walk, the link points at the FIFO.
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(fifo, link); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		f, err := openWalked(entry{Src: link, Info: walked, Followed: true})
		if err == nil {
			f.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, errChangedDuringWalk) {
			t.Errorf("open of the FIFO: %v, want %v", err, errChangedDuringWalk)
		}
	case <-time.After(5 * time.Second):
		// A writer ends the wait of the open, so that the test can end.
		if w, err := os.OpenFile(fifo, os.O_WRONLY, 0); err == nil {
			w.Close()
		}
		<-done
		t.Fatal("the open of a FIFO through a followed link waited")
	}
}
