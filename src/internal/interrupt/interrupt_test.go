package interrupt

import (
	"slices"
	"syscall"
	"testing"
)

// TestCleanupRunsTheLastFirst: Cleanup runs each function that is still
// registered, the last one first, and only once. Three functions stay: with
// only two, numbers that Add counts down from 0 wrap, and give the same
// order.
func TestCleanupRunsTheLastFirst(t *testing.T) {
	var ran []string
	Add(func() { ran = append(ran, "a") })
	remove := Add(func() { ran = append(ran, "removed") })
	Add(func() { ran = append(ran, "c") })
	Add(func() { ran = append(ran, "d") })
	remove()
	remove() // a second call does nothing
	if n := Pending(); n != 3 {
		t.Errorf("Pending = %d, want 3", n)
	}
	Cleanup()
	Cleanup()
	if !slices.Equal(ran, []string{"d", "c", "a"}) || Pending() != 0 {
		t.Errorf("ran %q, %d pending; want [d c a], 0", ran, Pending())
	}
}

// TestHandleRunsTheCleanupThenDies: the handler runs the functions, and
// then ends the program with the signal.
func TestHandleRunsTheCleanupThenDies(t *testing.T) {
	var got []string
	saved := die
	t.Cleanup(func() { die = saved })
	die = func(s syscall.Signal) { got = append(got, "die "+s.String()) }
	Add(func() { got = append(got, "cleanup") })
	handle(syscall.SIGTERM)
	if !slices.Equal(got, []string{"cleanup", "die " + syscall.SIGTERM.String()}) {
		t.Errorf("%q", got)
	}
}

// TestExitCode: the code that a shell shows for a signal.
func TestExitCode(t *testing.T) {
	for s, want := range map[syscall.Signal]int{syscall.SIGINT: 130, syscall.SIGTERM: 143, syscall.SIGHUP: 129} {
		if got := exitCode(s); got != want {
			t.Errorf("exitCode(%v) = %d, want %d", s, got, want)
		}
	}
}
