//go:build unix

package interrupt

import (
	"bufio"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"
)

// The child process of the tests below sets helperEnv to a file. It catches
// the signals, registers a function that writes the file, says "ready", and
// waits.
const helperEnv = "EICTAR_INTERRUPT_HELPER"

func TestMain(m *testing.M) {
	if path := os.Getenv(helperEnv); path != "" {
		Catch()
		Add(func() { os.WriteFile(path, []byte("cleaned"), 0o600) })
		os.Stdout.WriteString("ready\n")
		time.Sleep(time.Minute)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// startHelper starts the child process, and waits until it is ready. done
// gives the result of Wait.
func startHelper(t *testing.T) (cmd *exec.Cmd, marker string, done chan error) {
	t.Helper()
	marker = filepath.Join(t.TempDir(), "marker")
	cmd = exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), helperEnv+"="+marker)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(out).ReadString('\n'); err != nil || line != "ready\n" {
		cmd.Process.Kill()
		t.Fatalf("the child said %q (%v)", line, err)
	}
	done = make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() { cmd.Process.Kill() })
	return cmd, marker, done
}

// endedBy waits for the child, and reports the signal that ended it.
func endedBy(t *testing.T, done chan error) syscall.Signal {
	t.Helper()
	select {
	case err := <-done:
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatalf("the child ended with %v", err)
		}
		ws := exit.Sys().(syscall.WaitStatus)
		if !ws.Signaled() {
			t.Fatalf("the child exited with %d, not by a signal", ws.ExitStatus())
		}
		return ws.Signal()
	case <-time.After(10 * time.Second):
		t.Fatal("the child did not end")
	}
	return 0
}

// TestSignalEndsTheProgramAfterTheCleanup: SIGINT, SIGTERM and SIGHUP run
// the registered function, and then end the process with the same signal,
// so that a shell sees 128 and the number of the signal. Before, a signal
// ended the process at once, and nothing removed a temporary file
// (doc/Security_Audit_Pass_2.eml, finding 40).
func TestSignalEndsTheProgramAfterTheCleanup(t *testing.T) {
	for _, s := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		cmd, marker, done := startHelper(t)
		cmd.Process.Signal(s)
		if got := endedBy(t, done); got != s {
			t.Errorf("%v: the child ended by %v", s, got)
		}
		if b, err := os.ReadFile(marker); err != nil || string(b) != "cleaned" {
			t.Errorf("%v: the cleanup did not run: %q, %v", s, b, err)
		}
	}
}

// TestToCatchLeavesIgnoredSignals: a signal that is ignored is not caught,
// and each other one is. The child of TestIgnoredSignalStaysIgnored tests
// the same, but no coverage comes from a process that a signal ends.
func TestToCatchLeavesIgnoredSignals(t *testing.T) {
	all := []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP}
	for _, s := range all {
		if signal.Ignored(s) {
			t.Skipf("the test started with %v ignored", s)
		}
	}
	if got := toCatch(); !slices.Equal(got, all) {
		t.Errorf("toCatch() = %v, want %v", got, all)
	}
	signal.Ignore(syscall.SIGHUP)
	got := toCatch()
	signal.Reset(syscall.SIGHUP)
	if want := all[:2]; !slices.Equal(got, want) {
		t.Errorf("with SIGHUP ignored, toCatch() = %v, want %v", got, want)
	}
}

// TestIgnoredSignalStaysIgnored: a program that nohup starts has SIGHUP
// ignored, and keeps running when the terminal hangs up.
func TestIgnoredSignalStaysIgnored(t *testing.T) {
	signal.Ignore(syscall.SIGHUP) // the child starts with it ignored
	cmd, marker, done := startHelper(t)
	signal.Reset(syscall.SIGHUP)
	cmd.Process.Signal(syscall.SIGHUP)
	select {
	case err := <-done:
		t.Fatalf("SIGHUP ended the child: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("the cleanup ran after an ignored signal")
	}
	cmd.Process.Signal(syscall.SIGTERM)
	if got := endedBy(t, done); got != syscall.SIGTERM {
		t.Errorf("the child ended by %v", got)
	}
}
