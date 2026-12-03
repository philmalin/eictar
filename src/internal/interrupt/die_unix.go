//go:build unix

package interrupt

import (
	"os"
	"os/signal"
	"syscall"
	"time"
)

// dieOf ends the program with the signal s, as if the program did not catch
// it. Then a shell that runs a loop sees that Ctrl-C ended the program, and
// stops the loop too. If the program still runs after a second, it exits
// with the code that a shell shows for s.
func dieOf(s syscall.Signal) {
	signal.Reset(s)
	syscall.Kill(os.Getpid(), s)
	time.Sleep(time.Second)
	os.Exit(exitCode(s))
}
