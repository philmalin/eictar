//go:build !unix

package interrupt

import (
	"os"
	"syscall"
)

// dieOf ends the program with the code that a shell shows for s.
func dieOf(s syscall.Signal) { os.Exit(exitCode(s)) }
