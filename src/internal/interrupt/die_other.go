//go:build !unix

package interrupt

import "os"

// dieOf ends the program with the code that a shell shows for s.
func dieOf(s os.Signal) { os.Exit(exitCode(s)) }
