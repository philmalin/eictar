//go:build !unix

package cli

import (
	"golang.org/x/term"

	"github.com/philmalin/eictar/src/internal/interrupt"
)

// readPassword reads one line from the terminal fd with echo off. If a
// signal ends the program during the read, the handler restores the mode of
// the console (package interrupt).
func readPassword(fd int) ([]byte, error) {
	if state, err := term.GetState(fd); err == nil {
		defer interrupt.Add(func() { term.Restore(fd, state) })()
	}
	return term.ReadPassword(fd)
}
