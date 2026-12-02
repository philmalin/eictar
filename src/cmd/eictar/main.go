// Command eictar packages files into an encrypted, individually-compressed
// archive. See doc/design.eml for the format and the interface.
package main

import (
	"os"

	"github.com/philmalin/eictar/src/internal/cli"
	"github.com/philmalin/eictar/src/internal/interrupt"
)

func main() {
	// Ctrl-C and kill remove a temporary file, and restore the terminal
	// after a prompt, before the program ends (doc/design.eml 9.12).
	interrupt.Catch()
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
