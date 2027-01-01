package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/term"
)

// passphraseSource resolves where the passphrase comes from, once, at the
// point it is needed.
//
// It is deliberately not read during option parsing: a plaintext archive must
// never prompt, and a run that fails on a usage error should not have asked
// for a secret first.
type passphraseSource struct {
	file    string
	env     string
	confirm bool // creating: ask twice, since a typo is unrecoverable
	isNew   bool // the new passphrase of --change-passphrase
	stdin   *os.File
	stderr  *os.File
}

// ErrNoPassphrase means none could be obtained without a terminal.
var ErrNoPassphrase = errors.New("no passphrase available")

// get gives the passphrase. warn, when it is not nil, gets the warnings about
// the source: the environment variable, which anything that can read
// /proc sees, and a passphrase file that other users can read or write, as
// ssh warns for a key (doc/Security_Audit.eml, finding 8, and
// doc/Security_Audit_Pass_2.eml, finding 32).
func (p passphraseSource) get(warn func(string, ...any)) ([]byte, error) {
	switch {
	case p.file != "":
		return p.fromFile(warn)
	case p.env != "":
		if warn != nil {
			warn("%s-env exposes the passphrase to anything that can read this process's environment", p.option())
		}
		return p.fromEnv()
	default:
		return p.prompt()
	}
}

// maxPassphraseFileBytes bounds how much of --passphrase-file is read. A real
// passphrase fits on a short first line; capping the read stops a large file
// from allocating unbounded memory.
const maxPassphraseFileBytes = 64 << 10

// fromFile reads the first line of a regular file, which is the usual way to
// script this without putting the secret on a command line. The warning is
// about the file that it opened, so that the file it checks is the file it
// reads.
func (p passphraseSource) fromFile(warn func(string, ...any)) ([]byte, error) {
	f, err := os.Open(p.file)
	if err != nil {
		return nil, fmt.Errorf("reading the passphrase file: %w", err)
	}
	defer f.Close()
	// A directory is refused here: on NetBSD a read of a directory returns
	// its raw entries, and these bytes became the passphrase. Other
	// non-regular files (devices such as /dev/zero, pipes) are refused too.
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("reading the passphrase file: %w", err)
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("reading the passphrase file: %s is a directory", p.file)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("reading the passphrase file: %s is not a regular file", p.file)
	}
	if warn != nil {
		if w := passphraseFileExposure(f, p.file); w != "" {
			warn("%s", w)
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPassphraseFileBytes+1))
	if err != nil {
		zeroBytes(data)
		return nil, fmt.Errorf("reading the passphrase file: %w", err)
	}
	// First line only, newline stripped: an editor that appended one must not
	// change the key. Any bytes after the first line are zeroed before return
	// so callers do not leave tail secrets in memory.
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		zeroBytes(data[i:])
		data = data[:i]
	} else if len(data) > maxPassphraseFileBytes {
		zeroBytes(data)
		return nil, fmt.Errorf("reading the passphrase file: %s: first line exceeds %d bytes", p.file, maxPassphraseFileBytes)
	}
	if bytes.HasSuffix(data, []byte("\r")) {
		data[len(data)-1] = 0
		data = data[:len(data)-1]
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("%s is empty", p.file)
	}
	return data, nil
}

func (p passphraseSource) fromEnv() ([]byte, error) {
	v, ok := os.LookupEnv(p.env)
	if !ok {
		return nil, fmt.Errorf("the environment variable %s is not set", p.env)
	}
	if v == "" {
		return nil, fmt.Errorf("the environment variable %s is empty", p.env)
	}
	return []byte(v), nil
}

// readPasswordFn is readPassword; tests replace it to inspect zeroing of
// returned passphrase buffers on error paths.
var readPasswordFn = readPassword

// prompt reads from the terminal with echo off.
func (p passphraseSource) prompt() ([]byte, error) {
	in, errOut := p.stdin, p.stderr
	if in == nil {
		in = os.Stdin
	}
	if errOut == nil {
		errOut = os.Stderr
	}

	fd := int(in.Fd())
	if !term.IsTerminal(fd) {
		return nil, fmt.Errorf("%w: standard input is not a terminal; "+
			"use %s-file, or %s-env naming a variable", ErrNoPassphrase, p.option(), p.option())
	}

	label := "Passphrase"
	if p.isNew {
		label = "New passphrase"
	}
	// The prompt goes to stderr so that it cannot land in a redirected
	// listing or in extracted content.
	fmt.Fprint(errOut, label+": ")
	first, err := readPasswordFn(fd)
	fmt.Fprintln(errOut)
	if err != nil {
		zeroBytes(first)
		return nil, fmt.Errorf("reading the passphrase: %w", err)
	}
	if len(first) == 0 {
		return nil, errors.New("an empty passphrase cannot protect anything")
	}

	if p.confirm {
		fmt.Fprint(errOut, label+" (again): ")
		second, err := readPasswordFn(fd)
		fmt.Fprintln(errOut)
		if err != nil {
			zeroBytes(first)
			zeroBytes(second)
			return nil, fmt.Errorf("reading the passphrase: %w", err)
		}
		// A mistyped passphrase on create is unrecoverable: nothing else in
		// the program can tell you later what you meant to type.
		if !bytes.Equal(first, second) {
			zeroBytes(first)
			zeroBytes(second)
			return nil, errors.New("the two passphrases do not match")
		}
		zeroBytes(second)
	}
	return first, nil
}

// option is the start of the name of the options that give this passphrase.
func (p passphraseSource) option() string {
	if p.isNew {
		return "--new-passphrase"
	}
	return "--passphrase"
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
