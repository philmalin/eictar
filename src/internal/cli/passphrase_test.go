package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestPassphraseFromFile(t *testing.T) {
	dir := t.TempDir()

	for _, tc := range []struct {
		name    string
		content string
		want    string
	}{
		{"plain", "hunter2", "hunter2"},
		{"trailing newline", "hunter2\n", "hunter2"},
		{"crlf", "hunter2\r\n", "hunter2"},
		{"first line only", "hunter2\nignored\n", "hunter2"},
		{"spaces are significant", "  spaced  \n", "  spaced  "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, "pass")
			if err := os.WriteFile(p, []byte(tc.content), 0o600); err != nil {
				t.Fatalf("writing: %v", err)
			}
			got, err := passphraseSource{file: p}.get(nil)
			if err != nil {
				t.Fatalf("get: %v", err)
			}
			if string(got) != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPassphraseFileErrors(t *testing.T) {
	dir := t.TempDir()

	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, []byte("\n"), 0o600); err != nil {
		t.Fatalf("writing: %v", err)
	}
	if _, err := (passphraseSource{file: empty}).get(nil); err == nil {
		t.Error("an empty passphrase file was accepted")
	}
	if _, err := (passphraseSource{file: filepath.Join(dir, "missing")}).get(nil); !errors.Is(err, fs.ErrNotExist) ||
		!strings.Contains(err.Error(), "reading the passphrase file") {
		t.Errorf("a missing passphrase file: %v, want the error of the open", err)
	}
	// A directory opens, and is refused. On NetBSD its read does not fail: it
	// returns the raw entries, and these became the passphrase.
	if _, err := (passphraseSource{file: dir}).get(nil); err == nil ||
		!strings.Contains(err.Error(), "reading the passphrase file: "+dir+" is a directory") {
		t.Errorf("a directory as the passphrase file: %v, want it refused as a directory", err)
	}
	// A file that opens and whose read fails: on Linux, a read of
	// /proc/self/mem at offset 0 fails with EIO.
	if runtime.GOOS == "linux" {
		if _, err := (passphraseSource{file: "/proc/self/mem"}).get(nil); err == nil ||
			!strings.Contains(err.Error(), "reading the passphrase file: read /proc/self/mem") {
			t.Errorf("a file whose read fails: %v, want the error of the read", err)
		}
	}
	// Non-regular files such as /dev/null or /dev/zero must be refused.
	if runtime.GOOS != "windows" {
		if _, err := (passphraseSource{file: "/dev/null"}).get(nil); err == nil ||
			!strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("/dev/null as passphrase file: %v, want refusal as non-regular file", err)
		}
	}
	// A first line longer than maxPassphraseFileBytes is refused; one at the
	// exact limit is accepted.
	atLimit := filepath.Join(dir, "at-limit")
	if err := os.WriteFile(atLimit, bytes.Repeat([]byte("a"), maxPassphraseFileBytes), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := (passphraseSource{file: atLimit}).get(nil); err != nil || len(got) != maxPassphraseFileBytes {
		t.Errorf("file at limit: len=%d, err=%v", len(got), err)
	}
	tooLong := filepath.Join(dir, "too-long")
	if err := os.WriteFile(tooLong, bytes.Repeat([]byte("a"), maxPassphraseFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := (passphraseSource{file: tooLong}).get(nil); err == nil ||
		!strings.Contains(err.Error(), "first line exceeds") {
		t.Errorf("oversized passphrase line: %v, want limit error", err)
	}
	// Bytes after the first line (including \r\n) must be zeroed in the
	// backing buffer before returning.
	multi := filepath.Join(dir, "multi")
	if err := os.WriteFile(multi, []byte("secret\r\nsecond-line-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := passphraseSource{file: multi}.get(nil)
	if err != nil || string(got) != "secret" {
		t.Fatalf("multi-line file: %q, %v", got, err)
	}
	for i, b := range got[len(got):cap(got)] {
		if b != 0 {
			t.Fatalf("tail byte at offset %d was not zeroed: %#x", i, b)
		}
	}
}

func TestPassphraseFromEnv(t *testing.T) {
	t.Setenv("EICTAR_TEST_PASSPHRASE", "from the environment")

	got, err := passphraseSource{env: "EICTAR_TEST_PASSPHRASE"}.get(nil)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if string(got) != "from the environment" {
		t.Errorf("got %q", got)
	}

	if _, err := (passphraseSource{env: "EICTAR_TEST_UNSET"}).get(nil); err == nil {
		t.Error("an unset variable was accepted")
	}

	t.Setenv("EICTAR_TEST_EMPTY", "")
	if _, err := (passphraseSource{env: "EICTAR_TEST_EMPTY"}).get(nil); err == nil {
		t.Error("an empty variable was accepted")
	}
}

// TestPassphrasePromptNeedsATerminal: with no terminal the error must say how
// to supply one, rather than hanging on a pipe or reading a line of the data.
func TestPassphrasePromptNeedsATerminal(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	defer r.Close()
	defer w.Close()

	var stderr bytes.Buffer
	_ = stderr
	_, err = passphraseSource{stdin: r}.get(nil)
	if !errors.Is(err, ErrNoPassphrase) {
		t.Fatalf("error = %v, want ErrNoPassphrase", err)
	}
	for _, want := range []string{"--passphrase-file", "--passphrase-env"} {
		if !bytes.Contains([]byte(err.Error()), []byte(want)) {
			t.Errorf("error = %q, want it to mention %s", err, want)
		}
	}
}

// TestNewPassphraseNamesItsOwnOptions: the new passphrase of
// --change-passphrase has its own options, and the messages name them.
func TestNewPassphraseNamesItsOwnOptions(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	defer r.Close()
	defer w.Close()
	_, err = passphraseSource{stdin: r, isNew: true}.get(nil)
	if !errors.Is(err, ErrNoPassphrase) || !strings.Contains(err.Error(), "--new-passphrase-file") {
		t.Errorf("error = %v, want ErrNoPassphrase naming --new-passphrase-file", err)
	}
	src := passphraseSource{env: "V", isNew: true}
	var warned []string
	src.get(func(f string, a ...any) { warned = append(warned, fmt.Sprintf(f, a...)) })
	if len(warned) != 1 || !strings.Contains(warned[0], "--new-passphrase-env") {
		t.Errorf("warnings = %q, want one naming --new-passphrase-env", warned)
	}
}

func TestPassphraseWarnsAboutEnv(t *testing.T) {
	var warned []string
	warn := func(format string, args ...any) { warned = append(warned, format) }

	passphraseSource{env: "SOMEVAR"}.get(warn)
	if len(warned) != 1 {
		t.Errorf("--passphrase-env produced %d warnings, want 1", len(warned))
	}

	warned = nil
	p := filepath.Join(t.TempDir(), "p")
	if err := os.WriteFile(p, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	passphraseSource{file: p}.get(warn)
	if len(warned) != 0 {
		t.Errorf("--passphrase-file warned %d times, want 0", len(warned))
	}
}

// TestPassphraseFileThatOthersCanRead: a warning, as ssh gives for a key
// (doc/Security_Audit.eml, finding 8). Also when other users can write it:
// they can put a passphrase of their own in it, and there was no warning
// (doc/Security_Audit_Pass_2.eml, finding 32).
func TestPassphraseFileThatOthersCanRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has ACLs in place of modes; see TestPassphraseFileACL")
	}
	for _, tc := range []struct {
		mode os.FileMode
		can  string // what other users can do, or "" for no warning
	}{
		{0o600, ""}, {0o400, ""},
		{0o640, "read"}, {0o604, "read"}, {0o644, "read"},
		{0o620, "written"}, {0o602, "written"}, {0o622, "written"},
		{0o660, "read and written"}, {0o606, "read and written"},
	} {
		p := filepath.Join(t.TempDir(), "pass")
		os.WriteFile(p, []byte("x\n"), tc.mode)
		os.Chmod(p, tc.mode)
		var warned []string
		got, err := passphraseSource{file: p}.get(func(f string, a ...any) { warned = append(warned, fmt.Sprintf(f, a...)) })
		if err != nil || string(got) != "x" {
			t.Errorf("mode %04o: %q, %v", tc.mode, got, err)
		}
		want := fmt.Sprintf("%s can be %s by other users (mode %04o); chmod 600 it", p, tc.can, tc.mode)
		if (tc.can == "" && len(warned) != 0) || (tc.can != "" && (len(warned) != 1 || warned[0] != want)) {
			t.Errorf("mode %04o: warnings %q, want %q", tc.mode, warned, tc.can)
		}
	}
}
