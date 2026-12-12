package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/philmalin/eictar/src/internal/archive"
	"github.com/philmalin/eictar/src/internal/crypt"
)

// TestBadKDFOptionsAreUsageErrorsBeforeAnyPrompt: a bad --kdf-threads or
// --kdf-memory exits 2 before the passphrase is read. The passphrase file
// does not exist, so a run that got as far as the prompt would fail on it.
func TestBadKDFOptionsAreUsageErrorsBeforeAnyPrompt(t *testing.T) {
	dir, archivePath := opsTree(t)
	missing := filepath.Join(dir, "no-such-file")
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"create, threads 0", []string{"-cef", filepath.Join(dir, "n.ect"), "-C", dir, "--passphrase-file", missing, "--kdf-threads", "0", "t"}, "--kdf-threads"},
		{"create, memory 1", []string{"-cef", filepath.Join(dir, "n.ect"), "-C", dir, "--passphrase-file", missing, "--kdf-memory", "1", "t"}, "memory must be at least"},
		{"create, memory over the limit", []string{"-cef", filepath.Join(dir, "n.ect"), "-C", dir, "--passphrase-file", missing, "--kdf-memory", "4194305", "t"}, "--kdf-memory"},
		{"encrypt-archive, threads 0", []string{"--encrypt-archive", "-f", archivePath, "--passphrase-file", missing, "--kdf-threads", "0"}, "--kdf-threads"},
		{"encrypt-archive, memory 1", []string{"--encrypt-archive", "-f", archivePath, "--passphrase-file", missing, "--kdf-memory", "1"}, "memory must be at least"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, _, stderr := runCLI(append([]string{"--no-config"}, tc.args...)...)
			if code != ExitUsage || !strings.Contains(stderr, tc.want) || strings.Contains(stderr, "passphrase file") {
				t.Errorf("exit %d, %q; want exit %d naming %q", code, stderr, ExitUsage, tc.want)
			}
		})
	}
}

// TestChangePassphraseBadKDFLeavesTheArchive: the archive is the same after a
// refused change, and a combination with the archive's own value is exit 2.
func TestChangePassphraseBadKDFLeavesTheArchive(t *testing.T) {
	dir, _ := opsTree(t)
	pass := filepath.Join(dir, "pass")
	if err := os.WriteFile(pass, []byte("correct horse\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(dir, "e.ect")
	if code, _, stderr := runCLI(append([]string{"--no-config", "-cef", archivePath, "-C", dir, "--passphrase-file", pass, "t"}, kdfFast...)...); code != ExitOK {
		t.Fatalf("create: exit %d: %s", code, stderr)
	}
	before, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "no-such-file")
	for _, args := range [][]string{
		{"--kdf-threads", "0"},
		{"--kdf-memory", "0"},
		// The archive has 1 thread, so 4 KiB is too little for it.
		{"--kdf-memory", "4"},
	} {
		code, _, stderr := runCLI(append([]string{"--no-config", "--change-passphrase", "-f", archivePath,
			"--passphrase-file", pass, "--new-passphrase-file", missing}, args...)...)
		if code != ExitUsage {
			t.Errorf("%v: exit %d, %s; want %d", args, code, stderr, ExitUsage)
		}
	}
	after, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Error("the archive changed")
	}
}

// TestUnaffordableKDFIsRefusedBeforeThePrompt: when this machine cannot afford
// the memory, create -e and --encrypt-archive exit 2 with that message, and
// do not read the passphrase file, which does not exist.
func TestUnaffordableKDFIsRefusedBeforeThePrompt(t *testing.T) {
	dir, archivePath := opsTree(t)
	missing := filepath.Join(dir, "no-such-file")
	saved := checkKDF
	t.Cleanup(func() { checkKDF = saved })
	checkKDF = func(crypt.KDFParams) error {
		return &archive.KDFError{Err: errors.New("deriving the key needs too much")}
	}
	for _, args := range [][]string{
		{"-cef", filepath.Join(dir, "n.ect"), "-C", dir, "--passphrase-file", missing, "t"},
		{"--encrypt-archive", "-f", archivePath, "--passphrase-file", missing},
	} {
		code, _, stderr := runCLI(append([]string{"--no-config"}, args...)...)
		if code != ExitUsage || !strings.Contains(stderr, "needs too much") || strings.Contains(stderr, "passphrase file") {
			t.Errorf("%v: exit %d, %q; want exit %d with the KDF message", args, code, stderr, ExitUsage)
		}
	}
}
