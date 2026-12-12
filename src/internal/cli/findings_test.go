package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/philmalin/eictar/src/internal/crypt"
	"github.com/philmalin/eictar/src/internal/format"
)

// Tests of the findings of doc/Security_Audit_Pass_2.eml that the command
// line fixes.

// withNewIndex adds a generation to the plain archive at path, whose index
// is the index of the last generation after change. It writes as an append
// does: the new index, then a new trailer, after the old trailer. The
// writer of eictar refuses a crafted index, so a test makes one so.
func withNewIndex(t *testing.T, path string, change func(*format.Index)) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var hdr format.Header
	if err := hdr.UnmarshalBinary(b[:format.HeaderSize]); err != nil {
		t.Fatal(err)
	}
	var tr format.Trailer
	if err := tr.UnmarshalBinary(b); err != nil {
		t.Fatal(err)
	}
	ix, err := format.DecodeIndex(b[tr.IndexOffset:tr.IndexOffset+tr.IndexLength], tr.Flags, nil)
	if err != nil {
		t.Fatal(err)
	}
	change(ix)
	ix.Generation = tr.Generation + 1
	enc, err := ix.Encode(format.EncodeOptions{Compress: true, Digest: func(b []byte) [format.DigestSize]byte {
		return crypt.IndexDigest(nil, hdr.ArchiveUUID, ix.Generation, b)
	}})
	if err != nil {
		t.Fatal(err)
	}
	next := format.Trailer{
		VersionMajor: tr.VersionMajor, VersionMinor: tr.VersionMinor, Flags: enc.Flags,
		Generation: ix.Generation, IndexOffset: uint64(len(b)), IndexLength: uint64(len(enc.Bytes)),
		PrevIndexOffset: tr.IndexOffset, LiveMembers: uint64(ix.LiveCount()), IndexDigest: enc.Digest,
	}
	tb, err := next.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(append(b, enc.Bytes...), tb...), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Finding 43: an archive that names a codec that this build does not have
// is too new or damaged, exit 3, as design.eml 10.7 says. It gave exit 4,
// the code of an I/O error. A codec name from the user stays a usage error.
func TestUnknownCodecInTheArchiveIsExit3(t *testing.T) {
	dir, archivePath := opsTree(t)
	withNewIndex(t, archivePath, func(ix *format.Index) {
		for i := range ix.Codecs {
			ix.Codecs[i].Name = "nosuch"
		}
	})
	for _, op := range [][]string{
		{"--no-config", "-xf", archivePath, "-C", t.TempDir()},
		{"--no-config", "--verify", "-f", archivePath},
	} {
		code, _, stderr := runCLI(op...)
		if code != ExitCorrupt || !strings.Contains(stderr, `unknown codec "nosuch"`) {
			t.Errorf("%v: exit %d, %q; want exit %d for the unknown codec", op[1:], code, stderr, ExitCorrupt)
		}
	}
	code, _, stderr := runCLI("--no-config", "-cf", archivePath+"2", "-C", dir, "-Z", "nosuch", "t")
	if code != ExitUsage {
		t.Errorf("-Z nosuch: exit %d, %q; want %d", code, stderr, ExitUsage)
	}
}

// Finding 25: --info escapes the codec names and parameters of the catalog
// on a terminal, as the listing escapes member names (finding 12 of the
// first review). It wrote them as they are, also an entry that no member
// uses, so an archive could clear the screen and set the window title.
func TestInfoEscapesTheCatalogOnATerminal(t *testing.T) {
	_, archivePath := opsTree(t)
	withNewIndex(t, archivePath, func(ix *format.Index) {
		ix.Codecs[0].Name += "\x1b[2J"
		ix.Codecs = append(ix.Codecs, format.CodecSpec{Name: "x\x1b]0;pwned\x07", Params: map[string]any{"p\x1b": "v\u009b"}})
	})
	forceTerminal(t, true)
	code, out, stderr := runCLI("--no-config", "--info", "-f", archivePath)
	if code != ExitOK || strings.ContainsAny(out, "\x1b\x07\u009b") || !strings.Contains(out, `zstd\x1b[2J`) ||
		!strings.Contains(out, `x\x1b]0;pwned\x07`) {
		t.Errorf("--info on a terminal: exit %d, %q, %q; want the catalog escaped", code, out, stderr)
	}
	forceTerminal(t, false)
	if _, out, _ := runCLI("--no-config", "--info", "-f", archivePath); !strings.Contains(out, "zstd\x1b[2J") {
		t.Errorf("--info to a file: %q, want the catalog as it is", out)
	}
}

// fullDisk is an output that takes room bytes, then fails one write, as a
// full disk does. After that it takes each write again, as a disk where
// space was freed: the program must not write a part after a hole.
type fullDisk struct {
	room   int
	failed bool
	got    bytes.Buffer
}

var errFull = errors.New("no space left on device")

func (d *fullDisk) Write(p []byte) (int, error) {
	if !d.failed && len(p) > d.room {
		d.failed = true
		n := d.room
		d.got.Write(p[:n])
		return n, errFull
	}
	if !d.failed {
		d.room -= len(p)
	}
	return d.got.Write(p)
}

// Finding 31: a failed write of the output gives exit 4, the code of an I/O
// error. -t, -tv, --info, the summary of --verify and the list of -n
// ignored the error of each write, and gave exit 0: a script kept a short
// manifest as correct.
func TestAFailedWriteOfTheOutputIsExit4(t *testing.T) {
	dir, archivePath := opsTree(t)
	for _, argv := range [][]string{
		{"-tf", archivePath},
		{"-tvf", archivePath},
		{"--info", "-f", archivePath},
		{"--verify", "-f", archivePath},
		{"-cnf", filepath.Join(dir, "b.ect"), "-C", dir, "t"},
	} {
		for _, room := range []int{0, 10} {
			t.Run(fmt.Sprintf("%v, %d bytes", argv[0], room), func(t *testing.T) {
				var full bytes.Buffer
				if code := Run(append([]string{"--no-config"}, argv...), &full, &bytes.Buffer{}); code != ExitOK || full.Len() <= room {
					t.Fatalf("with room: exit %d, %d bytes of output", code, full.Len())
				}
				out := &fullDisk{room: room}
				var stderr bytes.Buffer
				code := Run(append([]string{"--no-config"}, argv...), out, &stderr)
				if code != ExitIO || !strings.Contains(stderr.String(), "writing the output: "+errFull.Error()) {
					t.Errorf("exit %d, %q; want exit %d for the failed write", code, stderr.String(), ExitIO)
				}
				if out.got.String() != full.String()[:room] {
					t.Errorf("wrote %q after the failure, want only %q", out.got.String(), full.String()[:room])
				}
			})
		}
	}
}

// osFile looks through the outputWriter of Run, so that a terminal is still
// a terminal: the escape of names and the meter depend on it.
func TestOSFileLooksThroughTheOutputWriter(t *testing.T) {
	for _, w := range []io.Writer{os.Stdout, &outputWriter{w: os.Stdout}} {
		if f, ok := osFile(w); !ok || f != os.Stdout {
			t.Errorf("osFile(%T) = %v, %v; want os.Stdout", w, f, ok)
		}
	}
	if _, ok := osFile(&outputWriter{w: &bytes.Buffer{}}); ok {
		t.Error("osFile of a buffer is a file")
	}
	// A file that is not a terminal is not one through the outputWriter.
	f, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, w := range []io.Writer{f, &outputWriter{w: f}, &bytes.Buffer{}} {
		if isTerminal(w) {
			t.Errorf("isTerminal(%T) of a file or a buffer", w)
		}
	}
}

// Finding 26: -e on an operation on an existing archive says that the
// archive must be encrypted, and a plaintext archive is refused with exit 3
// before the operation reads or writes anything. -e was a usage error there,
// so at a terminal an append to a plaintext archive put in the place of an
// encrypted one stored the new files in the clear, with exit 0.
func TestEncryptRefusesAPlaintextArchive(t *testing.T) {
	dir, archivePath := opsTree(t)
	pass := filepath.Join(dir, "pass")
	if err := os.WriteFile(pass, []byte("battery staple\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, argv := range [][]string{
		{"-rf", archivePath, "-C", dir, "t"},
		{"-uf", archivePath, "-C", dir, "t"},
		{"-nrf", archivePath, "-C", dir, "t"},
		{"-tf", archivePath},
		{"-xf", archivePath, "-C", t.TempDir()},
		{"--delete", "-f", archivePath, "t/a.txt"},
		{"--compact", "-f", archivePath},
		{"--verify", "-f", archivePath},
		{"--repair", "-f", archivePath},
		{"--info", "-f", archivePath},
		{"--change-passphrase", "-f", archivePath, "--new-passphrase-file", pass},
		{"--diff", "-f", archivePath, "-C", dir},
		{"--diff-extract", "-f", archivePath, "-C", dir},
	} {
		code, out, stderr := runCLI(append([]string{"--no-config", "-e"}, argv...)...)
		if code != ExitCorrupt || !strings.Contains(stderr, "the archive is not encrypted") || out != "" {
			t.Errorf("-e %v: exit %d, %q, %q; want exit %d and no output", argv, code, out, stderr, ExitCorrupt)
		}
	}
	if after, _ := os.ReadFile(archivePath); !bytes.Equal(after, before) {
		t.Error("an operation with -e changed the plaintext archive")
	}

	// An encrypted archive works with -e.
	enc := filepath.Join(dir, "e.ect")
	if code, _, stderr := runCLI(append([]string{"--no-config", "-cef", enc, "-C", dir, "--passphrase-file", pass, "t"}, kdfFast...)...); code != ExitOK {
		t.Fatalf("create: exit %d, %s", code, stderr)
	}
	if code, out, stderr := runCLI("--no-config", "-etf", enc, "--passphrase-file", pass); code != ExitOK || !strings.Contains(out, "t/a.txt") {
		t.Errorf("-e -t of an encrypted archive: exit %d, %q, %q", code, out, stderr)
	}
}

// Finding 26: encrypt = true in a configuration file says "my archives are
// encrypted": -c encrypts, and the operations on an existing archive refuse
// a plaintext one. --encrypt=false turns it off for one run, and
// --encrypt-archive, whose archive is plaintext, ignores it.
func TestEncryptInTheConfigurationRefusesAPlaintextArchive(t *testing.T) {
	dir, archivePath := opsTree(t)
	pass := filepath.Join(dir, "pass")
	if err := os.WriteFile(pass, []byte("battery staple\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := writeConfig(t, filepath.Join(t.TempDir(), "config"), "encrypt = true\n")
	if code, _, stderr := runCLI("--config", cfg, "-tf", archivePath); code != ExitCorrupt ||
		!strings.Contains(stderr, "the archive is not encrypted") {
		t.Errorf("-t with encrypt = true: exit %d, %q; want exit %d", code, stderr, ExitCorrupt)
	}
	if code, _, stderr := runCLI("--config", cfg, "--encrypt=false", "-tf", archivePath); code != ExitOK {
		t.Errorf("-t with encrypt = true and --encrypt=false: exit %d, %q", code, stderr)
	}
	if code, _, stderr := runCLI(append([]string{"--config", cfg, "--encrypt-archive", "-f", archivePath, "--passphrase-file", pass}, kdfFast...)...); code != ExitOK {
		t.Errorf("--encrypt-archive with encrypt = true: exit %d, %q", code, stderr)
	}
	if code, _, stderr := runCLI("--config", cfg, "-tf", archivePath, "--passphrase-file", pass); code != ExitOK {
		t.Errorf("-t of the encrypted archive with encrypt = true: exit %d, %q", code, stderr)
	}
}

// TestExitCodeOfWriterRefusal: a limit that the writer refuses is exit 4, as
// it is no damage; the same errors from a reader are exit 3.
func TestExitCodeOfWriterRefusal(t *testing.T) {
	for _, base := range []error{format.ErrIndexTooLarge, format.ErrCorruptIndex} {
		refused := format.WriterRefusal(fmt.Errorf("too many: %w", base))
		if got := exitCodeFor(refused); got != ExitIO {
			t.Errorf("writer refusal of %v: exit %d, want %d", base, got, ExitIO)
		}
		if got := exitCodeFor(fmt.Errorf("reading: %w", base)); got != ExitCorrupt {
			t.Errorf("reader error %v: exit %d, want %d", base, got, ExitCorrupt)
		}
	}
}
