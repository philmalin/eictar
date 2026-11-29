//go:build unix

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// ownedBy is a FileInfo with another owner.
type ownedBy struct {
	os.FileInfo
	st syscall.Stat_t
}

func (o ownedBy) Sys() any { return &o.st }

// TestConfigOwner: a file of the user or of root is used, and one of any
// other user is refused.
func TestConfigOwner(t *testing.T) {
	p := filepath.Join(t.TempDir(), "rc")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	st := *fi.Sys().(*syscall.Stat_t)
	for uid, refused := range map[int]bool{os.Geteuid(): false, 0: false, os.Geteuid() + 4242: true} {
		st.Uid = uint32(uid)
		err := checkConfigOwner(nil, ownedBy{fi, st})
		if (err != nil) != refused || (err != nil && !strings.Contains(err.Error(), "not by you")) {
			t.Errorf("uid %d: %v; refused: %v", uid, err, refused)
		}
	}
}

// TestPassphraseFileOwner: a passphrase file of the user or of root gives
// no warning, and one of another user does: that user can put a passphrase
// of their own in it, and then read the archives
// (doc/Security_Audit_Pass_2.eml, finding 32).
func TestPassphraseFileOwner(t *testing.T) {
	p := filepath.Join(t.TempDir(), "pass")
	if err := os.WriteFile(p, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	st := *fi.Sys().(*syscall.Stat_t)
	for uid, warn := range map[int]bool{os.Geteuid(): false, 0: false, os.Geteuid() + 4242: true} {
		st.Uid = uint32(uid)
		w := passphraseExposure(ownedBy{fi, st}, p)
		if (w != "") != warn || (warn && !strings.Contains(w, "not by you or root")) {
			t.Errorf("uid %d: warning %q, want one: %v", uid, w, warn)
		}
	}
}
