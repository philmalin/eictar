package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

// TestCreateChecksPathsBeforePassphrase: a path that is not there stops the
// run before the passphrase is read. The passphrase file here does not exist,
// so a run that read it first would report that file.
func TestCreateChecksPathsBeforePassphrase(t *testing.T) {
	dir := t.TempDir()
	var stdout, stderr bytes.Buffer
	code := Run([]string{"--no-config", "-cef", filepath.Join(dir, "a.ect"), "--passphrase-file", filepath.Join(dir, "none"),
		"-C", dir, "Site_Visit"}, &stdout, &stderr)
	msg := stderr.String()
	if code != ExitIO || !strings.Contains(msg, "stat "+filepath.Join(dir, "Site_Visit")+": ") ||
		strings.Contains(msg, "statat") || strings.Contains(msg, "passphrase") {
		t.Errorf("exit %d, stderr %q", code, msg)
	}
}
