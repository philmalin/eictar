package archive

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Tests of doc/Security_Audit_Pass_2.eml, finding 41, on Windows: a junction
// in the path of -f, and the access control list of a file that a create or
// a rewrite replaces.

// junction makes the junction link to the directory target. A user needs no
// privilege for it.
func junction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("mklink /J: %v: %s", err, out)
	}
}

// TestOwnJunctionIsFollowed: a junction of the caller is followed, as a
// link of the caller is.
func TestOwnJunctionIsFollowed(t *testing.T) {
	target := t.TempDir()
	link := filepath.Join(t.TempDir(), "j")
	junction(t, link, target)
	if _, err := CreateArchive(CreateConfig{
		Archive: filepath.Join(link, "a.ect"), Paths: []string{"t"}, BaseDir: mutTree(t).Root,
		Options: Options{Codec: "none"},
	}); err != nil {
		t.Fatalf("CreateArchive through the junction: %v", err)
	}
	if _, err := os.Stat(filepath.Join(target, "a.ect")); err != nil {
		t.Errorf("the archive is not in the target of the junction: %v", err)
	}
}

// enablePrivilege enables a privilege of the process, or skips the test.
func enablePrivilege(t *testing.T, name string) {
	t.Helper()
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token); err != nil {
		t.Skipf("OpenProcessToken: %v", err)
	}
	defer token.Close()
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr(name), &luid); err != nil {
		t.Skipf("LookupPrivilegeValue(%s): %v", name, err)
	}
	privs := windows.Tokenprivileges{PrivilegeCount: 1}
	privs.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	err := windows.AdjustTokenPrivileges(token, false, &privs, uint32(unsafe.Sizeof(privs)), nil, nil)
	if err != nil { // ERROR_NOT_ALL_ASSIGNED too: the process does not hold it
		t.Skipf("enabling %s: %v", name, err)
	}
}

// setOwner makes sid the owner of the reparse point at path, and not of its
// target. Only a process with SeRestorePrivilege can give a file another
// owner than itself.
func setOwner(t *testing.T, path, sid string) {
	t.Helper()
	enablePrivilege(t, "SeRestorePrivilege")
	owner, err := windows.StringToSid(sid)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(path), windows.WRITE_OWNER|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Skipf("opening %s to change its owner: %v", path, err)
	}
	defer windows.CloseHandle(h)
	if err := windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, owner, nil, nil, nil); err != nil {
		t.Skipf("setting the owner of %s: %v", path, err)
	}
}

// TestJunctionOfAnotherUserIsRefused: a junction that another user owns, in
// a directory that the caller owns, is not followed. The error names it, and
// nothing is written in its target. Before, each junction was followed, so
// another user who can write a directory in the path of -f could send the
// archive to a place of their choice.
func TestJunctionOfAnotherUserIsRefused(t *testing.T) {
	target := t.TempDir()
	link := filepath.Join(t.TempDir(), "j")
	junction(t, link, target)
	setOwner(t, link, "S-1-5-19") // LOCAL SERVICE: not the caller, the system or the owner of the directory
	archivePath := filepath.Join(link, "a.ect")
	_, err := CreateArchive(CreateConfig{
		Archive: archivePath, Paths: []string{"t"}, BaseDir: mutTree(t).Root, Options: Options{Codec: "none"},
	})
	if !errors.Is(err, ErrUnsafeLink) {
		t.Errorf("CreateArchive = %v, want %v", err, ErrUnsafeLink)
	}
	if entries, _ := os.ReadDir(target); len(entries) != 0 {
		t.Errorf("the target of the junction holds %d entries", len(entries))
	}
}

// TestNestedJunctionIsChecked: a caller-owned junction pointing to another
// junction that mayFollowLink refuses must be refused during single-pass
// resolution, even though the nested junction is not in the path as typed
// (doc/gemini-review.eml S1). Uses a mayFollowLink hook so it runs on Windows
// CI without requiring SeRestorePrivilege.
func TestNestedJunctionIsChecked(t *testing.T) {
	target := t.TempDir()
	mid := t.TempDir()
	inner := filepath.Join(mid, "inner")
	junction(t, inner, target)
	outer := filepath.Join(t.TempDir(), "outer")
	junction(t, outer, inner)

	saved := mayFollowLink
	t.Cleanup(func() { mayFollowLink = saved })
	mayFollowLink = func(link string, fi fs.FileInfo) bool {
		if filepath.Clean(link) == filepath.Clean(inner) {
			return false
		}
		return saved(link, fi)
	}

	archivePath := filepath.Join(outer, "a.ect")
	_, err := CreateArchive(CreateConfig{
		Archive: archivePath, Paths: []string{"t"}, BaseDir: mutTree(t).Root, Options: Options{Codec: "none"},
	})
	if !errors.Is(err, ErrUnsafeLink) {
		t.Errorf("CreateArchive = %v, want %v", err, ErrUnsafeLink)
	}
	if entries, _ := os.ReadDir(target); len(entries) != 0 {
		t.Errorf("the target of the nested junction holds %d entries", len(entries))
	}
}

// TestJunctionLoopIsRefused: a cycle of junctions stops at maxLinks.
func TestJunctionLoopIsRefused(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	b := filepath.Join(dir, "b")
	junction(t, a, b)
	junction(t, b, a)
	if _, err := resolveArchive(filepath.Join(a, "x.ect")); !errors.Is(err, errTooManyLinks) {
		t.Errorf("resolveArchive(loop) = %v, want %v", err, errTooManyLinks)
	}
}

// dacl gives the DACL of the file at path in the SDDL form.
func dacl(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}

// setDACL gives the file at path the DACL of sddl, protected or not.
func setDACL(t *testing.T, path, sddl string, protected bool) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	if protected {
		info = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, info, nil, nil, d, nil); err != nil {
		t.Fatal(err)
	}
}

// TestRewriteAndCreateKeepTheACL: a compact, and a create that replaces the
// caller's own archive, give the new file the DACL of the old one: an
// explicit entry, with the entries that it inherits, and a protected DACL.
// Before, the new file got the DACL that the directory gives to new files.
func TestRewriteAndCreateKeepTheACL(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := user.User.Sid.String()
	for _, c := range []struct {
		name      string
		sddl      string
		protected bool
	}{
		// BUILTIN\Users may read, with the entries of the directory.
		{"explicit", "D:(A;;FR;;;S-1-5-32-545)", false},
		// Only the caller, and nothing from the directory.
		{"protected", "D:(A;;FA;;;" + me + ")", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			archivePath := mkArchive(t, mutTree(t), false, "t")
			setDACL(t, archivePath, c.sddl, c.protected)
			want := dacl(t, archivePath)

			if _, err := CompactArchive(CompactConfig{Archive: archivePath, Recompress: &RecompressConfig{Codec: "none"}}); err != nil {
				t.Fatal(err)
			}
			if got := dacl(t, archivePath); got != want {
				t.Errorf("after a compact, the DACL is %s, want %s", got, want)
			}

			if _, err := CreateArchive(CreateConfig{
				Archive: archivePath, Paths: []string{"t"}, BaseDir: mutTree(t).Root, Options: Options{Codec: "none"},
			}); err != nil {
				t.Fatal(err)
			}
			if got := dacl(t, archivePath); got != want {
				t.Errorf("after a create, the DACL is %s, want %s", got, want)
			}
		})
	}
}
