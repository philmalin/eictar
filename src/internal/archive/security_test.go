package archive

import (
	"cmp"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/philmalin/eictar/src/internal/codec"
	"github.com/philmalin/eictar/src/internal/format"
	"github.com/philmalin/eictar/src/internal/fsutil"
	"github.com/philmalin/eictar/src/internal/meta"
	"github.com/philmalin/eictar/src/internal/testutil"
)

// Regression tests of doc/Security_Audit.eml, one for each finding.

// Finding 1: privileged attributes - security.capability gives a program
// privilege - are restored only as root and only with -p. ACLs need root or
// -p.
func TestXattrPolicy(t *testing.T) {
	none, p := RestoreOptions{}, RestoreOptions{Permissions: true}
	for _, tc := range []struct {
		name  string
		class meta.XattrClass
		o     RestoreOptions
		root  bool
		want  int
	}{
		{"privileged, root, no -p", meta.XattrPrivileged, none, true, xattrWithhold},
		{"privileged, root, -p", meta.XattrPrivileged, p, true, xattrRestore},
		{"privileged, user, -p", meta.XattrPrivileged, p, false, xattrSkip},
		{"privileged, root, -p, --no-xattrs", meta.XattrPrivileged, RestoreOptions{Permissions: true, NoXattrs: true}, true, xattrSkip},
		{"ACL, user, no -p", meta.XattrACL, none, false, xattrWithhold},
		{"ACL, user, -p", meta.XattrACL, p, false, xattrRestore},
		{"ACL, root", meta.XattrACL, none, true, xattrRestore},
		{"ACL, --no-acls", meta.XattrACL, RestoreOptions{Permissions: true, NoACLs: true}, true, xattrSkip},
		{"user attribute", meta.XattrUser, none, false, xattrRestore},
		{"user attribute, --no-xattrs", meta.XattrUser, RestoreOptions{NoXattrs: true}, false, xattrSkip},
	} {
		if got := xattrPolicy(tc.class, tc.o, tc.root); got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
	}
	if meta.ClassifyXattr("security.capability") != meta.XattrPrivileged {
		t.Error("security.capability is not privileged")
	}
}

// Finding 2: a member "." would apply its mode - and its owner, under
// --preserve-owner as root - to the destination itself.
func TestExtractDoesNotChangeTheDestination(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crafted.ect")
	w, err := Create(path, Options{Codec: "none"})
	if err != nil {
		t.Fatal(err)
	}
	w.index.Members = append(w.index.Members, format.Member{
		ID: 1, Generation: 1, Path: ".", Type: format.TypeDir, Mode: 0o777, Codec: format.NoCodec, MTimeNanos: 1,
	})
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "dest")
	if err := os.Mkdir(dest, 0o750); err != nil {
		t.Fatal(err)
	}
	// Windows has no mode bits: a directory reads back as 0777. The member
	// must not change the read-only attribute either.
	before := mustStat(t, dest).Mode().Perm()
	rep := &recordingReporter{}
	if _, err := Extract(ExtractConfig{Archive: path, Destination: dest, Reporter: rep}); err != nil {
		t.Fatal(err)
	}
	if got := mustStat(t, dest).Mode().Perm(); got != before {
		t.Errorf("the destination became %o; want it unchanged at %o", got, before)
	}
	if len(rep.warnings) != 1 || !strings.Contains(rep.warnings[0], "root of its tree") {
		t.Errorf("warnings %q", rep.warnings)
	}
}

// Finding 3: a regular file that becomes a symbolic link, or another file,
// after the walk is not archived.
func TestOpenWalkedRefusesASwap(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "f")
	secret := filepath.Join(dir, "secret")
	os.WriteFile(file, []byte("mine"), 0o644)
	os.WriteFile(secret, []byte("not mine"), 0o600)
	walked := func() entry {
		fi, err := os.Lstat(file)
		if err != nil {
			t.Fatal(err)
		}
		pinIdentity(fi) // as the walk does
		return entry{Src: file, Info: fi}
	}

	e := walked()
	f, err := openWalked(e)
	if err != nil {
		t.Fatalf("the file as walked: %v", err)
	}
	f.Close()

	os.Remove(file)
	os.Symlink(secret, file)
	if f, err := openWalked(e); err == nil {
		f.Close()
		t.Error("a symbolic link put there after the walk was followed")
	}

	// A hardlink to the secret: a regular file, but another inode.
	os.Remove(file)
	if err := os.Link(secret, file); err != nil {
		t.Fatal(err)
	}
	if f, err := openWalked(e); !errors.Is(err, errChangedDuringWalk) {
		if f != nil {
			f.Close()
		}
		t.Errorf("a hardlink to another file at the path: %v, want errChangedDuringWalk", err)
	}

	// Another new file. The walked file is moved aside, not removed: Linux,
	// NetBSD and OpenBSD give a freed inode number to the next file at once,
	// and a new file with the walked inode is the same file to this check.
	// That is safe: such a file is only content that someone could have
	// written into the walked file.
	os.Remove(file)
	os.WriteFile(file, []byte("mine again"), 0o644)
	e = walked()
	os.Rename(file, file+".aside")
	os.WriteFile(file, []byte("another"), 0o644)
	if f, err := openWalked(e); !errors.Is(err, errChangedDuringWalk) {
		if f != nil {
			f.Close() // Windows cannot remove the temporary directory with it open
		}
		t.Errorf("another file at the path: %v, want errChangedDuringWalk", err)
	}
}

// TestWalkPinsTheIdentityOfANamedPath: a path named on the command line is
// read with os.Lstat. On Windows, its FileInfo got the identity of the file
// at the path when openWalked compared it, not when the walk read it. So a
// file put there after the walk was archived as the walked file.
func TestWalkPinsTheIdentityOfANamedPath(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "f")
	os.WriteFile(file, []byte("walked"), 0o644)

	var walked []entry
	wk := newWalker(walkOptions{baseDir: dir, afterLstat: func(src string) {
		// After the lstat, another file takes the path.
		os.Rename(src, src+".aside")
		os.WriteFile(src, []byte("put there later"), 0o644)
	}}, func(e entry) error {
		walked = append(walked, e)
		return nil
	})
	if err := wk.walk(nil, "", file, "f", true); err != nil {
		t.Fatal(err)
	}
	if len(walked) != 1 {
		t.Fatalf("walked %d entries, want 1", len(walked))
	}
	f, err := openWalked(walked[0])
	if f != nil {
		f.Close()
	}
	if !errors.Is(err, errChangedDuringWalk) {
		t.Errorf("a file put at the path after the walk: %v, want errChangedDuringWalk", err)
	}
}

// Finding 3, end to end: a create does not store the target of a link that
// took the place of a file.
func TestCreateSkipsAFileThatBecameALink(t *testing.T) {
	tree := testutil.NewTree(t)
	tree.Text("f", 0o644, "mine")
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte("the secret"), 0o600)
	fi, _ := os.Lstat(filepath.Join(tree.Root, "f"))
	os.Remove(filepath.Join(tree.Root, "f"))
	os.Symlink(secret, filepath.Join(tree.Root, "f"))
	c := &capturer{}
	err := c.submitFile(format.Member{}, entry{Src: filepath.Join(tree.Root, "f"), Info: fi})
	if err == nil {
		t.Fatal("a link that replaced a walked file was archived")
	}
}

// Finding 4: -f through a link that another user planted in a sticky
// directory is refused, and a link of one's own is followed.
func TestResolveArchiveFollowsOwnLinks(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0o1777) // sticky and world-writable, as /tmp
	target := filepath.Join(t.TempDir(), "real.ect")
	link := filepath.Join(dir, "backup.ect")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveArchive(link); err != nil {
		t.Errorf("a link of one's own: %v", err)
	}
	if _, err := resolveArchive(filepath.Join(dir, "none.ect")); err != nil {
		t.Errorf("a path that does not exist: %v", err)
	}
}

// Finding 5: without -p, a mode that the archive gives is less the umask.
func TestExtractAppliesTheUmask(t *testing.T) {
	if meta.IsRoot() {
		t.Skip("root keeps the recorded modes, as tar does")
	}
	umask := meta.Umask()
	if umask&0o022 == 0 {
		t.Skipf("the umask %03o does not remove write for others", umask)
	}
	tree := testutil.NewTree(t)
	tree.Dir("d", 0o777).Text("d/f", 0o666, "x")
	archive := createWith(t, tree, false, false, "d")

	for _, p := range []bool{false, true} {
		dest := t.TempDir()
		if _, err := Extract(ExtractConfig{Archive: archive, Destination: dest,
			Restore: RestoreOptions{Permissions: p}}); err != nil {
			t.Fatal(err)
		}
		f, d := mustStat(t, filepath.Join(dest, "d/f")).Mode().Perm(), mustStat(t, filepath.Join(dest, "d")).Mode().Perm()
		wantF, wantD := os.FileMode(0o666), os.FileMode(0o777)
		if !p {
			wantF, wantD = wantF&^os.FileMode(umask), wantD&^os.FileMode(umask)
		}
		if f != wantF || d != wantD {
			t.Errorf("-p=%v: file %o and directory %o, want %o and %o", p, f, d, wantF, wantD)
		}
	}
}

// swapForLink puts a symbolic link to target in the place of the directory
// dir, as a user who can write its parent can do while a walk runs.
func swapForLink(t *testing.T, dir, target string) {
	t.Helper()
	if err := os.Rename(dir, dir+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, dir); err != nil {
		t.Fatal(err)
	}
}

// Finding 11: a directory that becomes a link between the walk's lstat and
// its read is not entered. Before the fix, the walk read the directory that
// the link pointed to, and a backup by root stored the files of another user
// under the attacker's names.
func TestWalkRefusesADirectoryThatBecameALink(t *testing.T) {
	tree := testutil.NewTree(t)
	tree.Text("tree/d/mine", 0o644, "mine")
	outside := testutil.NewTree(t)
	outside.Text("secret", 0o600, "the secret")

	var stored []string
	var failed []error
	wk := newWalker(walkOptions{
		baseDir: tree.Root,
		onError: func(_ string, err error) error { failed = append(failed, err); return nil },
		afterLstat: func(src string) {
			if src == tree.Path("tree/d") {
				swapForLink(t, src, outside.Root)
			}
		},
	}, func(e entry) error {
		stored = append(stored, e.Stored)
		return nil
	})
	if err := wk.Walk("tree"); err != nil {
		t.Fatal(err)
	}
	for _, p := range stored {
		if p == "tree/d/secret" || p == "tree/d" {
			t.Errorf("walked %q: the walk followed the link that took the place of tree/d", p)
		}
	}
	if len(failed) != 1 || !errors.Is(failed[0], errChangedDuringWalk) {
		t.Errorf("failures %v, want one errChangedDuringWalk for tree/d", failed)
	}
}

// Finding 11, the other window: the directory becomes a link after the walk
// opened it, between two of its entries. The entries after the swap are
// still found, opened and read through the directory that the walk holds, so
// they are the files of the tree, not of the link's target.
func TestWalkHoldsTheDirectoryItOpened(t *testing.T) {
	tree := testutil.NewTree(t)
	tree.Text("tree/d/a", 0o644, "mine a").Text("tree/d/b", 0o644, "mine b")
	outside := testutil.NewTree(t)
	outside.Text("b", 0o600, "the secret")

	content := map[string]string{}
	wk := newWalker(walkOptions{
		baseDir: tree.Root,
		afterLstat: func(src string) {
			if src == tree.Path("tree/d/a") {
				swapForLink(t, tree.Path("tree/d"), outside.Root)
			}
		},
	}, func(e entry) error {
		if e.Kind != kindFile {
			return nil
		}
		f, err := openWalked(e)
		if err != nil {
			return err
		}
		defer f.Close()
		b, err := io.ReadAll(f)
		content[e.Stored] = string(b)
		return err
	})
	if err := wk.Walk("tree"); err != nil {
		t.Fatal(err)
	}
	if got := content["tree/d/b"]; got != "mine b" {
		t.Errorf("tree/d/b holds %q, want %q from the directory that the walk opened", got, "mine b")
	}
}

// Regression tests of doc/Security_Audit_Pass_2.eml.

// craftedArchive writes an archive of members, with the content of each
// regular member from content, by its path.
func craftedArchive(t *testing.T, members []format.Member, content map[string][]byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "crafted.ect")
	w, err := Create(path, Options{Codec: "none"})
	if err != nil {
		t.Fatal(err)
	}
	for i := range members {
		m := &members[i]
		m.ID, m.Generation, m.Codec = uint64(i+1), 1, format.NoCodec
		var payload io.WriterTo
		if b, ok := content[m.Path]; ok && m.Type == format.TypeReg {
			m.Size, m.Length, m.ChunkSize = uint64(len(b)), uint64(len(b)), uint32(DefaultChunkSize)
			m.Chunks, m.Digest = []uint32{uint32(len(b))}, blake3Sum(b)
			payload = bytesWriterTo(b)
		}
		if err := w.AppendMember(m, payload); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// symlinkOrSkip makes a symbolic link, or skips the test where the user
// cannot (Windows without the privilege).
func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot make a symbolic link here: %v", err)
	}
}

// Finding 13: a directory and a symbolic link to . with one path do not
// change the destination. The last phase applied the metadata of the
// directory through the link, to the destination itself.
func TestExtractDoesNotChangeTheDestinationThroughALink(t *testing.T) {
	symlinkOrSkip(t, ".", filepath.Join(t.TempDir(), "probe"))
	dir := format.Member{Path: "x", Type: format.TypeDir, Mode: 0o777, MTimeNanos: 1}
	link := format.Member{Path: "x", Type: format.TypeSymlink, Mode: 0o777, LinkTarget: ".", MTimeNanos: 1}
	parent := format.Member{Path: "a", Type: format.TypeDir, Mode: 0o755, MTimeNanos: 1}
	down := format.Member{Path: "a/x", Type: format.TypeSymlink, Mode: 0o777, LinkTarget: "..", MTimeNanos: 1}
	downDir := format.Member{Path: "a/x", Type: format.TypeDir, Mode: 0o777, MTimeNanos: 1}
	for name, members := range map[string][]format.Member{
		"the directory, then the link": {dir, link},
		"the link, then the directory": {link, dir},
		"one level down":               {parent, downDir, down},
	} {
		t.Run(name, func(t *testing.T) {
			archive := craftedArchive(t, members, nil)
			dest := filepath.Join(t.TempDir(), "dest")
			if err := os.Mkdir(dest, 0o750); err != nil {
				t.Fatal(err)
			}
			before := mustStat(t, dest)
			_, err := Extract(ExtractConfig{Archive: archive, Destination: dest, Restore: RestoreOptions{Permissions: true}})
			if !errors.Is(err, fsutil.ErrUnsafePath) {
				t.Errorf("error %v, want an unsafe path", err)
			}
			// The times of the destination change with its entries, but they
			// must not become those of the member.
			after := mustStat(t, dest)
			if after.Mode() != before.Mode() || after.ModTime().Equal(time.Unix(0, 1)) {
				t.Errorf("the destination became %v %v; want the mode %v, and not the time of the member",
					after.Mode(), after.ModTime(), before.Mode())
			}
		})
	}
}

// Finding 14: extraction does not go through a link that another user put
// in the destination, even when the link stays inside it. A restore of
// alice's directory wrote her key into bob's.
func TestExtractDoesNotFollowALinkInTheDestination(t *testing.T) {
	dest := t.TempDir()
	ssh := filepath.Join(dest, "bob", ".ssh")
	if err := os.MkdirAll(ssh, 0o700); err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(ssh, "authorized_keys")
	if err := os.WriteFile(keys, []byte("bob's key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dest, "alice"), 0o755); err != nil {
		t.Fatal(err)
	}
	symlinkOrSkip(t, filepath.Join("..", "bob", ".ssh"), filepath.Join(dest, "alice", ".ssh2"))
	before := mustStat(t, ssh)

	archive := craftedArchive(t, []format.Member{
		{Path: "alice", Type: format.TypeDir, Mode: 0o755, MTimeNanos: 1},
		{Path: "alice/.ssh2", Type: format.TypeDir, Mode: 0o777, MTimeNanos: 1},
		{Path: "alice/.ssh2/authorized_keys", Type: format.TypeReg, Mode: 0o644, MTimeNanos: 1},
	}, map[string][]byte{"alice/.ssh2/authorized_keys": []byte("alice's key\n")})
	_, err := Extract(ExtractConfig{Archive: archive, Destination: dest, KeepGoing: true})
	if !errors.Is(err, fsutil.ErrUnsafePath) && err != nil {
		t.Errorf("error %v, want an unsafe path", err)
	}
	if b, _ := os.ReadFile(keys); string(b) != "bob's key\n" {
		t.Errorf("bob's authorized_keys holds %q", b)
	}
	if after := mustStat(t, ssh); after.Mode() != before.Mode() || !after.ModTime().Equal(before.ModTime()) {
		t.Errorf("bob's .ssh became %v %v; want %v %v", after.Mode(), after.ModTime(), before.Mode(), before.ModTime())
	}
}

// swapDest replaces the directory swap with a symbolic link to the
// directory other, at the moment that the directory is opened: the race of
// finding 14, when another user owns the directory that holds it.
type swapDest struct {
	destDir
	t           *testing.T
	swap, other string
}

func (d swapDest) OpenRoot(name string) (destDir, error) {
	if name == d.swap {
		if err := d.Rename(name, name+".moved"); err != nil {
			d.t.Fatal(err)
		}
		if err := d.Symlink(d.other, name); err != nil {
			d.t.Fatal(err)
		}
	}
	return d.destDir.OpenRoot(name)
}

// Finding 14: a directory that becomes a link between its check and its
// open is refused, also when the link stays in the same directory.
func TestBeneathRefusesADirectorySwappedForALink(t *testing.T) {
	dest := t.TempDir()
	for _, d := range []string{"new", "other"} {
		if err := os.Mkdir(filepath.Join(dest, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	symlinkOrSkip(t, "other", filepath.Join(dest, "probe"))
	root, err := os.OpenRoot(dest)
	if err != nil {
		t.Fatal(err)
	}
	b, err := newBeneath(swapDest{destDir: osDest{root}, t: t, swap: "new", other: "other"})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := b.MkdirAll("new/inner", 0o700); !errors.Is(err, fsutil.ErrUnsafePath) {
		t.Errorf("error %v, want an unsafe path", err)
	}
	if _, err := os.Stat(filepath.Join(dest, "other", "inner")); err == nil {
		t.Error("the directory was made through the link")
	}
}

// Finding 13: the directories that beneath keeps open are dropped when the
// extraction removes one and puts a link at its name. The archive can do
// that: a directory x, then a link x -> . in its place.
func TestBeneathForgetsAReplacedDirectory(t *testing.T) {
	dest := t.TempDir()
	symlinkOrSkip(t, ".", filepath.Join(t.TempDir(), "probe"))
	b, err := openBeneath(dest)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := b.MkdirAll("x/y", 0o700); err != nil {
		t.Fatal(err)
	}
	for _, step := range []func() error{
		func() error { return b.Remove("x/y") },
		func() error { return b.Remove("x") },
		func() error { return b.Symlink(".", "x") },
	} {
		if err := step(); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.MkdirAll("x/y", 0o700); !errors.Is(err, fsutil.ErrUnsafePath) {
		t.Errorf("error %v, want an unsafe path", err)
	}
}

// Tests of doc/Security_Audit_Pass_2.eml.

// blobMembers gives the positions of the members of ix with a blob.
func blobMembers(ix *format.Index) []int {
	var with []int
	for i := range ix.Members {
		if ix.Members[i].Type.HasPayload() && ix.Members[i].Length > 0 {
			with = append(with, i)
		}
	}
	return with
}

// Finding 21: an index with two blobs that share a byte is refused as
// corrupt. No writer makes one. Before, compact and --encrypt-archive copied
// the bytes once for each member that named them, and --info gave a dead
// space below 0.
func TestBlobsThatOverlapAreRefused(t *testing.T) {
	tree := dictTree(t, "t", 40)
	for _, c := range []struct {
		name  string
		train bool
		forge func(t *testing.T, ix *format.Index)
	}{
		{"two members with one blob", false, func(t *testing.T, ix *format.Index) {
			m := blobMembers(ix)
			a, b := &ix.Members[m[0]], &ix.Members[m[1]]
			b.Offset, b.Length, b.Chunks, b.ChunkSize = a.Offset, a.Length, slices.Clone(a.Chunks), a.ChunkSize
		}},
		{"a member one byte into another", false, func(t *testing.T, ix *format.Index) {
			// The first two blobs in the file, not in the index: the
			// workers write the blobs in the order that they finish. The
			// second blob then still ends in the body. With the first two
			// members of the index, the moved blob could end after the
			// body, and the reader refused it for that first.
			m := blobMembers(ix)
			slices.SortFunc(m, func(i, j int) int { return cmp.Compare(ix.Members[i].Offset, ix.Members[j].Offset) })
			ix.Members[m[1]].Offset = ix.Members[m[0]].Offset + 1
		}},
		{"a member on a dictionary", true, func(t *testing.T, ix *format.Index) {
			if len(ix.Dicts) == 0 {
				t.Fatal("no dictionary")
			}
			m := &ix.Members[blobMembers(ix)[0]]
			m.Offset = ix.Dicts[0].Offset + 1
		}},
	} {
		params := codec.Params{}
		if c.train {
			params["train"] = "on"
		}
		archive := dictCreate(t, tree, false, params, nil, "t")
		if _, err := Open(archive, nil); err != nil {
			t.Fatalf("%s: the archive before the forgery: %v", c.name, err)
		}
		forgeIndex(t, archive, nil, func(ix *format.Index) { c.forge(t, ix) })
		_, err := Open(archive, nil)
		if !errors.Is(err, format.ErrCorruptIndex) || !strings.Contains(err.Error(), "overlaps the blob of") {
			t.Errorf("%s: %v, want a corrupt index for the overlap", c.name, err)
		}
		if c.train && (err == nil || !strings.Contains(err.Error(), "overlaps the blob of dictionary")) {
			t.Errorf("%s: %v, want the dictionary named", c.name, err)
		}
	}
}

// TestAnEmptyMemberWithAnOffsetIsNoBlob: eictar 1.1.0 and earlier wrote an
// offset on an empty member, with no length. It is no blob, so it overlaps
// nothing, also when it points into a blob (finding 21).
func TestAnEmptyMemberWithAnOffsetIsNoBlob(t *testing.T) {
	tree := dictTree(t, "t", 4)
	tree.Text("t/empty.txt", 0o644, "")
	archive := dictCreate(t, tree, false, codec.Params{}, nil, "t")
	forgeIndex(t, archive, nil, func(ix *format.Index) {
		blob := ix.Members[blobMembers(ix)[0]]
		for i := range ix.Members {
			if ix.Members[i].Path == "t/empty.txt" {
				ix.Members[i].Offset = blob.Offset + 1
			}
		}
	})
	r, err := Open(archive, nil)
	if err != nil {
		t.Fatalf("an empty member with an offset: %v", err)
	}
	defer r.Close()
	for _, m := range r.index.Members {
		if m.Path == "t/empty.txt" && m.Offset == 0 {
			t.Fatal("the forged index has no offset on the empty member")
		}
	}
}
