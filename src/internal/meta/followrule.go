package meta

// The well-known owners on Windows that the program trusts, as their
// security identifiers (SIDs): another user cannot make a file that one of
// them owns.
const (
	sidSystem           = "S-1-5-18"
	sidAdministrators   = "S-1-5-32-544"
	sidTrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
)

// mayFollowOwner is the rule of MayFollow on Windows, apart from the system,
// so that the tests of each system run it. A link or a junction is followed
// when the caller owns it (callerOwns), when the owner of the directory that
// holds it owns it, or when the system or the administrators own it. This is
// the rule of fs.protected_symlinks on Linux (meta_unix.go), but Windows has
// no sticky directory to limit it to: a junction of another user is refused
// in each directory. owner and dirOwner are SIDs as strings, and dirOwner is
// empty when it cannot be read.
func mayFollowOwner(owner, dirOwner string, callerOwns bool) bool {
	switch {
	case callerOwns:
		return true
	case owner == sidSystem, owner == sidAdministrators, owner == sidTrustedInstaller:
		return true
	}
	return dirOwner != "" && owner == dirOwner
}
