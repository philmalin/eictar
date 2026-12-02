package meta

import "testing"

// TestMayFollowOwner: the rule for a link or a junction in the path of -f on
// Windows. Before, each one was followed (doc/Security_Audit_Pass_2.eml,
// finding 41).
func TestMayFollowOwner(t *testing.T) {
	const user, other, dirUser = "S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002", "S-1-5-21-1-2-3-1003"
	for _, c := range []struct {
		owner, dirOwner string
		callerOwns      bool
		want            bool
	}{
		{user, sidSystem, true, true},             // the caller's own junction
		{sidAdministrators, other, false, true},   // made by an installer
		{sidSystem, "", false, true},              // C:\Documents and Settings
		{sidTrustedInstaller, other, false, true}, // a part of Windows
		{dirUser, dirUser, false, true},           // the owner of the directory
		{other, sidSystem, false, false},          // another user, in C:\ProgramData
		{other, dirUser, false, false},            // another user, in a directory of a third
		{other, "", false, false},                 // the owner of the directory is not known
		{"", "", false, false},                    // no owner at all
	} {
		if got := mayFollowOwner(c.owner, c.dirOwner, c.callerOwns); got != c.want {
			t.Errorf("mayFollowOwner(%q, %q, %v) = %v, want %v", c.owner, c.dirOwner, c.callerOwns, got, c.want)
		}
	}
}
