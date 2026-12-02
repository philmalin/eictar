package meta

import (
	"io/fs"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Links and access control lists on Windows (doc/design.eml 15.1,
// doc/Security_Audit_Pass_2.eml finding 41).

// IsReparsePoint reports whether fi, from os.Lstat, is a reparse point: a
// symbolic link, a junction (a mounted folder), or another kind. Go does not
// give a junction the mode of a link, so the attribute decides too.
func IsReparsePoint(fi fs.FileInfo) bool {
	if fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
		return true
	}
	d, ok := fi.Sys().(*syscall.Win32FileAttributeData)
	return ok && d.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

// fileAttributeTagInfo is FILE_ATTRIBUTE_TAG_INFO.
type fileAttributeTagInfo struct {
	FileAttributes uint32
	ReparseTag     uint32
}

// reparseNameSurrogate is the bit of a reparse tag that says that the
// reparse point names another file: a symbolic link and a junction have it.
const reparseNameSurrogate = 0x20000000

// MayFollow allows a symbolic link or a junction in the path of -f only when
// another user cannot have put it there to send the archive somewhere else
// (mayFollowOwner). A user needs no privilege to make a junction, also in a
// directory that other users can write, such as C:\ProgramData. A reparse
// point that does not name another file, such as a file of a cloud store,
// is not a link. A link whose owner cannot be read is not followed.
func MayFollow(link string, _ fs.FileInfo) bool {
	name, err := windows.UTF16PtrFromString(link)
	if err != nil {
		return false
	}
	h, err := windows.CreateFile(name, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var tag fileAttributeTagInfo
	if err := windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo,
		(*byte)(unsafe.Pointer(&tag)), uint32(unsafe.Sizeof(tag))); err != nil {
		return false
	}
	if tag.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 || tag.ReparseTag&reparseNameSurrogate == 0 {
		return true
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return false
	}
	dirOwner := ""
	if dsd, err := windows.GetNamedSecurityInfo(filepath.Dir(link), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION); err == nil {
		if o, _, err := dsd.Owner(); err == nil && o != nil {
			dirOwner = o.String()
		}
	}
	return mayFollowOwner(owner.String(), dirOwner, callerIs(owner))
}

// callerIs reports whether sid is the user of the process. An elevated
// administrator owns new files as the group of the administrators, so that
// group counts too when the process has it enabled. Other groups do not:
// the process is a member of Users and Everyone, as each other user is.
func callerIs(sid *windows.SID) bool {
	if u, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil && u.User.Sid.Equals(sid) {
		return true
	}
	if sid.String() != sidAdministrators {
		return false
	}
	member, err := windows.Token(0).IsMember(sid)
	return err == nil && member
}

// KeepAccess gives the file at path the discretionary access control list
// (DACL) of the open file from: the list of who may read and change it. A
// create and a rewrite write a new file and rename it over the archive.
// Without this, the new file gets the DACL that the directory gives to new
// files, and an explicit DACL of the archive is lost. A DACL that inherits
// from the directory still inherits, and a protected one stays protected.
// With ownOnly, a file that another user owns keeps nothing, as on Unix,
// where such a file does not give its mode to the new archive.
func KeepAccess(from interface{ Fd() uintptr }, path string, ownOnly bool) error {
	sd, err := windows.GetSecurityInfo(windows.Handle(from.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	if ownOnly {
		owner, _, err := sd.Owner()
		if err != nil {
			return err
		}
		if owner == nil || !callerIs(owner) {
			return nil
		}
	}
	control, _, err := sd.Control()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	if control&windows.SE_DACL_PROTECTED != 0 {
		info = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, info, nil, nil, dacl, nil)
}
