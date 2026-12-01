//go:build linux

package doctor

import "syscall"

// statfs magic numbers, see statfs(2).
const (
	nfsMagic  = 0x6969
	smbMagic  = 0x517B
	cifsMagic = 0xFF534D42
	smb2Magic = 0xFE534D42
)

func networkFSType(path string) string {
	var st syscall.Statfs_t
	if syscall.Statfs(path, &st) != nil {
		return ""
	}
	switch uint32(st.Type) {
	case nfsMagic:
		return "nfs"
	case smbMagic, cifsMagic, smb2Magic:
		return "smb"
	}
	return ""
}
