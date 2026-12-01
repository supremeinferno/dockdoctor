//go:build linux || darwin

package doctor

import (
	"os"
	"syscall"
)

func fileOwner(path string) (uid, gid int, mode os.FileMode, ok bool) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, 0, 0, false
	}
	st, isUnix := info.Sys().(*syscall.Stat_t)
	if !isUnix {
		return 0, 0, 0, false
	}
	return int(st.Uid), int(st.Gid), info.Mode(), true
}

// fileInode returns the device and inode number of path.
func fileInode(path string) (dev, ino uint64, ok bool) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, 0, false
	}
	st, isUnix := info.Sys().(*syscall.Stat_t)
	if !isUnix {
		return 0, 0, false
	}
	return uint64(st.Dev), uint64(st.Ino), true
}
