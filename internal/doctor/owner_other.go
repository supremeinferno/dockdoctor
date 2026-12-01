//go:build !linux && !darwin

package doctor

import "os"

func fileOwner(string) (int, int, os.FileMode, bool) { return 0, 0, 0, false }

func fileInode(string) (uint64, uint64, bool) { return 0, 0, false }
