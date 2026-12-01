package doctor

import "testing"

func TestInodesRunningOut(t *testing.T) {
	f := linuxFacts()
	f.InodesFree, f.InodesTotal = 1200, 100000
	wantOne(t, findings(t, "disk", f), Fail, "running out of inodes: 1200 of 100000 free (1.2%)")

	f.InodesFree = 6000
	wantOne(t, findings(t, "disk", f), Warn, "running out of inodes")

	f.InodesFree = 50000
	if got := findings(t, "disk", f); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}

func TestInodesNotCounted(t *testing.T) {
	f := linuxFacts() // btrfs, ZFS: no fixed inode count
	f.InodesFree, f.InodesTotal = 0, 0
	if got := findings(t, "disk", f); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}

func TestInodesAndSpaceBothLow(t *testing.T) {
	f := linuxFacts()
	f.DiskFree = 1 * gib
	f.InodesFree, f.InodesTotal = 10, 100000
	if got := findings(t, "disk", f); len(got) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(got), got)
	}
}

func TestStorageCountsContainerdRoot(t *testing.T) {
	f := linuxFacts()
	f.Info.DriverStatus = [][]string{{"driver-type", "io.containerd.snapshotter.v1"}}
	sys := System{
		Exists: func(string) bool { return true },
		DiskUsage: func(p string) (uint64, uint64, error) {
			if p == "/var/lib/containerd" {
				return 2 * gib, 100 * gib, nil
			}
			return 40 * gib, 100 * gib, nil
		},
		Inodes: func(p string) (uint64, uint64, error) {
			if p == "/var/lib/containerd" {
				return 500, 100000, nil
			}
			return 90000, 100000, nil
		},
	}
	gatherStorage(sys, f)
	if f.DiskPath != "/var/lib/containerd" || f.DiskFree != 2*gib || f.InodePath != "/var/lib/containerd" || f.InodesFree != 500 {
		t.Fatalf("DiskPath=%s DiskFree=%d InodePath=%s InodesFree=%d", f.DiskPath, f.DiskFree, f.InodePath, f.InodesFree)
	}

	// classic storage driver: only the data root
	f = linuxFacts()
	gatherStorage(sys, f)
	if f.DiskPath != "/var/lib/docker" || f.InodesFree != 90000 {
		t.Fatalf("DiskPath=%s InodesFree=%d", f.DiskPath, f.InodesFree)
	}
}
