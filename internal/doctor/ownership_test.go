package doctor

import (
	"os"
	"strings"
	"testing"
)

func ownershipFacts(t *testing.T, services string, owners map[string][3]int) *Facts {
	t.Helper()
	f := linuxFacts()
	f.Dir = "/home/ada/app"
	f.Project = project(t, `{"name":"app","services":`+services+`}`)
	f.IsDir = func(p string) bool { _, ok := owners[p]; return ok }
	f.Owner = func(p string) (int, int, os.FileMode, bool) {
		o, ok := owners[p]
		return o[0], o[1], os.FileMode(o[2]), ok
	}
	return f
}

func TestOwnershipPUIDvsRootFolder(t *testing.T) {
	f := ownershipFacts(t, `{
		"jellyfin": {"environment":{"PUID":"1000","PGID":"1000"},"volumes":[
			{"type":"bind","source":"/home/ada/app/config","target":"/config"},
			{"type":"bind","source":"/home/ada/app/media","target":"/media","read_only":true},
			{"type":"bind","source":"/home/ada/app/cache","target":"/cache"}]}}`,
		map[string][3]int{
			"/home/ada/app/config": {0, 0, 0o755},       // root-owned: the problem
			"/home/ada/app/media":  {0, 0, 0o755},       // read-only mount: fine
			"/home/ada/app/cache":  {1000, 1000, 0o755}, // owned by the app: fine
		})
	fd := wantOne(t, findings(t, "ownership", f), Warn, "./config is owned by 0:0, but jellyfin runs as 1000:1000")
	if fd.Fix[0] != "sudo chown -R 1000:1000 ./config" || !strings.Contains(fd.Why, "PUID=1000 PGID=1000") {
		t.Errorf("finding = %+v", fd)
	}
}

func TestOwnershipUserField(t *testing.T) {
	f := ownershipFacts(t, `{
		"db":  {"user":"999:999","volumes":[{"type":"bind","source":"/srv/db","target":"/var/lib/data"}]},
		"grp": {"user":"1000:1000","volumes":[{"type":"bind","source":"/srv/shared","target":"/s"}]},
		"any": {"user":"1000","volumes":[{"type":"bind","source":"/srv/tmp","target":"/t"}]},
		"named":{"user":"node","volumes":[{"type":"bind","source":"/srv/db","target":"/x"}]},
		"root":{"user":"0","volumes":[{"type":"bind","source":"/srv/db","target":"/y"}]}}`,
		map[string][3]int{
			"/srv/db":     {0, 0, 0o755},
			"/srv/shared": {0, 1000, 0o775}, // group-writable for gid 1000
			"/srv/tmp":    {0, 0, 0o1777},   // world-writable
		})
	wantOne(t, findings(t, "ownership", f), Warn, "/srv/db is owned by 0:0, but db runs as 999:999")
}

func TestOwnershipSkipsDockerDesktop(t *testing.T) {
	f := ownershipFacts(t, `{"a":{"environment":{"PUID":"1000"},"volumes":[{"type":"bind","source":"/x","target":"/x"}]}}`,
		map[string][3]int{"/x": {0, 0, 0o755}})
	f.Info.OperatingSystem = "Docker Desktop"
	if _, ran := checkOwnership(f); ran {
		t.Error("ownership check ran against Docker Desktop, which translates owners")
	}
}

func TestWritable(t *testing.T) {
	cases := []struct {
		uid, gid, ou, og int
		mode             uint32
		want             bool
	}{
		{1000, 1000, 1000, 1000, 0o755, true},
		{1000, 1000, 1000, 1000, 0o555, false},
		{1000, 1000, 0, 1000, 0o775, true},
		{1000, 1000, 0, 1000, 0o755, false},
		{1000, -1, 0, 1000, 0o775, false},
		{1000, 1000, 0, 0, 0o777, true},
		{0, 0, 1000, 1000, 0o700, true},
	}
	for _, c := range cases {
		if got := writable(c.uid, c.gid, c.ou, c.og, c.mode); got != c.want {
			t.Errorf("writable(%d,%d, owner %d:%d, %o) = %v, want %v", c.uid, c.gid, c.ou, c.og, c.mode, got, c.want)
		}
	}
}
