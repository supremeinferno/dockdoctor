package doctor

import (
	"strings"
	"testing"
)

func fileMountFacts(t *testing.T) (*Facts, System) {
	f := linuxFacts()
	f.Containers = []Container{
		container(t, `{"Name":"/proxy-nginx-1","Config":{"Labels":{"com.docker.compose.service":"nginx","com.docker.compose.project.working_dir":"/srv/proxy"}},
			"State":{"Running":true,"Pid":101},
			"Mounts":[{"Type":"bind","Source":"/srv/proxy/nginx.conf","Destination":"/etc/nginx/nginx.conf"},
			          {"Type":"bind","Source":"/srv/proxy/html","Destination":"/usr/share/nginx/html"},
			          {"Type":"volume","Source":"/var/lib/docker/volumes/x/_data","Destination":"/data"}]}`),
		container(t, `{"Name":"/dns","State":{"Running":true,"Pid":202},
			"Mounts":[{"Type":"bind","Source":"/etc/dnsmasq.conf","Destination":"/etc/dnsmasq.conf"}]}`),
		container(t, `{"Name":"/stopped","State":{"Running":false},
			"Mounts":[{"Type":"bind","Source":"/etc/old.conf","Destination":"/etc/old.conf"}]}`),
	}
	inodes := map[string][2]uint64{
		"/srv/proxy/nginx.conf":               {1, 500}, // replaced on the host: new inode
		"/proc/101/root/etc/nginx/nginx.conf": {1, 499},
		"/etc/dnsmasq.conf":                   {2, 77},
		"/proc/202/root/etc/dnsmasq.conf":     {2, 77},
		"/etc/old.conf":                       {2, 9},
	}
	sys := System{
		IsDir: func(p string) bool { return p == "/srv/proxy/html" },
		Inode: func(p string) (uint64, uint64, bool) {
			v, ok := inodes[p]
			return v[0], v[1], ok
		},
	}
	return f, sys
}

func TestFileMountReplacedOnHost(t *testing.T) {
	f, sys := fileMountFacts(t)
	gatherFileMounts(sys, f)
	if len(f.FileMounts) != 2 {
		t.Fatalf("FileMounts = %+v", f.FileMounts)
	}
	fd := wantOne(t, findings(t, "file-mounts", f), Warn, "1 container sees an old copy of a bind-mounted file: proxy-nginx-1: /etc/nginx/nginx.conf (from /srv/proxy/nginx.conf)")
	if fd.Fix[0] != "cd /srv/proxy && docker compose restart nginx" {
		t.Errorf("Fix = %q", fd.Fix)
	}
}

func TestFileMountCurrent(t *testing.T) {
	f, sys := fileMountFacts(t)
	f.Containers = f.Containers[1:]
	gatherFileMounts(sys, f)
	if got := findings(t, "file-mounts", f); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}

func TestFileMountNeedsRoot(t *testing.T) {
	f, sys := fileMountFacts(t)
	inner := sys.Inode
	sys.Inode = func(p string) (uint64, uint64, bool) {
		if strings.HasPrefix(p, "/proc/") {
			return 0, 0, false // permission denied without root
		}
		return inner(p)
	}
	gatherFileMounts(sys, f)
	for _, c := range Checks {
		if c.ID == "file-mounts" {
			if _, ran := c.Run(f); ran {
				t.Fatal("ran without anything to compare")
			}
		}
	}
}
