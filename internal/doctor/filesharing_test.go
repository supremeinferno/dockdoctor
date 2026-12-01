package doctor

import (
	"context"
	"strings"
	"testing"
)

func TestFileSharingDefaults(t *testing.T) {
	f := linuxFacts()
	f.GOOS = "darwin"
	f.Info.OperatingSystem = "Docker Desktop"
	f.SharedDirs = defaultSharedDirs
	f.Project = project(t, `{"name":"app","services":{"web":{"volumes":[
		{"type":"bind","source":"/Users/ada/app/conf","target":"/conf"},
		{"type":"bind","source":"/private/tmp/x","target":"/x"},
		{"type":"bind","source":"/opt/stack/data","target":"/data"},
		{"type":"bind","source":"/var/run/docker.sock","target":"/var/run/docker.sock"},
		{"type":"volume","source":"db","target":"/db"}]}}}`)
	fd := wantOne(t, findings(t, "file-sharing", f), Fail, "/opt/stack/data")
	if !strings.Contains(fd.Why, "the defaults: /Users") {
		t.Errorf("finding = %+v", fd)
	}
}

func TestFileSharingFromSettings(t *testing.T) {
	fs := fakeSystem{
		paths: map[string]string{"docker": "/usr/local/bin/docker"},
		cmds: map[string]fakeOut{
			"docker info --format {{json .}}": {stdout: `{"ServerVersion":"29.0.0","OperatingSystem":"Docker Desktop"}`},
		},
		files: map[string]string{
			"/home/ada/Library/Group Containers/group.com.docker/settings-store.json": `{"AutoStart":true,"FilesharingDirectories":["/Users","/opt/stack"]}`,
		},
	}
	sys := fs.system()
	sys.GOOS = "darwin"
	f := Gather(context.Background(), sys, nil)
	if !f.SharedDirsFromFile || strings.Join(f.SharedDirs, ",") != "/Users,/opt/stack" {
		t.Fatalf("SharedDirs = %v (from file %v)", f.SharedDirs, f.SharedDirsFromFile)
	}

	fs.files = map[string]string{"/home/ada/Library/Group Containers/group.com.docker/settings-store.json": `{"AutoStart":true}`}
	f = Gather(context.Background(), fs.system(), nil)
	if f.SharedDirs != nil {
		t.Fatalf("linux host got SharedDirs = %v", f.SharedDirs)
	}
	sys = fs.system()
	sys.GOOS = "darwin"
	f = Gather(context.Background(), sys, nil)
	if f.SharedDirsFromFile || len(f.SharedDirs) != len(defaultSharedDirs) {
		t.Fatalf("defaults not used: %v", f.SharedDirs)
	}
}
