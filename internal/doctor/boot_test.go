package doctor

import (
	"context"
	"testing"
)

func TestBootDockerDisabled(t *testing.T) {
	f := linuxFacts()
	f.DockerBootState = "disabled"
	fd := wantOne(t, findings(t, "boot", f), Warn, "won't start after a reboot")
	if fd.Fix[0] != "sudo systemctl enable --now docker" {
		t.Errorf("Fix = %v", fd.Fix)
	}
	f.DockerBootState = "enabled"
	if got := findings(t, "boot", f); len(got) != 0 {
		t.Errorf("enabled: %+v", got)
	}
}

func TestBootRestartPolicies(t *testing.T) {
	f := linuxFacts()
	f.Project = project(t, `{"name":"app","services":{
		"web":{"restart":"unless-stopped"},
		"db":{"restart":"always"},
		"worker":{},
		"migrate":{"restart":"no"}}}`)
	wantOne(t, findings(t, "boot", f), Info, "2 services have no restart policy: migrate, worker")
}

func TestBootSkipped(t *testing.T) {
	f := linuxFacts()
	if _, ran := checkBoot(f); ran {
		t.Error("ran with nothing to check")
	}
}

func TestGatherBootState(t *testing.T) {
	fs := fakeSystem{
		paths: map[string]string{"docker": "/usr/bin/docker", "systemctl": "/usr/bin/systemctl"},
		cmds: map[string]fakeOut{
			"docker info --format {{json .}}": {stdout: `{"ServerVersion":"27.3.1"}`},
			"systemctl is-enabled docker":     {stdout: "disabled\n"},
		},
	}
	f := Gather(context.Background(), fs.system(), nil)
	if f.DockerBootState != "disabled" {
		t.Errorf("DockerBootState = %q", f.DockerBootState)
	}
}
