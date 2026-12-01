package doctor

import (
	"fmt"
	"strings"
)

func under(path, dir string) bool {
	dir = strings.TrimSuffix(dir, "/")
	return path == dir || strings.HasPrefix(path, dir+"/")
}

func checkFileSharing(f *Facts) ([]Finding, bool) {
	if f.Project == nil || len(f.SharedDirs) == 0 {
		return nil, false
	}
	var findings []Finding
	for _, name := range sortedServices(f.Project) {
		for _, v := range f.Project.Services[name].Volumes {
			if v.Type != "bind" || !strings.HasPrefix(v.Source, "/") {
				continue
			}
			// Docker Desktop forwards these itself; they need no File sharing entry.
			if v.Source == "/var/run/docker.sock" || under(v.Source, "/run/host-services") {
				continue
			}
			shared := false
			for _, d := range f.SharedDirs {
				if under(v.Source, d) {
					shared = true
					break
				}
			}
			if shared {
				continue
			}
			list := "the defaults: " + strings.Join(f.SharedDirs, ", ")
			if f.SharedDirsFromFile {
				list = strings.Join(f.SharedDirs, ", ")
			}
			findings = append(findings, Finding{
				Severity: Fail,
				Title:    fmt.Sprintf("Docker Desktop can't mount %s (%s): it isn't in File sharing", f.shortPath(v.Source), name),
				Why: "Docker Desktop only bind-mounts folders listed under Settings → Resources → File sharing (" + list + "). " +
					"Anything else fails at `docker compose up` with `mounts denied: The path … is not shared from the host and is not known to Docker`.",
				Fix: []string{
					"# Docker Desktop → Settings → Resources → File sharing: add " + v.Source + ", then Apply & restart",
					"# or move the folder under your home directory",
				},
			})
		}
	}
	return findings, true
}
