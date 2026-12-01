package doctor

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// A bind mount of a single file pins that file's inode. Editors and tools
// that save by writing a new file and renaming it over the old one (vim,
// sed -i, git checkout, many config generators) give the path a new inode,
// but the container keeps seeing the old one until it is restarted. Edits
// to nginx.conf and friends then seem to do nothing.

// FileMount is one single-file bind mount of a running container.
type FileMount struct {
	Container  string
	Service    string // Compose service, if any
	WorkingDir string // Compose project directory, if any
	Source     string // on the host
	Target     string // in the container
	Stale      bool   // the container sees a different file than the host path
}

func gatherFileMounts(sys System, f *Facts) {
	if sys.Inode == nil || sys.IsDir == nil || f.definesHostGateway() {
		return
	}
	for _, c := range f.Containers {
		if !c.State.Running || c.State.Pid <= 0 {
			continue
		}
		for _, m := range c.Mounts {
			if m.Type != "bind" || m.Source == "" || m.Destination == "" || sys.IsDir(m.Source) {
				continue
			}
			hostDev, hostIno, ok := sys.Inode(m.Source)
			if !ok {
				continue
			}
			// /proc/<pid>/root is the container's root; reading it takes root.
			inside := filepath.Join("/proc", fmt.Sprint(c.State.Pid), "root", m.Destination)
			dev, ino, ok := sys.Inode(inside)
			if !ok {
				continue
			}
			l := c.Config.Labels
			f.FileMounts = append(f.FileMounts, FileMount{
				Container:  c.ShortName(),
				Service:    l["com.docker.compose.service"],
				WorkingDir: l["com.docker.compose.project.working_dir"],
				Source:     m.Source,
				Target:     m.Destination,
				Stale:      dev != hostDev || ino != hostIno,
			})
		}
	}
}

func checkFileMounts(f *Facts) ([]Finding, bool) {
	if len(f.FileMounts) == 0 {
		return nil, false
	}
	var parts []string
	byDir := map[string][]string{}
	var plain []string
	seen := map[string]bool{}
	for _, m := range f.FileMounts {
		if !m.Stale {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s: %s (from %s)", m.Container, m.Target, m.Source))
		if seen[m.Container] {
			continue
		}
		seen[m.Container] = true
		if m.Service != "" && m.WorkingDir != "" {
			byDir[m.WorkingDir] = append(byDir[m.WorkingDir], m.Service)
		} else {
			plain = append(plain, m.Container)
		}
	}
	if len(parts) == 0 {
		return nil, true
	}
	sort.Strings(parts)

	var fix []string
	dirs := make([]string, 0, len(byDir))
	for d := range byDir {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	for _, d := range dirs {
		svcs := byDir[d]
		sort.Strings(svcs)
		fix = append(fix, fmt.Sprintf("cd %s && docker compose restart %s", shellQuote(d), strings.Join(svcs, " ")))
	}
	if len(plain) > 0 {
		sort.Strings(plain)
		fix = append(fix, "docker restart "+strings.Join(plain, " "))
	}
	fix = append(fix, "# for good: mount the folder that holds the file instead of the file itself")

	return []Finding{{
		Severity: Warn,
		Title:    fmt.Sprintf("%s an old copy of a bind-mounted file: %s", pluralVerb(len(parts), "container sees", "containers see"), strings.Join(parts, ", ")),
		Why:      "The file was replaced on the host (vim, sed -i, git pull and many tools save by writing a new file and renaming it). A single-file bind mount stays attached to the old file, so the container doesn't see the change, and reloading the app doesn't help.",
		Fix:      fix,
	}}, true
}
