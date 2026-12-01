package doctor

import (
	"fmt"
	"strconv"
	"strings"
)

// runAs returns the uid and gid a service's app runs as, from user: or from
// the PUID/PGID convention used by linuxserver.io and many other images.
// ok is false when the service doesn't say.
func (s Service) runAs() (uid, gid int, from string, ok bool) {
	if u := strings.TrimSpace(s.User); u != "" {
		name, group, _ := strings.Cut(u, ":")
		id, err := strconv.Atoi(name)
		if err != nil {
			return 0, 0, "", false // a user name: can't map it to an id from outside
		}
		g := id
		if group != "" {
			if g, err = strconv.Atoi(group); err != nil {
				g = -1
			}
		}
		return id, g, "user: " + u, true
	}
	if v, has := s.Env["PUID"]; has && v != nil {
		id, err := strconv.Atoi(strings.TrimSpace(*v))
		if err != nil {
			return 0, 0, "", false
		}
		g := -1
		if pg, has := s.Env["PGID"]; has && pg != nil {
			if n, err := strconv.Atoi(strings.TrimSpace(*pg)); err == nil {
				g = n
			}
		}
		from := "PUID=" + strconv.Itoa(id)
		if g >= 0 {
			from += " PGID=" + strconv.Itoa(g)
		}
		return id, g, from, true
	}
	return 0, 0, "", false
}

// writable reports whether uid/gid can write to a directory with this owner and mode.
func writable(uid, gid, ownerUID, ownerGID int, mode uint32) bool {
	switch {
	case uid == 0:
		return true
	case uid == ownerUID:
		return mode&0o200 != 0
	case gid >= 0 && gid == ownerGID:
		return mode&0o020 != 0
	default:
		return mode&0o002 != 0
	}
}

func checkOwnership(f *Facts) ([]Finding, bool) {
	// Docker Desktop and OrbStack translate ownership on bind mounts, so host
	// owners say nothing there. Only check a Linux host's own Docker Engine.
	if f.Project == nil || f.GOOS != "linux" || f.Owner == nil || f.definesHostGateway() {
		return nil, false
	}
	var findings []Finding
	for _, name := range sortedServices(f.Project) {
		svc := f.Project.Services[name]
		uid, gid, from, ok := svc.runAs()
		if !ok {
			continue
		}
		for _, v := range svc.Volumes {
			if v.Type != "bind" || v.Source == "" || (f.IsDir != nil && !f.IsDir(v.Source)) {
				continue
			}
			if v.ReadOnly {
				continue // the app only reads it
			}
			ownerUID, ownerGID, mode, ok := f.Owner(v.Source)
			if !ok || writable(uid, gid, ownerUID, ownerGID, uint32(mode.Perm())) {
				continue
			}
			shown := f.shortPath(v.Source)
			owner := fmt.Sprintf("%d:%d", uid, gid)
			if gid < 0 {
				owner = strconv.Itoa(uid)
			}
			findings = append(findings, Finding{
				Severity: Warn,
				Title:    fmt.Sprintf("%s is owned by %d:%d, but %s runs as %s", shown, ownerUID, ownerGID, name, owner),
				Why: fmt.Sprintf("The service sets %s, so the app inside writes as that user, and it can't write to this folder. "+
					"It typically fails with `permission denied` on its config or database. Folders created by Docker or with sudo end up owned by root.", from),
				Fix: []string{"sudo chown -R " + owner + " " + shown},
			})
		}
	}
	return findings, true
}
