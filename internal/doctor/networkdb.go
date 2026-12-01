package doctor

import (
	"fmt"
	"strings"
)

// Database servers keep their data files open and rely on fsync and byte-range
// locks that NFS and SMB don't provide the way a local disk does.
var dbImages = []string{
	"postgres", "postgis", "timescaledb", "mysql", "mariadb", "percona", "mongo",
	"redis", "valkey", "influxdb", "clickhouse", "couchdb", "cassandra",
	"elasticsearch", "opensearch", "etcd",
}

// Apps that keep a SQLite database in their data folder. SQLite's locking is
// the usual cause of "database is locked" errors on network shares.
var sqliteApps = []string{
	"sonarr", "radarr", "lidarr", "readarr", "prowlarr", "bazarr", "whisparr",
	"jellyfin", "plex", "pms-docker", "emby", "home-assistant", "vaultwarden",
	"uptime-kuma", "overseerr", "jellyseerr", "audiobookshelf", "navidrome",
	"paperless", "immich", "gitea", "forgejo",
}

// imageName returns the last path element of an image reference without tag
// or digest: "ghcr.io/linuxserver/sonarr:latest" becomes "sonarr".
func imageName(ref string) string {
	ref = strings.ToLower(ref)
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	ref = ref[strings.LastIndex(ref, "/")+1:]
	if i := strings.Index(ref, ":"); i >= 0 {
		ref = ref[:i]
	}
	return ref
}

func dbKind(image string) string {
	name := imageName(image)
	for _, d := range dbImages {
		if name == d || strings.HasPrefix(name, d+"-") {
			return "database"
		}
	}
	for _, a := range sqliteApps {
		if strings.Contains(name, a) {
			return "sqlite"
		}
	}
	return ""
}

func checkNetworkDB(f *Facts) ([]Finding, bool) {
	if f.Project == nil || f.FSType == nil {
		return nil, false
	}
	var findings []Finding
	for _, name := range sortedServices(f.Project) {
		svc := f.Project.Services[name]
		kind := dbKind(svc.Image)
		if kind == "" {
			continue
		}
		for _, v := range svc.Volumes {
			if v.Type != "bind" || v.Source == "" || v.ReadOnly {
				continue
			}
			fs := f.FSType(v.Source)
			if fs == "" {
				continue
			}
			share := map[string]string{"nfs": "an NFS share", "smb": "an SMB/CIFS share"}[fs]
			why := fmt.Sprintf("%s (%s) keeps its database in %s, which is on %s. Network file systems don't give databases the locking and fsync guarantees of a local disk: ", name, imageName(svc.Image), f.shortPath(v.Source), share)
			if kind == "sqlite" {
				why += "SQLite reports `database is locked` and can corrupt its file when locks get lost."
			} else {
				why += "the server can refuse to start, lose writes on a network hiccup, or corrupt its data files."
			}
			findings = append(findings, Finding{
				Severity: Warn,
				Title:    fmt.Sprintf("%s's data in %s is on %s", name, f.shortPath(v.Source), share),
				Why:      why,
				Fix: []string{
					"# keep the database on local disk, e.g. a named volume:",
					"volumes:",
					"  - " + name + "-data:" + v.Target,
					"# and put only media or backups on the share",
				},
			})
		}
	}
	return findings, true
}
