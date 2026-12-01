package doctor

import "testing"

func TestImageName(t *testing.T) {
	cases := map[string]string{
		"postgres:17-alpine":                "postgres",
		"ghcr.io/linuxserver/sonarr:latest": "sonarr",
		"lscr.io/linuxserver/radarr":        "radarr",
		"vaultwarden/server@sha256:abc":     "server",
		"localhost:5000/mariadb:11":         "mariadb",
	}
	for in, want := range cases {
		if got := imageName(in); got != want {
			t.Errorf("imageName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNetworkDB(t *testing.T) {
	f := linuxFacts()
	f.Dir = "/home/ada/app"
	shares := map[string]string{"/mnt/nas/pg": "nfs", "/mnt/nas/sonarr": "smb", "/mnt/nas/media": "nfs"}
	f.FSType = func(p string) string { return shares[p] }
	f.Project = project(t, `{"name":"app","services":{
		"db":     {"image":"postgres:17","volumes":[{"type":"bind","source":"/mnt/nas/pg","target":"/var/lib/postgresql/data"}]},
		"sonarr": {"image":"lscr.io/linuxserver/sonarr","volumes":[
			{"type":"bind","source":"/mnt/nas/sonarr","target":"/config"},
			{"type":"bind","source":"/mnt/nas/media","target":"/tv","read_only":true}]},
		"web":    {"image":"nginx","volumes":[{"type":"bind","source":"/mnt/nas/media","target":"/usr/share/nginx/html"}]},
		"local":  {"image":"mariadb:11","volumes":[{"type":"bind","source":"/home/ada/app/db","target":"/var/lib/mysql"}]}}}`)
	got := findings(t, "network-db", f)
	if len(got) != 2 {
		t.Fatalf("got %d findings: %+v", len(got), got)
	}
	if got[0].Title != "db's data in /mnt/nas/pg is on an NFS share" {
		t.Errorf("finding 0 = %q", got[0].Title)
	}
	if got[1].Title != "sonarr's data in /mnt/nas/sonarr is on an SMB/CIFS share" || got[1].Fix[2] != "  - sonarr-data:/config" {
		t.Errorf("finding 1 = %+v", got[1])
	}
}
