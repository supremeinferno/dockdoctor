package doctor

import (
	"strings"
	"testing"
)

func staleFacts() *Facts {
	f := linuxFacts()
	f.Images = map[string]ImageInfo{}
	for _, img := range []ImageInfo{
		{ID: "sha256:new", RepoTags: []string{"lscr.io/linuxserver/sonarr:latest"}},
		{ID: "sha256:old"}, // untagged once the newer one was pulled
		{ID: "sha256:redis", RepoTags: []string{"redis:7"}},
	} {
		f.Images[img.ID] = img
		for _, tag := range img.RepoTags {
			f.Images[tag] = img
		}
	}
	return f
}

func TestStaleImageComposeService(t *testing.T) {
	f := staleFacts()
	f.Containers = []Container{
		container(t, `{"Name":"/media-sonarr-1","Image":"sha256:old","Config":{"Image":"lscr.io/linuxserver/sonarr","Labels":{"com.docker.compose.service":"sonarr","com.docker.compose.project.working_dir":"/opt/media"}},"State":{"Running":true}}`),
		container(t, `{"Name":"/media-redis-1","Image":"sha256:redis","Config":{"Image":"redis:7","Labels":{"com.docker.compose.service":"redis","com.docker.compose.project.working_dir":"/opt/media"}},"State":{"Running":true}}`),
	}
	fd := wantOne(t, findings(t, "stale-images", f), Warn, "media-sonarr-1 (lscr.io/linuxserver/sonarr)")
	if len(fd.Fix) != 1 || fd.Fix[0] != "cd /opt/media && docker compose up -d sonarr" {
		t.Errorf("Fix = %q", fd.Fix)
	}
}

func TestStaleImageDockerRun(t *testing.T) {
	f := staleFacts()
	f.Containers = []Container{
		container(t, `{"Name":"/sonarr","Image":"sha256:old","Config":{"Image":"lscr.io/linuxserver/sonarr:latest"},"State":{"Running":true}}`),
	}
	fd := wantOne(t, findings(t, "stale-images", f), Warn, "1 container still runs")
	if !strings.Contains(strings.Join(fd.Fix, "\n"), "docker rm -f sonarr") {
		t.Errorf("Fix = %q", fd.Fix)
	}
}

func TestStaleImageIgnored(t *testing.T) {
	f := staleFacts()
	f.Containers = []Container{
		// stopped: it picks up nothing until it is recreated anyway, and isn't running old code
		container(t, `{"Name":"/a","Image":"sha256:old","Config":{"Image":"lscr.io/linuxserver/sonarr"},"State":{"Running":false}}`),
		// pinned by digest or ID
		container(t, `{"Name":"/b","Image":"sha256:old","Config":{"Image":"lscr.io/linuxserver/sonarr@sha256:abc"},"State":{"Running":true}}`),
		container(t, `{"Name":"/c","Image":"sha256:old","Config":{"Image":"sha256:old"},"State":{"Running":true}}`),
		// tag removed entirely: nothing newer to point at
		container(t, `{"Name":"/d","Image":"sha256:old","Config":{"Image":"example/gone:1"},"State":{"Running":true}}`),
	}
	if got := findings(t, "stale-images", f); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}

func TestShellQuote(t *testing.T) {
	for in, want := range map[string]string{
		"/opt/media":        "/opt/media",
		"/home/me/my stack": "'/home/me/my stack'",
		"/it's":             `'/it'\''s'`,
	} {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q) = %q, want %q", in, got, want)
		}
	}
}
