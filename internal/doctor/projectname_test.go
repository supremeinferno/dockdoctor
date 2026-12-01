package doctor

import "testing"

func projectNameFacts(t *testing.T) *Facts {
	f := linuxFacts()
	f.Project = project(t, `{"name":"app","services":{"web":{"image":"nginx"}}}`)
	f.ProjectDir = "/home/ada/client-b/app"
	f.Containers = []Container{
		container(t, `{"Name":"/app-web-1","Config":{"Labels":{"com.docker.compose.project":"app","com.docker.compose.project.working_dir":"/home/ada/client-a/app"}},"State":{"Running":true}}`),
		container(t, `{"Name":"/app-db-1","Config":{"Labels":{"com.docker.compose.project":"app","com.docker.compose.project.working_dir":"/home/ada/client-a/app"}},"State":{"Running":true}}`),
		container(t, `{"Name":"/other-web-1","Config":{"Labels":{"com.docker.compose.project":"other","com.docker.compose.project.working_dir":"/srv/other"}},"State":{"Running":true}}`),
	}
	return f
}

func TestProjectNameShared(t *testing.T) {
	f := projectNameFacts(t)
	fd := wantOne(t, findings(t, "project-name", f), Warn, `also called "app": /home/ada/client-a/app (app-db-1, app-web-1)`)
	if fd.Fix[1] != "name: client-b-app" {
		t.Errorf("Fix = %q", fd.Fix)
	}
}

func TestProjectNameOwnContainers(t *testing.T) {
	f := projectNameFacts(t)
	f.ProjectDir = "/home/ada/client-a/app"
	if got := findings(t, "project-name", f); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}

	// the same folder reached through a symlink
	f.ProjectDir = "/private/tmp/app"
	f.Containers[0].Config.Labels["com.docker.compose.project.working_dir"] = "/tmp/app"
	f.Containers = f.Containers[:1]
	f.realDirs = map[string]string{"/tmp/app": "/private/tmp/app"}
	if got := findings(t, "project-name", f); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}

func TestSanitizeProjectName(t *testing.T) {
	if got := sanitizeProjectName("My Client.B-app"); got != "myclientb-app" {
		t.Errorf("got %q", got)
	}
}
