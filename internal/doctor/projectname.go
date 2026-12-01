package doctor

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// Compose names a project after its folder unless told otherwise, so
// ~/a/app and ~/b/app are both "app". Compose finds its containers by that
// name alone: `docker compose up` in one folder recreates the other's
// services with this file's settings, lists the rest as orphans, and
// `down` or `--remove-orphans` deletes them.
func checkProjectName(f *Facts) ([]Finding, bool) {
	if f.Project == nil || f.ProjectDir == "" || !f.daemonUp() {
		return nil, false
	}
	others := map[string][]string{}
	for _, c := range f.Containers {
		l := c.Config.Labels
		wd := l["com.docker.compose.project.working_dir"]
		if l["com.docker.compose.project"] != f.Project.Name || wd == "" {
			continue
		}
		real := f.realDirs[wd]
		if real == "" {
			real = filepath.Clean(wd)
		}
		if real != f.ProjectDir {
			others[wd] = append(others[wd], c.ShortName())
		}
	}
	if len(others) == 0 {
		return nil, true
	}
	var parts []string
	for dir, names := range others {
		sort.Strings(names)
		parts = append(parts, fmt.Sprintf("%s (%s)", dir, strings.Join(names, ", ")))
	}
	sort.Strings(parts)

	suggested := f.Project.Name
	if parent := filepath.Base(filepath.Dir(f.ProjectDir)); parent != "" && parent != "/" && parent != "." {
		suggested = sanitizeProjectName(parent + "-" + f.Project.Name)
	}
	return []Finding{{
		Severity: Warn,
		Title:    fmt.Sprintf("Another Compose project is also called %q: %s", f.Project.Name, strings.Join(parts, "; ")),
		Why:      "Compose finds a project's containers by its name, which defaults to the folder name. Running docker compose here treats those containers as this project's: services with the same name get recreated from this file, the others show up as orphans, and down or --remove-orphans deletes them.",
		Fix: []string{
			"# give this project a name of its own, at the top of the Compose file:",
			"name: " + suggested,
			"# (or COMPOSE_PROJECT_NAME=" + suggested + " in .env)",
		},
		Docs: "https://docs.docker.com/compose/how-tos/project-name/",
	}}, true
}

// sanitizeProjectName keeps what Compose allows in a project name:
// lowercase letters, digits, dashes and underscores.
func sanitizeProjectName(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	return strings.TrimLeft(b.String(), "-_")
}
