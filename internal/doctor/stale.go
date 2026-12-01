package doctor

import (
	"fmt"
	"sort"
	"strings"
)

// A container keeps the image it was created from. `docker pull` or
// `docker compose pull` only moves the tag; until the container is created
// again it runs the old image, so the update seems to do nothing.
func checkStaleImages(f *Facts) ([]Finding, bool) {
	if !f.daemonUp() || len(f.Containers) == 0 || f.Images == nil {
		return nil, false
	}
	byDir := map[string][]string{} // Compose working dir -> services
	var plain, names []string
	for _, c := range f.Containers {
		if !c.State.Running && !c.State.Restarting {
			continue
		}
		ref := c.Config.Image
		if ref == "" || strings.Contains(ref, "@") || strings.HasPrefix(ref, "sha256:") {
			continue // pinned to a digest or an ID: it can't move
		}
		img, ok := f.Images[imageRef(ref)]
		if !ok || img.ID == "" || c.Image == "" || img.ID == c.Image {
			continue
		}
		names = append(names, fmt.Sprintf("%s (%s)", c.ShortName(), ref))
		l := c.Config.Labels
		if svc, dir := l["com.docker.compose.service"], l["com.docker.compose.project.working_dir"]; svc != "" && dir != "" {
			byDir[dir] = append(byDir[dir], svc)
		} else {
			plain = append(plain, c.ShortName())
		}
	}
	if len(names) == 0 {
		return nil, true
	}
	sort.Strings(names)

	var fix []string
	dirs := make([]string, 0, len(byDir))
	for dir := range byDir {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)
	for _, dir := range dirs {
		svcs := byDir[dir]
		sort.Strings(svcs)
		fix = append(fix, fmt.Sprintf("cd %s && docker compose up -d %s", shellQuote(dir), strings.Join(svcs, " ")))
	}
	if len(plain) > 0 {
		sort.Strings(plain)
		fix = append(fix,
			"# started with docker run: remove and start again with the same command",
			"docker rm -f "+strings.Join(plain, " "),
			"docker run ...    # your original command; it now uses the new image")
	}
	return []Finding{{
		Severity: Warn,
		Title:    fmt.Sprintf("%s an older image than the tag points to: %s", pluralVerb(len(names), "container still runs", "containers still run"), strings.Join(names, ", ")),
		Why:      "A newer image was pulled, but a container keeps the image it was created with. The update only takes effect once the container is created again; restarting it isn't enough.",
		Fix:      fix,
	}}, true
}

// shellQuote quotes s for a POSIX shell when it needs it.
func shellQuote(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._-+:@,", r))
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
