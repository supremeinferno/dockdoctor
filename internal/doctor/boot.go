package doctor

import (
	"fmt"
	"strings"
)

func checkBoot(f *Facts) ([]Finding, bool) {
	ranAny := false
	var findings []Finding

	// Docker itself must start at boot, or no restart policy can help.
	if f.daemonUp() && f.GOOS == "linux" && f.DockerBootState != "" {
		ranAny = true
		switch f.DockerBootState {
		case "enabled", "enabled-runtime", "static", "indirect", "alias", "generated":
		default:
			findings = append(findings, Finding{
				Severity: Warn,
				Title:    "Docker won't start after a reboot (systemctl: " + f.DockerBootState + ")",
				Why:      "The docker service isn't enabled, so after a reboot no containers come back until someone starts Docker by hand, whatever their restart policy says.",
				Fix:      []string{"sudo systemctl enable --now docker"},
			})
		}
	}

	if f.Project != nil {
		ranAny = true
		var none []string
		for _, name := range sortedServices(f.Project) {
			switch strings.TrimSpace(f.Project.Services[name].Restart) {
			case "", "no":
				none = append(none, name)
			}
		}
		if len(none) > 0 {
			findings = append(findings, Finding{
				Severity: Info,
				Title:    fmt.Sprintf("%s no restart policy: %s", pluralVerb(len(none), "service has", "services have"), strings.Join(none, ", ")),
				Why:      "Without one, a service that crashes stays down, and after a reboot it doesn't start again even when Docker does. Fine for one-off jobs, but usually not what a self-hosted app wants.",
				Fix: []string{
					"# in compose.yaml, for each long-running service:",
					"restart: unless-stopped",
				},
				Docs: "https://docs.docker.com/reference/compose-file/services/#restart",
			})
		}
	}
	return findings, ranAny
}
