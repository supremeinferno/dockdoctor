package doctor

import (
	"fmt"
	"sort"
	"strings"
)

// healthcheckState says whether a service will have a healthcheck:
// "yes", "no", or "unknown" when it depends on an image that isn't pulled.
func (f *Facts) healthcheckState(svc Service) string {
	if hc := svc.Healthcheck; hc != nil {
		if hc.Disable || (len(hc.Test) > 0 && strings.EqualFold(hc.Test[0], "NONE")) {
			return "no"
		}
		if len(hc.Test) > 0 {
			return "yes"
		}
	}
	img, ok := f.Images[imageRef(svc.Image)]
	if svc.Image == "" || !ok {
		return "unknown"
	}
	if hc := img.Config.Healthcheck; hc != nil && len(hc.Test) > 0 && !strings.EqualFold(hc.Test[0], "NONE") {
		return "yes"
	}
	return "no"
}

func checkHealthyDeps(f *Facts) ([]Finding, bool) {
	if f.Project == nil {
		return nil, false
	}
	var findings []Finding
	for _, name := range sortedServices(f.Project) {
		deps := f.Project.Services[name].DependsOn
		targets := make([]string, 0, len(deps))
		for target, d := range deps {
			if d.Condition == "service_healthy" {
				targets = append(targets, target)
			}
		}
		sort.Strings(targets)
		for _, target := range targets {
			svc, ok := f.Project.Services[target]
			if !ok {
				continue // compose config already rejects unknown services
			}
			switch f.healthcheckState(svc) {
			case "no":
				findings = append(findings, Finding{
					Severity: Fail,
					Title:    fmt.Sprintf("%s waits for %s to be healthy, but %s has no healthcheck", name, target, target),
					Why: "Neither the Compose file nor the image defines a healthcheck for " + target + ", so it never becomes healthy. " +
						"`docker compose up` fails with `dependency failed to start: container … has no healthcheck configured` (compose config doesn't catch this).",
					Fix: []string{
						"# add a healthcheck to " + target + " in compose.yaml, for example for Postgres:",
						"healthcheck:",
						`  test: ["CMD-SHELL", "pg_isready -U postgres"]`,
						"  interval: 5s",
						"  retries: 10",
						"# or wait for it to start instead: condition: service_started",
					},
					Docs: "https://docs.docker.com/compose/how-tos/startup-order/",
				})
			case "unknown":
				findings = append(findings, Finding{
					Severity: Info,
					Title:    fmt.Sprintf("%s waits for %s to be healthy; %s's image isn't pulled, so its healthcheck can't be checked", name, target, target),
					Why:      "The Compose file doesn't define a healthcheck for " + target + ". If its image doesn't define one either, `docker compose up` fails with `dependency failed to start`.",
					Fix:      []string{"docker compose pull " + target + " && dockdoctor"},
				})
			}
		}
	}
	return findings, true
}
