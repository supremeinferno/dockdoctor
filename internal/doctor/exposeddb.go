package doctor

import (
	"fmt"
	"sort"
	"strings"
)

// "5432:5432" publishes on every address the host has. On Linux, Docker's
// own iptables rules let that traffic in before ufw or firewalld see it, so
// the database is open to the LAN, or to the internet on a VPS. Bots scan
// for open Redis, MongoDB, Elasticsearch and Postgres ports around the clock.

func allAddresses(hostIP string) bool {
	switch strings.Trim(hostIP, "[]") {
	case "", "0.0.0.0", "::":
		return true
	}
	return false
}

type exposedDB struct {
	who, image string
	ports      []string // "6379" or "15432->5432"
}

func checkExposedDB(f *Facts) ([]Finding, bool) {
	if f.Project == nil && len(f.Containers) == 0 {
		return nil, false
	}
	var found []exposedDB
	seen := map[string]bool{} // Compose services already covered

	if f.Project != nil {
		for _, name := range sortedServices(f.Project) {
			svc := f.Project.Services[name]
			if dbKind(svc.Image) != "database" {
				continue
			}
			var ports []string
			for _, p := range svc.Ports {
				if p.proto() != "tcp" || !allAddresses(p.HostIP) {
					continue
				}
				for _, hp := range p.HostPorts() {
					ports = append(ports, portPair(hp, p.Target))
				}
			}
			seen[f.Project.Name+"/"+name] = true
			if len(ports) > 0 {
				found = append(found, exposedDB{who: name, image: svc.Image, ports: ports})
			}
		}
	}

	for _, c := range f.Containers {
		l := c.Config.Labels
		if !c.State.Running || dbKind(c.Config.Image) != "database" || seen[l["com.docker.compose.project"]+"/"+l["com.docker.compose.service"]] {
			continue
		}
		var ports []string
		dup := map[string]bool{}
		for spec, bindings := range c.NetworkSettings.Ports {
			target, proto, _ := strings.Cut(spec, "/")
			if proto != "tcp" {
				continue
			}
			for _, b := range bindings {
				if !allAddresses(b.HostIP) {
					continue
				}
				var hp, tp int
				fmt.Sscan(b.HostPort, &hp)
				fmt.Sscan(target, &tp)
				if pp := portPair(hp, tp); !dup[pp] {
					dup[pp] = true
					ports = append(ports, pp)
				}
			}
		}
		if len(ports) > 0 {
			sort.Strings(ports)
			found = append(found, exposedDB{who: c.ShortName(), image: c.Config.Image, ports: ports})
		}
	}

	if len(found) == 0 {
		return nil, true
	}
	var parts []string
	for _, e := range found {
		parts = append(parts, fmt.Sprintf("%s (%s, port %s)", e.who, imageName(e.image), strings.Join(e.ports, ", ")))
	}
	why := "Publishing a port without an address opens it on every network the host is on. Bots scan for open database ports around the clock, and a weak or default password, or Redis without one, is enough to lose or ransom the data."
	if f.GOOS == "linux" && !f.definesHostGateway() {
		why += " On Linux, Docker's iptables rules let this traffic in before ufw or firewalld see it, so the host firewall doesn't protect it."
	}
	first := found[0]
	hostPort, target, _ := strings.Cut(first.ports[0], "->")
	if target == "" {
		target = hostPort
	}
	return []Finding{{
		Severity: Warn,
		Title:    fmt.Sprintf("%s published to the whole network: %s", pluralVerb(len(found), "database is", "databases are"), strings.Join(parts, "; ")),
		Why:      why,
		Fix: []string{
			"# containers in the same Compose project reach it by service name, with no published port;",
			"# if the host itself needs it, publish it on localhost only:",
			"ports:",
			fmt.Sprintf(`  - "127.0.0.1:%s:%s"`, hostPort, target),
		},
		Docs: "https://docs.docker.com/engine/network/packet-filtering-firewalls/#docker-and-ufw",
	}}, true
}

func portPair(host, target int) string {
	if host == target || target == 0 {
		return fmt.Sprint(host)
	}
	return fmt.Sprintf("%d->%d", host, target)
}
