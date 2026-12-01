package doctor

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// dockerOwnedDevice reports whether a route's interface belongs to Docker.
func (f *Facts) dockerOwnedDevice(dev string) bool {
	if dev == "docker0" || dev == "docker_gwbridge" || strings.HasPrefix(dev, "br-") || strings.HasPrefix(dev, "veth") {
		return true
	}
	for _, n := range f.Networks {
		if n.Bridge != "" && n.Bridge == dev {
			return true
		}
	}
	return false
}

func checkSubnets(f *Facts) ([]Finding, bool) {
	if !f.daemonUp() || f.GOOS != "linux" || f.definesHostGateway() || len(f.Routes) == 0 {
		return nil, false
	}
	type hostNet struct {
		prefix netip.Prefix
		dev    string
		table  string
	}
	var host []hostNet
	for _, r := range f.Routes {
		if r.Dst == "" || r.Dst == "default" || f.dockerOwnedDevice(r.Dev) {
			continue
		}
		if r.Type != "" && r.Type != "unicast" {
			continue // local, broadcast, multicast and blackhole entries describe the host itself
		}
		p, err := netip.ParsePrefix(r.Dst)
		if err != nil {
			a, aerr := netip.ParseAddr(r.Dst) // a host route has no /len
			if aerr != nil {
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Addr().IsLinkLocalUnicast() || p.Addr().IsMulticast() {
			continue
		}
		host = append(host, hostNet{p.Masked(), r.Dev, r.Table})
	}

	var findings []Finding
	seen := map[string]bool{}
	networks := append([]DockerNetwork(nil), f.Networks...)
	sort.Slice(networks, func(i, j int) bool { return networks[i].Name < networks[j].Name })
	for _, n := range networks {
		for _, s := range n.Subnets {
			dp, err := netip.ParsePrefix(s)
			if err != nil {
				continue
			}
			for _, h := range host {
				if !dp.Overlaps(h.prefix) {
					continue
				}
				key := n.Name + "|" + h.prefix.String()
				if seen[key] {
					continue
				}
				seen[key] = true
				where := "via " + h.dev
				if h.table != "" && h.table != "main" {
					where += " (routing table " + h.table + ", typically a VPN)"
				}
				findings = append(findings, Finding{
					Severity: Warn,
					Title:    fmt.Sprintf("Docker network %s (%s) overlaps %s %s", n.Name, dp, h.prefix, where),
					Why: "Traffic to addresses in the overlap can be routed into the Docker bridge instead of your LAN or VPN, " +
						"so hosts there become unreachable from this machine, or from the containers, once the network exists. " +
						"It often shows up as \"the NAS / VPN stops working after docker compose up\".",
					Fix: []string{
						"# give Docker address ranges nothing else uses, in /etc/docker/daemon.json:",
						`{ "default-address-pools": [{ "base": "10.200.0.0/16", "size": 24 }] }`,
						"sudo systemctl restart docker",
						"# existing networks keep their subnet: recreate them",
						"docker compose down && docker compose up -d",
					},
					Docs: "https://docs.docker.com/reference/cli/dockerd/",
				})
			}
		}
	}
	return findings, true
}
