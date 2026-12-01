package doctor

import (
	"fmt"
	"sort"
	"strings"
)

// uplinkMTU is the smallest MTU among the interfaces that carry a default
// route, in any routing table: a full-tunnel VPN such as wg-quick puts its
// default route in a table of its own.
func (f *Facts) uplinkMTU() (mtu int, dev string) {
	links := map[string]int{}
	for _, l := range f.Links {
		links[l.Name] = l.MTU
	}
	for _, r := range f.Routes {
		if r.Dst != "default" || r.Table == "local" || (r.Type != "" && r.Type != "unicast") {
			continue
		}
		if m := links[r.Dev]; m > 0 && (mtu == 0 || m < mtu) {
			mtu, dev = m, r.Dev
		}
	}
	return mtu, dev
}

// Docker doesn't adjust container MTUs to the host's. When the way out is
// smaller than 1500 (a VPN, PPPoE, some clouds), full-size packets from
// containers only get through if path MTU discovery works, and it often
// doesn't: TLS handshakes, git clone and apt then hang while ping works.
func checkMTU(f *Facts) ([]Finding, bool) {
	if !f.daemonUp() || f.GOOS != "linux" || f.Info.Rootless() || f.definesHostGateway() || len(f.Links) == 0 {
		return nil, false
	}
	up, dev := f.uplinkMTU()
	if up == 0 {
		return nil, false
	}
	var big []string
	for _, n := range f.Networks {
		if n.Bridge == "" {
			continue
		}
		mtu := n.MTU
		if mtu == 0 {
			mtu = 1500
		}
		if mtu > up {
			big = append(big, fmt.Sprintf("%s (%d)", n.Name, mtu))
		}
	}
	if len(big) == 0 {
		return nil, true
	}
	sort.Strings(big)
	want := fmt.Sprint(up)
	return []Finding{{
		Severity: Warn,
		Title:    fmt.Sprintf("Docker networks use a bigger MTU than the way out (%s: %d): %s", dev, up, strings.Join(big, ", ")),
		Why:      "Containers send full-size packets that don't fit through " + dev + ". Unless every hop on the path answers with \"fragmentation needed\", which VPNs and firewalls often don't, connections from containers hang: ping and DNS work, but TLS handshakes, git clone, apt and docker pull inside builds stall.",
		Fix: []string{
			"# /etc/docker/daemon.json (merge with what's there):",
			`{ "mtu": ` + want + `, "default-network-opts": { "bridge": { "com.docker.network.driver.mtu": "` + want + `" } } }`,
			"sudo systemctl restart docker",
			"# networks keep the MTU they were created with: recreate them",
			"docker compose down && docker compose up -d",
			"# networks made with docker network create: rm and create them again",
		},
		Docs: "https://docs.docker.com/engine/network/drivers/bridge/#options",
	}}, true
}
