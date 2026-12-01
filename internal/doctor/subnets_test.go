package doctor

import (
	"context"
	"strings"
	"testing"
)

func subnetFacts() *Facts {
	f := linuxFacts()
	f.Networks = []DockerNetwork{
		{Name: "bridge", Bridge: "docker0", Subnets: []string{"172.17.0.0/16"}},
		{Name: "app_default", Bridge: "br-1234567890ab", Subnets: []string{"192.168.1.0/20"}},
		{Name: "ipv6net", Bridge: "br-ffffffffffff", Subnets: []string{"fd00:dead::/64"}},
	}
	f.Routes = []HostRoute{
		{Dst: "default", Dev: "eth0"},
		{Dst: "172.17.0.0/16", Dev: "docker0"},          // Docker's own route
		{Dst: "192.168.1.0/20", Dev: "br-1234567890ab"}, // Docker's own route
		{Dst: "192.168.4.0/24", Dev: "eth0"},            // the LAN, inside app_default's /20
		{Dst: "100.64.0.0/10", Dev: "tailscale0", Table: "52"},
		{Dst: "192.168.4.10", Dev: "eth0", Type: "local", Table: "local"},
		{Dst: "fe80::/64", Dev: "eth0"},
	}
	return f
}

func TestSubnetOverlap(t *testing.T) {
	fd := wantOne(t, findings(t, "subnets", subnetFacts()), Warn, "app_default (192.168.1.0/20) overlaps 192.168.4.0/24 via eth0")
	if !strings.Contains(fd.Fix[1], "default-address-pools") {
		t.Errorf("Fix = %v", fd.Fix)
	}
}

func TestSubnetOverlapVPNTable(t *testing.T) {
	f := subnetFacts()
	f.Networks = append(f.Networks, DockerNetwork{Name: "cgnat", Bridge: "br-aaaaaaaaaaaa", Subnets: []string{"100.100.0.0/16"}})
	got := findings(t, "subnets", f)
	if len(got) != 2 || !strings.Contains(got[1].Title, "cgnat") || !strings.Contains(got[1].Title, "routing table 52") {
		t.Fatalf("findings = %+v", got)
	}
}

func TestSubnetsSkipped(t *testing.T) {
	f := subnetFacts()
	f.Info.OperatingSystem = "Docker Desktop"
	if _, ran := checkSubnets(f); ran {
		t.Error("ran against Docker Desktop")
	}
	f = subnetFacts()
	f.Routes = nil
	if _, ran := checkSubnets(f); ran {
		t.Error("ran without route data")
	}
}

func TestGatherNetworks(t *testing.T) {
	fs := fakeSystem{
		paths: map[string]string{"docker": "/usr/bin/docker"},
		cmds: map[string]fakeOut{
			"docker info --format {{json .}}": {stdout: `{"ServerVersion":"27.3.1"}`},
			"docker compose version --short":  {stdout: "2.29.7"},
			"docker ps -aq":                   {stdout: ""},
			"docker network ls -q":            {stdout: "aaa\nbbb\n"},
			"docker network inspect aaa bbb": {stdout: `[
				{"Id":"aaa","Name":"bridge","Driver":"bridge","Options":{"com.docker.network.bridge.name":"docker0"},"IPAM":{"Config":[{"Subnet":"172.17.0.0/16"}]}},
				{"Id":"bbbbbbbbbbbbbbbb","Name":"app_default","Driver":"bridge","Options":{},"IPAM":{"Config":[{"Subnet":"172.18.0.0/16"}]}}]`},
			"ip -j -4 route show table all": {stdout: `[{"dst":"default","dev":"eth0"},{"type":"local","dst":"127.0.0.1","dev":"lo","table":"local"}]`},
			"ip -j -6 route show table all": {stdout: `[{"dst":"fe80::/64","dev":"eth0"}]`},
		},
	}
	f := Gather(context.Background(), fs.system(), nil)
	if len(f.Networks) != 2 || f.Networks[0].Bridge != "docker0" || f.Networks[1].Bridge != "br-bbbbbbbbbbbb" {
		t.Errorf("Networks = %+v", f.Networks)
	}
	if len(f.Routes) != 3 || f.Routes[1].Table != "local" {
		t.Errorf("Routes = %+v", f.Routes)
	}
}
