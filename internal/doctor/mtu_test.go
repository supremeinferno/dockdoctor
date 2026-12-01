package doctor

import (
	"strings"
	"testing"
)

func mtuFacts() *Facts {
	f := linuxFacts()
	f.Links = []HostLink{{"lo", 65536}, {"eth0", 1500}, {"wg0", 1420}, {"docker0", 1500}}
	f.Routes = []HostRoute{
		{Dst: "default", Dev: "eth0"},
		{Dst: "127.0.0.0/8", Dev: "lo", Table: "local", Type: "local"},
	}
	f.Networks = []DockerNetwork{
		{Name: "bridge", Bridge: "docker0", MTU: 1500},
		{Name: "app_default", Bridge: "br-0123456789ab"},
		{Name: "host"},
	}
	return f
}

func TestMTUFits(t *testing.T) {
	if got := findings(t, "mtu", mtuFacts()); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}

func TestMTUFullTunnelVPN(t *testing.T) {
	f := mtuFacts()
	// wg-quick: default route in its own table
	f.Routes = append(f.Routes, HostRoute{Dst: "default", Dev: "wg0", Table: "51820"})
	fd := wantOne(t, findings(t, "mtu", f), Warn, "(wg0: 1420): app_default (1500), bridge (1500)")
	if !strings.Contains(fd.Fix[1], `"mtu": 1420`) || !strings.Contains(fd.Fix[1], `"com.docker.network.driver.mtu": "1420"`) {
		t.Errorf("Fix = %q", fd.Fix)
	}

	// once the networks were made smaller
	for i := range f.Networks {
		f.Networks[i].MTU = 1420
	}
	if got := findings(t, "mtu", f); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}

func TestMTUPPPoE(t *testing.T) {
	f := mtuFacts()
	f.Links = append(f.Links, HostLink{"ppp0", 1492})
	f.Routes = []HostRoute{{Dst: "default", Dev: "ppp0"}}
	wantOne(t, findings(t, "mtu", f), Warn, "(ppp0: 1492)")
}

func TestMTUSkippedOnDesktop(t *testing.T) {
	f := mtuFacts()
	f.Info.OperatingSystem = "Docker Desktop"
	f.Routes = []HostRoute{{Dst: "default", Dev: "wg0"}}
	for _, c := range Checks {
		if c.ID == "mtu" {
			if _, ran := c.Run(f); ran {
				t.Fatal("ran on Docker Desktop")
			}
		}
	}
}
