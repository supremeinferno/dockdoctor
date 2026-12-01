package doctor

import (
	"context"
	"strings"
	"testing"
)

// A NetBird-like ruleset: its own table with a forward chain that drops by
// default, plus the iptables-nft filter table Docker uses (ignored).
const nftNetbird = `{"nftables":[
 {"metainfo":{"version":"1.1.1","json_schema_version":1}},
 {"table":{"family":"ip","name":"filter","handle":1}},
 {"chain":{"family":"ip","table":"filter","name":"FORWARD","handle":1,"type":"filter","hook":"forward","prio":0,"policy":"drop"}},
 {"table":{"family":"ip","name":"netbird","handle":2}},
 {"chain":{"family":"ip","table":"netbird","name":"netbird-rt-fwd","handle":1,"type":"filter","hook":"forward","prio":0,"policy":"drop"}},
 {"chain":{"family":"ip","table":"netbird","name":"netbird-acl","handle":2}},
 {"rule":{"family":"ip","table":"netbird","chain":"netbird-rt-fwd","handle":3,"expr":[
   {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"wt0"}},
   {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":{"prefix":{"addr":"192.168.4.0","len":24}}}},
   {"accept":null}]}},
 {"rule":{"family":"ip","table":"netbird","chain":"netbird-acl","handle":4,"expr":[{"accept":null}]}}
]}`

func vpnFacts(t *testing.T) *Facts {
	t.Helper()
	f := linuxFacts()
	f.VPNIfaces = []string{"wt0"}
	f.Networks = []DockerNetwork{
		{Name: "bridge", Bridge: "docker0", Subnets: []string{"172.17.0.0/16"}},
		{Name: "proxy_default", Bridge: "br-0123456789ab", Subnets: []string{"172.18.0.0/16"}},
		{Name: "host"},
	}
	f.Containers = []Container{container(t, `{"Name":"/web","State":{"Running":true},"NetworkSettings":{"Ports":{"443/tcp":[{"HostIp":"0.0.0.0","HostPort":"8443"}]}}}`)}
	return f
}

func TestParseNftRuleset(t *testing.T) {
	chains, err := parseNftRuleset([]byte(nftNetbird))
	if err != nil {
		t.Fatal(err)
	}
	if len(chains) != 2 {
		t.Fatalf("base chains = %+v, want 2 (regular chains skipped)", chains)
	}
	rt := chains[1]
	if rt.Table != "netbird" || rt.Policy != "drop" || len(rt.Rules) != 1 {
		t.Fatalf("chain = %+v", rt)
	}
	r := rt.Rules[0]
	if !r.Accept || r.Iifnames[0] != "wt0" || r.Daddrs[0] != "192.168.4.0/24" {
		t.Errorf("rule = %+v", r)
	}
}

func TestVPNChainDropsDockerTraffic(t *testing.T) {
	f := vpnFacts(t)
	f.Root, f.NftRead = true, true
	f.NftChains, _ = parseNftRuleset([]byte(nftNetbird))
	fd := wantOne(t, findings(t, "vpn-forward", f), Warn, "netbird's forward chain ip netbird/netbird-rt-fwd drops traffic from wt0")
	want := []string{
		`sudo nft insert rule ip netbird netbird-rt-fwd iifname "wt0" ip daddr 172.17.0.0/16 accept`,
		`sudo nft insert rule ip netbird netbird-rt-fwd iifname "wt0" ip daddr 172.18.0.0/16 accept`,
	}
	for i, w := range want {
		if fd.Fix[i] != w {
			t.Errorf("Fix[%d] = %q, want %q", i, fd.Fix[i], w)
		}
	}
}

func TestVPNChainAlreadyAllows(t *testing.T) {
	f := vpnFacts(t)
	f.Root, f.NftRead = true, true
	f.NftChains, _ = parseNftRuleset([]byte(nftNetbird))
	// one rule that covers both Docker subnets
	f.NftChains[1].Rules = append(f.NftChains[1].Rules, NftRule{Iifnames: []string{"wt*"}, Daddrs: []string{"172.16.0.0/12"}, Accept: true})
	if got := findings(t, "vpn-forward", f); len(got) != 0 {
		t.Errorf("findings = %+v", got)
	}
}

func TestVPNWithoutRoot(t *testing.T) {
	wantOne(t, findings(t, "vpn-forward", vpnFacts(t)), Info, "run with sudo")
}

func TestVPNSkipped(t *testing.T) {
	f := vpnFacts(t)
	f.Containers = nil // nothing published: nothing for VPN users to reach
	if _, ran := checkVPN(f); ran {
		t.Error("ran without published ports")
	}
	f = vpnFacts(t)
	f.VPNIfaces = nil
	if _, ran := checkVPN(f); ran {
		t.Error("ran without a VPN interface")
	}
}

func TestGatherVPN(t *testing.T) {
	fs := fakeSystem{
		paths: map[string]string{"docker": "/usr/bin/docker", "nft": "/usr/sbin/nft"},
		cmds: map[string]fakeOut{
			"docker info --format {{json .}}": {stdout: `{"ServerVersion":"27.3.1"}`},
			"ip -j link show":                 {stdout: `[{"ifname":"lo"},{"ifname":"eth0"},{"ifname":"wt0"},{"ifname":"docker0"},{"ifname":"tailscale0"}]`},
			"nft -j list ruleset":             {stdout: nftNetbird},
		},
	}
	sys := fs.system()
	sys.Euid = func() int { return 0 }
	f := Gather(context.Background(), sys, nil)
	if strings.Join(f.VPNIfaces, ",") != "wt0,tailscale0" || !f.Root || !f.NftRead || len(f.NftChains) != 2 {
		t.Errorf("VPNIfaces=%v Root=%v NftRead=%v chains=%d", f.VPNIfaces, f.Root, f.NftRead, len(f.NftChains))
	}

	sys.Euid = func() int { return 1000 }
	f = Gather(context.Background(), sys, nil)
	if f.Root || f.NftRead {
		t.Error("read the ruleset without root")
	}
}

func TestVPNOneRulePerSubnetCounts(t *testing.T) {
	// The fix dockdoctor prints adds one rule per subnet; together they must clear the finding.
	f := vpnFacts(t)
	f.Root, f.NftRead = true, true
	f.NftChains, _ = parseNftRuleset([]byte(nftNetbird))
	f.NftChains[1].Rules = append(f.NftChains[1].Rules,
		NftRule{Iifnames: []string{"wt0"}, Daddrs: []string{"172.17.0.0/16"}, Accept: true},
		NftRule{Iifnames: []string{"wt0"}, Daddrs: []string{"172.18.0.0/16"}, Accept: true})
	if got := findings(t, "vpn-forward", f); len(got) != 0 {
		t.Errorf("findings after the suggested fix = %+v", got)
	}
	// Only half of it applied: still a finding.
	f.NftChains[1].Rules = f.NftChains[1].Rules[:len(f.NftChains[1].Rules)-1]
	wantOne(t, findings(t, "vpn-forward", f), Warn, "drops traffic from wt0")
}
