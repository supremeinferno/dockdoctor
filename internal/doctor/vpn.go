package doctor

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

// vpnIface matches interface names that mesh VPNs and tunnels create:
// NetBird (wt0), Tailscale, WireGuard, OpenVPN/tun, ZeroTier, NordLynx.
var vpnIface = regexp.MustCompile(`^(wt[0-9]+|tailscale[0-9]*|wg[0-9A-Za-z_-]*|tun[0-9]+|zt[0-9a-z]+|nordlynx)$`)

// NftChain is a base chain from `nft -j list ruleset`, with the parts of its
// rules this check reads.
type NftChain struct {
	Family, Table, Name, Hook, Policy string
	Rules                             []NftRule
}

// NftRule is a simplified rule: which input interfaces and destination
// prefixes it matches, and whether it accepts.
type NftRule struct {
	Iifnames []string
	Daddrs   []string
	Accept   bool
}

func gatherVPN(ctx context.Context, sys System, f *Facts) {
	if out, _, err := sys.Run(ctx, "ip", "-j", "link", "show"); err == nil {
		var links []struct {
			Name string `json:"ifname"`
		}
		if json.Unmarshal([]byte(out), &links) == nil {
			for _, l := range links {
				if vpnIface.MatchString(l.Name) {
					f.VPNIfaces = append(f.VPNIfaces, l.Name)
				}
			}
		}
	}
	if len(f.VPNIfaces) == 0 || sys.Euid == nil || sys.Euid() != 0 {
		return
	}
	f.Root = true
	if _, err := sys.LookPath("nft"); err != nil {
		return
	}
	out, _, err := sys.Run(ctx, "nft", "-j", "list", "ruleset")
	if err != nil {
		return
	}
	f.NftChains, _ = parseNftRuleset([]byte(out))
	f.NftRead = f.NftChains != nil
}

func parseNftRuleset(data []byte) ([]NftChain, error) {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	chains := []NftChain{}
	index := map[string]int{}
	key := func(fam, table, chain string) string { return fam + "|" + table + "|" + chain }
	for _, obj := range doc.Nftables {
		if raw, ok := obj["chain"]; ok {
			var c struct {
				Family, Table, Name, Hook, Policy string
			}
			if json.Unmarshal(raw, &c) == nil && c.Hook != "" {
				index[key(c.Family, c.Table, c.Name)] = len(chains)
				chains = append(chains, NftChain{Family: c.Family, Table: c.Table, Name: c.Name, Hook: c.Hook, Policy: c.Policy})
			}
		}
	}
	for _, obj := range doc.Nftables {
		raw, ok := obj["rule"]
		if !ok {
			continue
		}
		var r struct {
			Family, Table, Chain string
			Expr                 []map[string]json.RawMessage `json:"expr"`
		}
		if json.Unmarshal(raw, &r) != nil {
			continue
		}
		i, ok := index[key(r.Family, r.Table, r.Chain)]
		if !ok {
			continue // rules in regular (jump target) chains aren't read
		}
		chains[i].Rules = append(chains[i].Rules, parseNftRule(r.Expr))
	}
	return chains, nil
}

func parseNftRule(exprs []map[string]json.RawMessage) NftRule {
	var rule NftRule
	for _, e := range exprs {
		if _, ok := e["accept"]; ok {
			rule.Accept = true
		}
		raw, ok := e["match"]
		if !ok {
			continue
		}
		var m struct {
			Op    string          `json:"op"`
			Left  json.RawMessage `json:"left"`
			Right json.RawMessage `json:"right"`
		}
		if json.Unmarshal(raw, &m) != nil || (m.Op != "" && m.Op != "==" && m.Op != "in") {
			continue
		}
		var left struct {
			Meta    *struct{ Key string }   `json:"meta"`
			Payload *struct{ Field string } `json:"payload"`
		}
		_ = json.Unmarshal(m.Left, &left)
		values := nftValues(m.Right)
		switch {
		case left.Meta != nil && left.Meta.Key == "iifname":
			rule.Iifnames = append(rule.Iifnames, values...)
		case left.Payload != nil && left.Payload.Field == "daddr":
			rule.Daddrs = append(rule.Daddrs, values...)
		}
	}
	return rule
}

// nftValues reads a match's right-hand side: a string, a prefix or a set of either.
func nftValues(raw json.RawMessage) []string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return []string{s}
	}
	var obj struct {
		Prefix *struct {
			Addr string `json:"addr"`
			Len  int    `json:"len"`
		} `json:"prefix"`
		Set []json.RawMessage `json:"set"`
	}
	if json.Unmarshal(raw, &obj) != nil {
		return nil
	}
	if obj.Prefix != nil {
		return []string{fmt.Sprintf("%s/%d", obj.Prefix.Addr, obj.Prefix.Len)}
	}
	var out []string
	for _, item := range obj.Set {
		out = append(out, nftValues(item)...)
	}
	return out
}

// iptablesCompat are the tables iptables-nft creates (Docker's and ufw's rules live there).
var iptablesCompat = map[string]bool{"filter": true, "nat": true, "mangle": true, "raw": true, "security": true}

// dockerSubnets returns the IPv4/IPv6 subnets of Docker's bridge networks.
func (f *Facts) dockerSubnets() []netip.Prefix {
	var out []netip.Prefix
	for _, n := range f.Networks {
		if n.Bridge == "" {
			continue
		}
		for _, s := range n.Subnets {
			if p, err := netip.ParsePrefix(s); err == nil {
				out = append(out, p.Masked())
			}
		}
	}
	return out
}

// allowsVPN reports whether a chain's accept rules, together, let traffic
// from iface reach every Docker subnet. One rule per subnet counts as well as
// one rule for all of them.
func allowsVPN(c NftChain, iface string, subnets []netip.Prefix) bool {
	var prefixes []netip.Prefix
	for _, r := range c.Rules {
		if !r.Accept || !matchesIface(r.Iifnames, iface) {
			continue
		}
		if len(r.Daddrs) == 0 {
			return true // accepts everything from this interface
		}
		for _, d := range r.Daddrs {
			if p, ok := parsePrefixOrAddr(d); ok {
				prefixes = append(prefixes, p)
			}
		}
	}
	for _, s := range subnets {
		covered := false
		for _, p := range prefixes {
			if p.Bits() <= s.Bits() && p.Contains(s.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

// matchesIface reports whether an iifname match (empty = any, "wt*" = prefix) includes iface.
func matchesIface(names []string, iface string) bool {
	if len(names) == 0 {
		return true
	}
	for _, n := range names {
		if n == iface || (strings.HasSuffix(n, "*") && strings.HasPrefix(iface, strings.TrimSuffix(n, "*"))) {
			return true
		}
	}
	return false
}

func parsePrefixOrAddr(s string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

func (f *Facts) publishedPorts() bool {
	for _, c := range f.Containers {
		if !c.State.Running {
			continue
		}
		for _, bindings := range c.NetworkSettings.Ports {
			for _, b := range bindings {
				if b.HostPort != "" {
					return true
				}
			}
		}
	}
	return false
}

func checkVPN(f *Facts) ([]Finding, bool) {
	if !f.daemonUp() || f.GOOS != "linux" || f.definesHostGateway() || len(f.VPNIfaces) == 0 || !f.publishedPorts() {
		return nil, false
	}
	ifaces := strings.Join(f.VPNIfaces, ", ")
	if !f.Root || !f.NftRead {
		return []Finding{{
			Severity: Info,
			Title:    "A VPN interface is up (" + ifaces + "): run with sudo to check its firewall",
			Why: "Docker rewrites the destination of published-port traffic (DNAT) before the forward filter runs, so a VPN's own forward rules see " +
				"the container's bridge address, which they usually don't allow. If published ports work on the LAN but time out over the VPN, that's the likely cause. " +
				"Reading the nftables ruleset needs root.",
			Fix: []string{"sudo dockdoctor"},
		}}, true
	}
	subnets := f.dockerSubnets()
	var findings []Finding
	for _, c := range f.NftChains {
		if c.Hook != "forward" || c.Policy != "drop" || iptablesCompat[c.Table] || strings.Contains(strings.ToLower(c.Table), "docker") {
			continue
		}
		for _, iface := range f.VPNIfaces {
			if allowsVPN(c, iface, subnets) {
				continue
			}
			var fix []string
			sorted := append([]netip.Prefix(nil), subnets...)
			sort.Slice(sorted, func(i, j int) bool { return sorted[i].String() < sorted[j].String() })
			for _, s := range sorted {
				fam := "ip"
				if s.Addr().Is6() {
					fam = "ip6"
				}
				if (c.Family == "ip" && fam == "ip6") || (c.Family == "ip6" && fam == "ip") {
					continue
				}
				fix = append(fix, fmt.Sprintf("sudo nft insert rule %s %s %s iifname %q %s daddr %s accept", c.Family, c.Table, c.Name, iface, fam, s))
			}
			fix = append(fix, "# the VPN may rewrite its rules on restart: check its docs for routing to local networks, or add this from a hook")
			findings = append(findings, Finding{
				Severity: Warn,
				Title:    fmt.Sprintf("%s's forward chain %s %s/%s drops traffic from %s to Docker containers", c.Table, c.Family, c.Table, c.Name, iface),
				Why: "Docker rewrites the destination of published-port traffic (DNAT) in prerouting, before this chain runs, so the packet arrives here addressed to the " +
					"container's bridge IP. The chain's policy is drop and none of its accept rules cover " + iface + " → the Docker subnets, so requests over the VPN " +
					"time out (or show up as 502 behind a reverse proxy) while the same ports work from the LAN.",
				Fix: fix,
			})
		}
	}
	return findings, true
}
