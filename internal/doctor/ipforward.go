package doctor

// Docker turns net.ipv4.ip_forward on when it starts, but anything that
// reloads sysctl settings afterwards (sysctl --system, a ufw or VPN setup,
// some netplan and Kubernetes tools) can turn it off again. From then on
// containers on bridge networks can't reach anything outside the host,
// while the host itself works fine.
func checkIPForward(f *Facts) ([]Finding, bool) {
	if !f.daemonUp() || f.GOOS != "linux" || f.Info.Rootless() || f.definesHostGateway() || f.IPForward == "" {
		return nil, false
	}
	if f.IPForward != "0" {
		return nil, true
	}
	return []Finding{{
		Severity: Fail,
		Title:    "IP forwarding is off (net.ipv4.ip_forward=0), so containers can't reach the internet",
		Why:      "Docker routes container traffic out through the host, which needs IP forwarding. Docker turns it on when it starts, but something switched it off since, often a sysctl reload, a firewall or a VPN setup. Pulls still work (the daemon runs on the host), but apt, pip, npm and API calls inside containers time out.",
		Fix: []string{
			"sudo sysctl -w net.ipv4.ip_forward=1",
			"# keep it on after reboots and sysctl reloads:",
			"echo 'net.ipv4.ip_forward = 1' | sudo tee /etc/sysctl.d/99-docker.conf",
			"grep -rs ip_forward /etc/sysctl.conf /etc/sysctl.d /etc/ufw/sysctl.conf   # find what turns it off",
		},
		Docs: "https://docs.docker.com/engine/network/packet-filtering-firewalls/",
	}}, true
}
