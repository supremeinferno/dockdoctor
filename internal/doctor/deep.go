package doctor

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"
)

// DeepImage is the only image --deep runs. It is pinned so the probes below
// behave the same everywhere, and never pulled implicitly.
const DeepImage = "busybox:1.36"

// deepScript runs inside the throwaway container and prints one marker per probe.
const deepScript = `echo RESOLV_BEGIN; cat /etc/resolv.conf; echo RESOLV_END
timeout 5 nslookup example.com >/dev/null 2>&1 && echo DNS_OK || echo DNS_FAIL
timeout 5 nc 1.1.1.1 443 </dev/null >/dev/null 2>&1 && echo NET_OK || echo NET_FAIL`

// DeepResult is what the --deep container found.
type DeepResult struct {
	ImageMissing bool
	Err          string
	Nameservers  []string
	DNSOK        bool
	NetOK        bool
}

// GatherDeep starts one throwaway container to test networking from inside.
// It is opt-in (--deep): everything else dockdoctor does only reads.
func GatherDeep(ctx context.Context, sys System, f *Facts) {
	if f.Info == nil {
		return
	}
	f.Deep = &DeepResult{}
	if _, _, err := sys.Run(ctx, "docker", "image", "inspect", DeepImage); err != nil {
		f.Deep.ImageMissing = true
		return
	}
	name := fmt.Sprintf("dockdoctor-deep-%d", os.Getpid())
	runCtx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	out, errOut, err := sys.Run(runCtx, "docker", "run", "--rm", "--name", name, DeepImage, "sh", "-c", deepScript)
	if runCtx.Err() != nil {
		// Interrupted or timed out: make sure the container doesn't outlive us.
		cleanup, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()
		_, _, _ = sys.Run(cleanup, "docker", "rm", "-f", name)
	}
	if err != nil && !strings.Contains(out, "RESOLV_END") {
		f.Deep.Err = firstLine(strings.TrimSpace(errOut + "\n" + err.Error()))
		return
	}
	parseDeep(out, f.Deep)
}

func parseDeep(out string, d *DeepResult) {
	inResolv := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "RESOLV_BEGIN":
			inResolv = true
		case line == "RESOLV_END":
			inResolv = false
		case inResolv:
			if fields := strings.Fields(line); len(fields) >= 2 && fields[0] == "nameserver" {
				d.Nameservers = append(d.Nameservers, fields[1])
			}
		case line == "DNS_OK":
			d.DNSOK = true
		case line == "NET_OK":
			d.NetOK = true
		}
	}
}

func checkDeep(f *Facts) ([]Finding, bool) {
	d := f.Deep
	if d == nil {
		return nil, false
	}
	switch {
	case d.ImageMissing:
		return []Finding{{
			Severity: Info,
			Title:    "--deep needs the " + DeepImage + " image",
			Why:      "dockdoctor doesn't pull images on its own. Pull it once, then run dockdoctor --deep again.",
			Fix:      []string{"docker pull " + DeepImage},
		}}, true
	case d.Err != "":
		return []Finding{{
			Severity: Warn,
			Title:    "The --deep test container didn't run",
			Why:      d.Err,
			Fix:      []string{"docker run --rm " + DeepImage + " true"},
		}}, true
	}

	var findings []Finding
	loopback := ""
	for _, ns := range d.Nameservers {
		if strings.HasPrefix(ns, "127.") && ns != "127.0.0.11" { // 127.0.0.11 is Docker's own DNS on user networks
			loopback = ns
		}
	}
	switch {
	case !d.NetOK:
		why := "A container on the default bridge couldn't open a TCP connection to 1.1.1.1:443, so image builds, package installs and API calls from containers fail."
		if f.IPForward == "0" {
			why += "\nIP forwarding is off on this host (net.ipv4.ip_forward=0), which Docker needs to route container traffic out."
		}
		findings = append(findings, Finding{
			Severity: Fail,
			Title:    "Containers have no outbound internet access",
			Why:      why + "\nCommon causes: IP forwarding off, a host firewall dropping forwarded traffic (firewalld, ufw's DEFAULT_FORWARD_POLICY), or \"iptables\": false in /etc/docker/daemon.json.",
			Fix: []string{
				"sysctl net.ipv4.ip_forward                  # should be 1",
				"grep -s iptables /etc/docker/daemon.json     # should not be false",
				"sudo iptables -S FORWARD | head              # look for a DROP before Docker's rules",
			},
			Docs: "https://docs.docker.com/engine/network/packet-filtering-firewalls/",
		})
	case !d.DNSOK:
		why := "A container could reach the internet by IP address but couldn't resolve example.com."
		if loopback != "" {
			why += "\nIts /etc/resolv.conf points to " + loopback + ", a resolver that only exists on the host, not inside containers (typically systemd-resolved's stub)."
		} else if len(d.Nameservers) > 0 {
			why += "\nIt asked " + strings.Join(d.Nameservers, ", ") + ", which didn't answer."
		}
		findings = append(findings, Finding{
			Severity: Fail,
			Title:    "Containers can't resolve DNS names",
			Why:      why,
			Fix: []string{
				"# give containers resolvers that work, in /etc/docker/daemon.json:",
				`{ "dns": ["1.1.1.1", "8.8.8.8"] }`,
				"sudo systemctl restart docker",
			},
			Docs: "https://docs.docker.com/engine/network/",
		})
	}
	return findings, true
}
