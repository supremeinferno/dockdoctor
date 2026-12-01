package doctor

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
)

// The daemon itself warns in `docker info` when it listens on TCP without TLS:
//
//	WARNING: API is accessible on http://0.0.0.0:2375 without encryption.
//	WARNING: API is accessible on https://0.0.0.0:2376 without TLS client verification.
//
// Anyone who can reach that port can start a privileged container and own the
// host; it's how most cryptominer break-ins on Docker hosts start.
var exposedAPI = regexp.MustCompile(`API is accessible on (https?://\S+?)\.? without (encryption|TLS client verification)`)

type exposedEndpoint struct {
	url      string
	loopback bool
}

func (f *Facts) exposedEndpoints() []exposedEndpoint {
	if f.Info == nil {
		return nil
	}
	var out []exposedEndpoint
	for _, w := range f.Info.Warnings {
		m := exposedAPI.FindStringSubmatch(w)
		if m == nil {
			continue
		}
		url := strings.TrimSuffix(m[1], ".")
		hostport := url[strings.Index(url, "://")+3:]
		host, _, err := net.SplitHostPort(hostport)
		if err != nil {
			host = hostport
		}
		ep := exposedEndpoint{url: url}
		if host == "localhost" {
			ep.loopback = true
		} else if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
			ep.loopback = a.IsLoopback()
		}
		out = append(out, ep)
	}
	return out
}

func checkExposedAPI(f *Facts) ([]Finding, bool) {
	if !f.daemonUp() {
		return nil, false
	}
	var open, local []string
	for _, ep := range f.exposedEndpoints() {
		if ep.loopback {
			local = append(local, ep.url)
		} else {
			open = append(open, ep.url)
		}
	}
	fix := []string{
		"# remove the tcp:// host from wherever it's set, then restart Docker:",
		"#   /etc/docker/daemon.json (\"hosts\"), a systemd override (systemctl cat docker), or Docker Desktop's",
		"#   \"Expose daemon on tcp://localhost:2375 without TLS\" setting",
		"# to use Docker from another machine, go over SSH instead:",
		"DOCKER_HOST=ssh://user@this-host docker ps",
	}
	docs := "https://docs.docker.com/engine/security/protect-access/"
	var findings []Finding
	if len(open) > 0 {
		findings = append(findings, Finding{
			Severity: Fail,
			Title:    fmt.Sprintf("The Docker API is open on the network without TLS: %s", strings.Join(open, ", ")),
			Why:      "Anyone who can reach this port can start a privileged container and take over the host, no password needed. Scanners find open Docker ports within hours; it's how most cryptominer break-ins on Docker hosts start.",
			Fix:      fix,
			Docs:     docs,
		})
	}
	if len(local) > 0 {
		findings = append(findings, Finding{
			Severity: Warn,
			Title:    fmt.Sprintf("The Docker API listens on localhost without TLS: %s", strings.Join(local, ", ")),
			Why:      "Every local user and process can use it to get root, bypassing the docker group and the socket's permissions, and web pages can reach it through DNS rebinding. The Unix socket does the same job safely.",
			Fix:      fix,
			Docs:     docs,
		})
	}
	return findings, true
}
