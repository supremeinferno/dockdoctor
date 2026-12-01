package doctor

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Listener is one listening TCP socket inside a container.
type Listener struct {
	Addr netip.Addr
	Port int
}

// parseProcNetTCP reads the listening sockets from /proc/<pid>/net/tcp or tcp6.
func parseProcNetTCP(data string) []Listener {
	var out []Listener
	for _, line := range strings.Split(data, "\n")[1:] {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[3] != "0A" { // 0A = LISTEN
			continue
		}
		hostHex, portHex, ok := strings.Cut(fields[1], ":")
		if !ok {
			continue
		}
		port, err := strconv.ParseUint(portHex, 16, 16)
		if err != nil {
			continue
		}
		raw, err := hex.DecodeString(hostHex)
		if err != nil || (len(raw) != 4 && len(raw) != 16) {
			continue
		}
		// the kernel prints each 32-bit word in host (little-endian) order
		for i := 0; i < len(raw); i += 4 {
			raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
		}
		addr, _ := netip.AddrFromSlice(raw)
		out = append(out, Listener{Addr: addr.Unmap(), Port: int(port)})
	}
	return out
}

func gatherListeners(sys System, f *Facts) {
	if sys.ReadFile == nil || f.definesHostGateway() {
		return
	}
	for _, c := range f.Containers {
		if !c.State.Running || c.State.Pid <= 0 || len(c.tcpTargets()) == 0 {
			continue
		}
		var ls []Listener
		read := false
		for _, name := range []string{"tcp", "tcp6"} {
			data, err := sys.ReadFile(filepath.Join("/proc", fmt.Sprint(c.State.Pid), "net", name))
			if err != nil {
				continue
			}
			read = true
			ls = append(ls, parseProcNetTCP(string(data))...)
		}
		if read {
			if f.Listeners == nil {
				f.Listeners = map[string][]Listener{}
			}
			f.Listeners[c.ShortName()] = ls
		}
	}
}

// tcpTargets are the container ports published on the host.
func (c Container) tcpTargets() []int {
	var ports []int
	for spec, bindings := range c.NetworkSettings.Ports {
		port, proto, _ := strings.Cut(spec, "/")
		if proto != "tcp" || len(bindings) == 0 {
			continue
		}
		if n, err := strconv.Atoi(port); err == nil {
			ports = append(ports, n)
		}
	}
	sort.Ints(ports)
	return ports
}

// startupGrace is how long an app gets to open its port before an empty
// port counts as a problem.
const startupGrace = time.Minute

func checkListen(f *Facts) ([]Finding, bool) {
	if len(f.Listeners) == 0 {
		return nil, false
	}
	var findings []Finding
	for _, c := range f.Containers {
		ls, ok := f.Listeners[c.ShortName()]
		if !ok {
			continue
		}
		var loopback, missing []string
		for _, port := range c.tcpTargets() {
			reachable, local := false, false
			for _, l := range ls {
				if l.Port != port {
					continue
				}
				if l.Addr.IsLoopback() {
					local = true
				} else {
					reachable = true
				}
			}
			switch {
			case reachable:
			case local:
				loopback = append(loopback, fmt.Sprint(port))
			case f.Now.Sub(c.State.StartedAt) > startupGrace:
				missing = append(missing, fmt.Sprint(port))
			}
		}
		name := c.ShortName()
		if len(loopback) > 0 {
			findings = append(findings, Finding{
				Severity: Fail,
				Title:    fmt.Sprintf("%s listens only on localhost inside the container (port %s), so its published port can't reach it", name, strings.Join(loopback, ", ")),
				Why:      "Inside a container, 127.0.0.1 is the container itself. Docker forwards published ports to the container's own network address, where nothing answers, so connections get reset or an empty reply.",
				Fix: []string{
					"# make the app listen on all addresses, for example:",
					"flask run --host 0.0.0.0    |  vite --host 0.0.0.0    |  next dev -H 0.0.0.0",
					"uvicorn app:app --host 0.0.0.0    |  rails s -b 0.0.0.0    |  HOST=0.0.0.0 for many Node apps",
				},
			})
		}
		if len(missing) > 0 {
			var others []string
			seen := map[int]bool{}
			for _, l := range ls {
				if !seen[l.Port] && !l.Addr.IsLoopback() {
					seen[l.Port] = true
					others = append(others, fmt.Sprint(l.Port))
				}
			}
			sort.Slice(others, func(i, j int) bool { a, _ := strconv.Atoi(others[i]); b, _ := strconv.Atoi(others[j]); return a < b })
			why := "Docker forwards the published port to a port inside the container where nothing is listening. The mapping is host:container, and the container side has to be the port the app uses."
			host := "8080"
			if b := c.NetworkSettings.Ports[missing[0]+"/tcp"]; len(b) > 0 && b[0].HostPort != "" {
				host = b[0].HostPort
			}
			app := "<the port the app listens on>"
			if len(others) > 0 {
				why += " The app listens on " + strings.Join(others, ", ") + " instead."
				app = others[0]
			}
			fix := []string{"# in compose.yaml, the right-hand side is the app's port:", "ports:", fmt.Sprintf(`  - "%s:%s"`, host, app)}
			findings = append(findings, Finding{
				Severity: Warn,
				Title:    fmt.Sprintf("Nothing listens on port %s inside %s, though it's published", strings.Join(missing, ", "), name),
				Why:      why,
				Fix:      fix,
			})
		}
	}
	return findings, true
}
