package doctor

import (
	"net/netip"
	"os"
	"testing"
	"time"
)

// from a real container: busybox httpd -p 127.0.0.1:80, plus a [::]:3000 listener
const procTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 31337 1 0000000000000000 100 0 0 10 0
   1: 0200A8C0:A1B2 0101A8C0:0050 01 00000000:00000000 00:00000000 00000000     0        0 31338 1 0000000000000000 20 4 30 10 -1
`
const procTCP6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0BB8 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4242 1 0000000000000000 100 0 0 10 0
   1: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4243 1 0000000000000000 100 0 0 10 0
`

func TestParseProcNetTCP(t *testing.T) {
	got := append(parseProcNetTCP(procTCP), parseProcNetTCP(procTCP6)...)
	want := []Listener{
		{netip.MustParseAddr("127.0.0.1"), 80},
		{netip.MustParseAddr("::"), 3000},
		{netip.MustParseAddr("::1"), 8080},
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("[%d] = %v, want %v", i, got[i], want[i])
		}
	}
}

func listenFacts(t *testing.T) *Facts {
	f := linuxFacts()
	f.Now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	f.Containers = []Container{
		container(t, `{"Name":"/web","State":{"Running":true,"Pid":10,"StartedAt":"2026-12-01T11:00:00Z"},
			"NetworkSettings":{"Ports":{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"8080"}],"9000/udp":[{"HostPort":"9000"}]}}}`),
	}
	return f
}

func TestListenLoopbackOnly(t *testing.T) {
	f := listenFacts(t)
	sys := System{ReadFile: func(p string) ([]byte, error) {
		switch p {
		case "/proc/10/net/tcp":
			return []byte(procTCP), nil
		case "/proc/10/net/tcp6":
			return []byte(procTCP6), nil
		}
		return nil, os.ErrNotExist
	}}
	gatherListeners(sys, f)
	wantOne(t, findings(t, "listen", f), Fail, "web listens only on localhost inside the container (port 80)")
}

func TestListenWrongPort(t *testing.T) {
	f := listenFacts(t)
	f.Listeners = map[string][]Listener{"web": {{netip.MustParseAddr("::"), 3000}, {netip.MustParseAddr("127.0.0.11"), 41234}}}
	fd := wantOne(t, findings(t, "listen", f), Warn, "Nothing listens on port 80 inside web")
	if fd.Fix[2] != `  - "8080:3000"` {
		t.Errorf("Fix = %q", fd.Fix)
	}

	// still starting up: give it a minute
	f.Containers[0].State.StartedAt = f.Now.Add(-10 * time.Second)
	if got := findings(t, "listen", f); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}

func TestListenAllAddresses(t *testing.T) {
	f := listenFacts(t)
	f.Listeners = map[string][]Listener{"web": {{netip.MustParseAddr("0.0.0.0"), 80}}}
	if got := findings(t, "listen", f); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}
