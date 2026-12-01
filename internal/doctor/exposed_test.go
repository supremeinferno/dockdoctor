package doctor

import "testing"

func TestExposedAPIOnNetwork(t *testing.T) {
	f := linuxFacts()
	f.Info.Warnings = []string{
		"WARNING: API is accessible on http://0.0.0.0:2375 without encryption.\n         Access to the remote API is equivalent to root access on the host. Refer\n         to the 'Docker daemon attack surface' section in the documentation for\n         more information: https://docs.docker.com/go/attack-surface/",
		"WARNING: No swap limit support",
	}
	wantOne(t, findings(t, "exposed-api", f), Fail, "open on the network without TLS: http://0.0.0.0:2375")
}

func TestExposedAPIWithoutClientVerification(t *testing.T) {
	f := linuxFacts()
	f.Info.Warnings = []string{"WARNING: API is accessible on https://192.168.1.10:2376 without TLS client verification.\n"}
	wantOne(t, findings(t, "exposed-api", f), Fail, "https://192.168.1.10:2376")
}

func TestExposedAPILoopback(t *testing.T) {
	f := linuxFacts()
	f.Info.Warnings = []string{
		"WARNING: API is accessible on http://127.0.0.1:2375 without encryption.",
		"WARNING: API is accessible on http://[::1]:2375 without encryption.",
	}
	wantOne(t, findings(t, "exposed-api", f), Warn, "localhost without TLS: http://127.0.0.1:2375, http://[::1]:2375")
}

func TestExposedAPINone(t *testing.T) {
	f := linuxFacts()
	f.Info.Warnings = []string{"WARNING: bridge-nf-call-iptables is disabled"}
	if got := findings(t, "exposed-api", f); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}
