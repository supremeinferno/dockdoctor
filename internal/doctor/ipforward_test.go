package doctor

import "testing"

func TestIPForwardOff(t *testing.T) {
	f := linuxFacts()
	f.IPForward = "0"
	wantOne(t, findings(t, "ip-forward", f), Fail, "net.ipv4.ip_forward=0")

	f.IPForward = "1"
	if got := findings(t, "ip-forward", f); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}

func TestIPForwardSkipped(t *testing.T) {
	for name, edit := range map[string]func(*Facts){
		"unknown":        func(f *Facts) { f.IPForward = "" },
		"rootless":       func(f *Facts) { f.Info.SecurityOptions = []string{"name=rootless"} },
		"docker desktop": func(f *Facts) { f.Info.OperatingSystem = "Docker Desktop" },
	} {
		f := linuxFacts()
		f.IPForward = "0"
		edit(f)
		for _, c := range Checks {
			if c.ID == "ip-forward" {
				if _, ran := c.Run(f); ran {
					t.Errorf("%s: ran", name)
				}
			}
		}
	}
}
