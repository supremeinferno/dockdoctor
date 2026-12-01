package doctor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

const deepOK = "RESOLV_BEGIN\nnameserver 192.168.65.7\nRESOLV_END\nDNS_OK\nNET_OK\n"

func deepSystem(run func(ctx context.Context, args []string) (string, string, error)) (System, *[]string) {
	var mu sync.Mutex
	var calls []string
	sys := fakeSystem{}.system()
	sys.Run = func(ctx context.Context, name string, args ...string) (string, string, error) {
		mu.Lock()
		calls = append(calls, strings.Join(append([]string{name}, args...), " "))
		mu.Unlock()
		if len(args) >= 2 && args[0] == "image" && args[1] == "inspect" {
			return "[]", "", nil
		}
		return run(ctx, args)
	}
	return sys, &calls
}

func TestDeepAllGood(t *testing.T) {
	sys, _ := deepSystem(func(context.Context, []string) (string, string, error) { return deepOK, "", nil })
	f := linuxFacts()
	GatherDeep(context.Background(), sys, f)
	if !f.Deep.DNSOK || !f.Deep.NetOK || f.Deep.Nameservers[0] != "192.168.65.7" {
		t.Fatalf("Deep = %+v", f.Deep)
	}
	if got := findings(t, "deep", f); len(got) != 0 {
		t.Errorf("findings = %+v", got)
	}
}

func TestDeepStubResolver(t *testing.T) {
	f := linuxFacts()
	f.Deep = &DeepResult{NetOK: true}
	parseDeep("RESOLV_BEGIN\nnameserver 127.0.0.53\nRESOLV_END\nDNS_FAIL\nNET_OK\n", f.Deep)
	fd := wantOne(t, findings(t, "deep", f), Fail, "can't resolve DNS")
	if !strings.Contains(fd.Why, "127.0.0.53") || !strings.Contains(fd.Fix[1], `"dns"`) {
		t.Errorf("finding = %+v", fd)
	}
}

func TestDeepNoInternet(t *testing.T) {
	f := linuxFacts()
	f.IPForward = "0"
	f.Deep = &DeepResult{}
	parseDeep("RESOLV_BEGIN\nnameserver 10.0.0.1\nRESOLV_END\nDNS_FAIL\nNET_FAIL\n", f.Deep)
	fd := wantOne(t, findings(t, "deep", f), Fail, "no outbound internet")
	if !strings.Contains(fd.Why, "ip_forward=0") {
		t.Errorf("Why = %q", fd.Why)
	}
}

func TestDeepImageMissingDoesNotPull(t *testing.T) {
	var calls []string
	sys := fakeSystem{}.system()
	sys.Run = func(_ context.Context, name string, args ...string) (string, string, error) {
		calls = append(calls, strings.Join(append([]string{name}, args...), " "))
		return "", "No such image", errors.New("exit status 1")
	}
	f := linuxFacts()
	GatherDeep(context.Background(), sys, f)
	wantOne(t, findings(t, "deep", f), Info, "needs the busybox")
	for _, c := range calls {
		if strings.Contains(c, "pull") || strings.Contains(c, " run ") {
			t.Errorf("unexpected command %q", c)
		}
	}
}

func TestDeepInterruptedRemovesContainer(t *testing.T) {
	sys, calls := deepSystem(func(ctx context.Context, args []string) (string, string, error) {
		if args[0] == "run" {
			<-ctx.Done() // the probe hangs until we're interrupted
			return "", "", ctx.Err()
		}
		return "", "", nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	f := linuxFacts()
	GatherDeep(ctx, sys, f)
	want := fmt.Sprintf("docker rm -f dockdoctor-deep-%d", os.Getpid())
	found := false
	for _, c := range *calls {
		found = found || c == want
	}
	if !found {
		t.Errorf("calls = %v, want %q", *calls, want)
	}
	if f.Deep.Err == "" {
		t.Error("no error reported for the interrupted run")
	}
}

func TestDeepSkippedWithoutFlag(t *testing.T) {
	if _, ran := checkDeep(linuxFacts()); ran {
		t.Error("deep check ran without --deep")
	}
}
