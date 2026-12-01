package doctor

import "testing"

func TestHealthyDeps(t *testing.T) {
	f := linuxFacts()
	f.Images = map[string]ImageInfo{
		"postgres:17-alpine": {},
		"busybox:1.36":       {},
	}
	withHC := ImageInfo{}
	withHC.Config.Healthcheck = &struct {
		Test []string `json:"Test"`
	}{Test: []string{"CMD", "/healthcheck"}}
	f.Images["example/has-hc:1"] = withHC

	f.Project = project(t, `{"name":"app","services":{
		"app":    {"image":"busybox:1.36","depends_on":{
			"db":{"condition":"service_healthy"},
			"cache":{"condition":"service_healthy"},
			"api":{"condition":"service_healthy"},
			"queue":{"condition":"service_healthy"},
			"plain":{"condition":"service_started"}}},
		"db":     {"image":"postgres:17-alpine"},
		"cache":  {"image":"busybox:1.36","healthcheck":{"test":["CMD","true"]}},
		"api":    {"image":"example/has-hc:1"},
		"queue":  {"image":"not/pulled:1"},
		"plain":  {"image":"busybox:1.36"}}}`)
	got := findings(t, "healthy-deps", f)
	if len(got) != 2 {
		t.Fatalf("got %d findings: %+v", len(got), got)
	}
	if got[0].Severity != Fail || got[0].Title != "app waits for db to be healthy, but db has no healthcheck" {
		t.Errorf("finding 0 = %+v", got[0])
	}
	if got[1].Severity != Info || got[1].Title[:31] != "app waits for queue to be healt" {
		t.Errorf("finding 1 = %+v", got[1])
	}
}

func TestHealthcheckDisabled(t *testing.T) {
	f := linuxFacts()
	withHC := ImageInfo{}
	withHC.Config.Healthcheck = &struct {
		Test []string `json:"Test"`
	}{Test: []string{"CMD", "/hc"}}
	f.Images = map[string]ImageInfo{"x:1": withHC}
	f.Project = project(t, `{"name":"app","services":{
		"a":{"image":"x:1","depends_on":{"b":{"condition":"service_healthy"}}},
		"b":{"image":"x:1","healthcheck":{"disable":true}}}}`)
	wantOne(t, findings(t, "healthy-deps", f), Fail, "b has no healthcheck")
}
