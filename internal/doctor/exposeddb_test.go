package doctor

import "testing"

func TestExposedDBCompose(t *testing.T) {
	f := linuxFacts()
	f.Project = project(t, `{"name":"app","services":{
		"cache": {"image":"redis:7","ports":[{"target":6379,"published":"6379","protocol":"tcp"}]},
		"db":    {"image":"postgres:17","ports":[{"target":5432,"published":"15432","host_ip":"0.0.0.0"}]},
		"local": {"image":"mysql:8","ports":[{"target":3306,"published":"3306","host_ip":"127.0.0.1"}]},
		"web":   {"image":"nginx","ports":[{"target":80,"published":"80"}]}
	}}`)
	fd := wantOne(t, findings(t, "exposed-db", f), Warn, "2 databases are published to the whole network: cache (redis, port 6379); db (postgres, port 15432->5432)")
	if fd.Fix[3] != `  - "127.0.0.1:6379:6379"` {
		t.Errorf("Fix = %q", fd.Fix)
	}
}

func TestExposedDBRunningContainer(t *testing.T) {
	f := linuxFacts()
	f.Containers = []Container{
		container(t, `{"Name":"/mongo","Config":{"Image":"mongo:7"},"State":{"Running":true},
			"NetworkSettings":{"Ports":{"27017/tcp":[{"HostIp":"0.0.0.0","HostPort":"27017"},{"HostIp":"::","HostPort":"27017"}]}}}`),
		container(t, `{"Name":"/es","Config":{"Image":"elasticsearch:8.15.0"},"State":{"Running":true},
			"NetworkSettings":{"Ports":{"9200/tcp":[{"HostIp":"127.0.0.1","HostPort":"9200"}]}}}`),
	}
	wantOne(t, findings(t, "exposed-db", f), Warn, "1 database is published to the whole network: mongo (mongo, port 27017)")
}

func TestExposedDBLocalOnly(t *testing.T) {
	f := linuxFacts()
	f.Project = project(t, `{"name":"app","services":{
		"db": {"image":"postgres:17","ports":[{"target":5432,"published":"5432","host_ip":"127.0.0.1"}]},
		"cache": {"image":"redis:7"}
	}}`)
	if got := findings(t, "exposed-db", f); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}
