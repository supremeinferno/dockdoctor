package doctor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o755); err != nil {
		t.Fatal(err)
	}
}

func crlfProject(t *testing.T, dir string) *Project {
	return project(t, `{"name":"app","services":{
		"api":  {"build":{"context":`+jsonString(filepath.Join(dir, "api"))+`,"dockerfile":"Dockerfile"}},
		"web":  {"image":"nginx","volumes":[{"type":"bind","source":`+jsonString(filepath.Join(dir, "start.sh"))+`,"target":"/start.sh"}]},
		"ok":   {"build":{"context":`+jsonString(filepath.Join(dir, "ok"))+`}},
		"fixed":{"build":{"context":`+jsonString(filepath.Join(dir, "fixed"))+`}}
	}}`)
}

func jsonString(s string) string { return `"` + strings.ReplaceAll(s, `\`, `\\`) + `"` }

func TestCRLFScripts(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "api", "Dockerfile"), "FROM alpine\nCOPY entrypoint.sh /\nENTRYPOINT [\"/entrypoint.sh\"]\n")
	writeFile(t, filepath.Join(dir, "api", "entrypoint.sh"), "#!/bin/sh\r\nexec \"$@\"\r\n")
	writeFile(t, filepath.Join(dir, "api", "scripts", "migrate"), "#!/usr/bin/env bash\r\necho hi\r\n")
	writeFile(t, filepath.Join(dir, "api", "node_modules", "x", "bin.sh"), "#!/bin/sh\r\n") // skipped
	writeFile(t, filepath.Join(dir, "api", "notes.txt"), "#!/bin/sh\r\n")                   // not a script
	writeFile(t, filepath.Join(dir, "api", "data.sh"), "echo no shebang\r\n")               // no #!: not exec'd directly
	writeFile(t, filepath.Join(dir, "start.sh"), "#!/bin/sh\r\nnginx -g 'daemon off;'\r\n")
	writeFile(t, filepath.Join(dir, "ok", "Dockerfile"), "FROM alpine\n")
	writeFile(t, filepath.Join(dir, "ok", "run.sh"), "#!/bin/sh\nexec app\n")
	writeFile(t, filepath.Join(dir, "fixed", "Dockerfile"), "FROM alpine\nRUN sed -i 's/\\r$//' /run.sh\n")
	writeFile(t, filepath.Join(dir, "fixed", "run.sh"), "#!/bin/sh\r\n")

	sys := RealSystem()
	sys.Dir = dir
	f := linuxFacts()
	f.Project = crlfProject(t, dir)
	gatherCRLF(sys, f)

	want := map[string][]string{
		"api": {filepath.Join("api", "entrypoint.sh"), filepath.Join("api", "scripts", "migrate")},
		"web": {"start.sh"},
	}
	if len(f.CRLFScripts) != len(want) {
		t.Fatalf("CRLFScripts = %v, want %v", f.CRLFScripts, want)
	}
	for svc, files := range want {
		if strings.Join(f.CRLFScripts[svc], ",") != strings.Join(files, ",") {
			t.Errorf("%s: %v, want %v", svc, f.CRLFScripts[svc], files)
		}
	}

	fd := wantOne(t, findings(t, "crlf", f), Fail, "3 scripts have Windows line endings (CRLF): api: api/entrypoint.sh, api/scripts/migrate; web: start.sh")
	if fd.Fix[0] != `perl -pi -e 's/\r$//' api/entrypoint.sh api/scripts/migrate start.sh` {
		t.Errorf("Fix = %q", fd.Fix[0])
	}
}

func TestCRLFNone(t *testing.T) {
	f := linuxFacts()
	f.Project = project(t, `{"name":"app","services":{"web":{"image":"nginx"}}}`)
	if got := findings(t, "crlf", f); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}
