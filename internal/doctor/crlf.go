package doctor

import (
	"bytes"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// A script saved with Windows line endings starts with "#!/bin/sh\r". Linux
// looks for an interpreter called "sh\r", doesn't find it, and the container
// dies with "exec /entrypoint.sh: no such file or directory" although the
// file is right there.

const (
	crlfMaxDepth = 4
	crlfMaxFiles = 3000
	crlfMaxSize  = 256 << 10
)

var crlfSkipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true,
	"__pycache__": true, "target": true, "dist": true, "build": true,
}

// hasCRLFShebang reports whether data is a #! script whose first line ends in \r.
func hasCRLFShebang(data []byte) bool {
	if !bytes.HasPrefix(data, []byte("#!")) {
		return false
	}
	line, _, _ := bytes.Cut(data, []byte("\n"))
	return bytes.HasSuffix(line, []byte("\r"))
}

// mayBeScript limits which files are read: shell scripts by name, and small
// files without an extension (entrypoint, start, run).
func mayBeScript(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".sh", ".bash", ".ash":
		return true
	case "":
		return !strings.HasPrefix(name, ".") && name != "Dockerfile" && name != "Makefile" && name != "LICENSE"
	}
	return false
}

func gatherCRLF(sys System, f *Facts) {
	if f.Project == nil || sys.ListDir == nil || sys.ReadFile == nil || sys.IsDir == nil {
		return
	}
	checkFile := func(path string) bool {
		if sys.FileSize != nil {
			if size, err := sys.FileSize(path); err != nil || size > crlfMaxSize {
				return false
			}
		}
		data, err := sys.ReadFile(path)
		return err == nil && hasCRLFShebang(data)
	}
	show := func(path string) string {
		if rel, err := filepath.Rel(sys.Dir, path); err == nil && !strings.HasPrefix(rel, "..") {
			return rel
		}
		return path
	}

	for _, name := range sortedServices(f.Project) {
		svc := f.Project.Services[name]
		seen := map[string]bool{}
		var found []string
		add := func(path string) {
			if !seen[path] {
				seen[path] = true
				found = append(found, show(path))
			}
		}

		if b := svc.Build; b != nil && filepath.IsAbs(b.Context) && sys.IsDir(b.Context) && !fixesLineEndings(sys, b.Context, b.Dockerfile) {
			files := 0
			var walk func(dir string, depth int)
			walk = func(dir string, depth int) {
				names, err := sys.ListDir(dir)
				if err != nil {
					return
				}
				sort.Strings(names)
				for _, n := range names {
					if files >= crlfMaxFiles {
						return
					}
					files++
					path := filepath.Join(dir, n)
					if sys.IsDir(path) {
						if depth < crlfMaxDepth && !crlfSkipDirs[n] {
							walk(path, depth+1)
						}
						continue
					}
					if mayBeScript(n) && checkFile(path) {
						add(path)
					}
				}
			}
			walk(b.Context, 0)
		}

		// scripts bind-mounted straight into the container
		for _, v := range svc.Volumes {
			if v.Type == "bind" && filepath.IsAbs(v.Source) && mayBeScript(filepath.Base(v.Source)) &&
				!sys.IsDir(v.Source) && checkFile(v.Source) {
				add(v.Source)
			}
		}

		if len(found) > 0 {
			if f.CRLFScripts == nil {
				f.CRLFScripts = map[string][]string{}
			}
			f.CRLFScripts[name] = found
		}
	}
}

// fixesLineEndings reports whether the Dockerfile already strips \r itself.
func fixesLineEndings(sys System, context, dockerfile string) bool {
	if dockerfile == "" {
		dockerfile = "Dockerfile"
	}
	if !filepath.IsAbs(dockerfile) {
		dockerfile = filepath.Join(context, dockerfile)
	}
	data, err := sys.ReadFile(dockerfile)
	if err != nil {
		return false
	}
	s := string(data)
	return strings.Contains(s, "dos2unix") || strings.Contains(s, `\r`)
}

func checkCRLF(f *Facts) ([]Finding, bool) {
	if f.Project == nil {
		return nil, false
	}
	if len(f.CRLFScripts) == 0 {
		return nil, true
	}
	var parts, files []string
	for _, name := range sortedServices(f.Project) {
		if s := f.CRLFScripts[name]; len(s) > 0 {
			parts = append(parts, name+": "+strings.Join(s, ", "))
			for _, p := range s {
				files = append(files, shellQuote(p))
			}
		}
	}
	return []Finding{{
		Severity: Fail,
		Title:    fmt.Sprintf("%s Windows line endings (CRLF): %s", pluralVerb(len(files), "script has", "scripts have"), strings.Join(parts, "; ")),
		Why:      `The first line reads "#!/bin/sh\r", so Linux looks for an interpreter that doesn't exist. The container fails with "exec ...: no such file or directory" (or "bad interpreter"), even though the script is there.`,
		Fix: []string{
			"perl -pi -e 's/\\r$//' " + strings.Join(files, " "),
			"# keep Git from bringing them back on Windows:",
			"echo '*.sh text eol=lf' >> .gitattributes",
			"docker compose up -d --build",
		},
	}}, true
}
