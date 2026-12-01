// Package doctor collects facts about a Docker setup and checks them for
// problems that commonly break self-hosted apps.
package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// System is everything Gather needs from the machine. Tests replace it.
type System struct {
	GOOS      string
	Home      string
	Dir       string
	Run       func(ctx context.Context, name string, args ...string) (stdout, stderr string, err error)
	LookPath  func(file string) (string, error)
	ReadFile  func(name string) ([]byte, error)
	ListDir   func(dir string) ([]string, error)
	FileSize  func(path string) (int64, error)
	Exists    func(path string) bool
	IsDir     func(path string) bool
	Owner     func(path string) (uid, gid int, mode os.FileMode, ok bool)
	Euid      func() int
	FSType    func(path string) string // "nfs", "smb" for network file systems, else ""
	Inode     func(path string) (dev, ino uint64, ok bool)
	PortInUse func(port int, proto string) bool
	DiskUsage func(path string) (free, total uint64, err error)
	Inodes    func(path string) (free, total uint64, err error)
}

// RealSystem returns a System backed by the running machine.
func RealSystem() System {
	home, _ := os.UserHomeDir()
	dir, _ := os.Getwd()
	return System{
		GOOS: runtime.GOOS,
		Home: home,
		Dir:  dir,
		Run: func(ctx context.Context, name string, args ...string) (string, string, error) {
			var out, errb bytes.Buffer
			cmd := exec.CommandContext(ctx, name, args...)
			cmd.Stdout, cmd.Stderr = &out, &errb
			err := cmd.Run()
			return out.String(), errb.String(), err
		},
		LookPath: exec.LookPath,
		ReadFile: os.ReadFile,
		ListDir: func(dir string) ([]string, error) {
			entries, err := os.ReadDir(dir)
			names := make([]string, 0, len(entries))
			for _, e := range entries {
				names = append(names, e.Name())
			}
			return names, err
		},
		FileSize: func(path string) (int64, error) {
			info, err := os.Stat(path)
			if err != nil {
				return 0, err
			}
			return info.Size(), nil
		},
		Owner:  fileOwner,
		Euid:   os.Geteuid,
		FSType: networkFSType,
		Inode:  fileInode,
		IsDir: func(path string) bool {
			info, err := os.Stat(path)
			return err == nil && info.IsDir()
		},
		Exists: func(path string) bool {
			_, err := os.Stat(path)
			return err == nil
		},
		PortInUse: portInUse,
		DiskUsage: diskUsage,
		Inodes:    inodeUsage,
	}
}

// portInUse reports whether something on this machine already holds port.
// IPv4 and IPv6 are tried separately because some systems (macOS) let a
// dual-stack listener bind next to an IPv4-only one. Only "address in use"
// counts: a permission error on a low port says nothing either way.
func portInUse(port int, proto string) bool {
	p := strconv.Itoa(port)
	if proto == "udp" {
		for _, n := range [][2]string{{"udp4", "0.0.0.0:"}, {"udp6", "[::]:"}} {
			c, err := net.ListenPacket(n[0], n[1]+p)
			if err != nil {
				if errors.Is(err, syscall.EADDRINUSE) {
					return true
				}
				continue
			}
			c.Close()
		}
		return false
	}
	// A listener on localhost answers a connect even when binding looks free.
	if c, err := net.DialTimeout("tcp", "127.0.0.1:"+p, 300*time.Millisecond); err == nil {
		c.Close()
		return true
	}
	for _, n := range [][2]string{{"tcp4", "0.0.0.0:"}, {"tcp6", "[::]:"}} {
		l, err := net.Listen(n[0], n[1]+p)
		if err != nil {
			if errors.Is(err, syscall.EADDRINUSE) {
				return true
			}
			continue
		}
		l.Close()
	}
	return false
}

// Facts is what dockdoctor learned about the machine. Checks only read it.
type Facts struct {
	GOOS string
	Home string
	Dir  string // where dockdoctor runs; paths under it are shown relative
	Now  time.Time

	DockerPath string // resolved path of the docker CLI, "" when not installed
	DaemonErr  string // why the daemon could not be reached, "" when it answered
	Info       *DockerInfo

	ComposeVersion string // version of Compose v2, "" when missing
	ComposeV1      bool   // only the old Python docker-compose is installed
	composeCmd     []string

	Containers []Container

	Images   map[string]ImageInfo // by image ID and by every repo tag
	Networks []DockerNetwork      // Docker networks and their subnets
	Routes   []HostRoute          // the host's routes (Linux), from every routing table
	Links    []HostLink           // the host's interfaces and their MTU (Linux)

	// CRLFScripts lists, by Compose service, the scripts in its build context
	// or bind mounts whose #! line ends in a carriage return.
	CRLFScripts map[string][]string

	// FileMounts are the single-file bind mounts of running containers that
	// could be compared with what the container sees (Linux, needs root).
	FileMounts []FileMount

	// Listeners are the TCP ports each running container listens on, by
	// container name, read from /proc/<pid>/net/tcp (Linux).
	Listeners map[string][]Listener

	// Docker Desktop for Mac: folders it may bind-mount, and whether they came
	// from its settings file (false means the documented defaults).
	SharedDirs         []string
	SharedDirsFromFile bool

	IPForward string      // net.ipv4.ip_forward on a Linux host, "" when unknown
	Deep      *DeepResult // set only by GatherDeep (--deep)

	VPNIfaces []string   // VPN/tunnel interfaces that are up (Linux)
	Root      bool       // dockdoctor runs as root, so it could read the firewall
	NftRead   bool       // the nftables ruleset was read
	NftChains []NftChain // base chains of the nftables ruleset

	DockerBootState string           // `systemctl is-enabled docker` on Linux: enabled, disabled, masked…; "" when unknown
	Emulated        map[string]bool  // architectures the host kernel can emulate (binfmt_misc)
	LogSize         map[string]int64 // container log file sizes, by container name, when readable

	ComposeFiles []string
	ProjectDir   string // the Compose project's directory, symlinks resolved
	// realDirs maps container working_dir labels to their real paths, so
	// /tmp and /private/tmp (macOS) or a symlinked home compare equal.
	realDirs        map[string]string
	Project         *Project
	ComposeErr      string
	ComposeWarnings []string

	UFWEnabled      bool
	UnprivPortStart int // net.ipv4.ip_unprivileged_port_start, 0 when unknown

	DiskFree, DiskTotal uint64
	// InodesFree and InodesTotal are 0 where the filesystem doesn't have a
	// fixed number of inodes (btrfs, ZFS).
	InodesFree, InodesTotal uint64
	DiskPath, InodePath     string // where the numbers above were measured

	PortInUse func(port int, proto string) bool
	Exists    func(path string) bool
	IsDir     func(path string) bool
	Owner     func(path string) (uid, gid int, mode os.FileMode, ok bool)
	Euid      func() int
	FSType    func(path string) string // "nfs", "smb" for network file systems, else ""
}

// DockerInfo holds the parts of `docker info` the checks use.
type DockerInfo struct {
	ServerVersion   string     `json:"ServerVersion"`
	OperatingSystem string     `json:"OperatingSystem"`
	DockerRootDir   string     `json:"DockerRootDir"`
	SecurityOptions []string   `json:"SecurityOptions"`
	ServerErrors    []string   `json:"ServerErrors"`
	Architecture    string     `json:"Architecture"`
	Warnings        []string   `json:"Warnings"`
	DriverStatus    [][]string `json:"DriverStatus"`
}

// containerdStore reports whether images live in containerd's snapshotter
// (under /var/lib/containerd) rather than in Docker's own data root.
func (i *DockerInfo) containerdStore() bool {
	for _, kv := range i.DriverStatus {
		if len(kv) == 2 && kv[0] == "driver-type" && strings.Contains(kv[1], "containerd.snapshotter") {
			return true
		}
	}
	return false
}

// Rootless reports whether the daemon runs in rootless mode.
func (i *DockerInfo) Rootless() bool {
	for _, opt := range i.SecurityOptions {
		if strings.Contains(opt, "name=rootless") {
			return true
		}
	}
	return false
}

// Container holds the parts of `docker inspect` the checks use.
type Container struct {
	Name    string `json:"Name"`
	Image   string `json:"Image"` // image ID
	LogPath string `json:"LogPath"`
	// With the containerd image store, the platform the container actually
	// runs is here; the image's own Architecture can be empty for multi-platform images.
	ImageManifestDescriptor *struct {
		Platform *struct {
			Architecture string `json:"architecture"`
		} `json:"platform"`
	} `json:"ImageManifestDescriptor"`
	Config struct {
		Image  string            `json:"Image"`
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
	Mounts []struct {
		Type        string `json:"Type"`
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
	} `json:"Mounts"`
	State struct {
		Pid        int       `json:"Pid"`
		StartedAt  time.Time `json:"StartedAt"`
		Status     string    `json:"Status"`
		Running    bool      `json:"Running"`
		Restarting bool      `json:"Restarting"`
		OOMKilled  bool      `json:"OOMKilled"`
		ExitCode   int       `json:"ExitCode"`
		Health     *struct {
			Status string `json:"Status"`
			Log    []struct {
				ExitCode int    `json:"ExitCode"`
				Output   string `json:"Output"`
			} `json:"Log"`
		} `json:"Health"`
	} `json:"State"`
	RestartCount int `json:"RestartCount"`
	HostConfig   struct {
		LogConfig struct {
			Type   string            `json:"Type"`
			Config map[string]string `json:"Config"`
		} `json:"LogConfig"`
	} `json:"HostConfig"`
	NetworkSettings struct {
		Ports map[string][]struct {
			HostIP   string `json:"HostIp"`
			HostPort string `json:"HostPort"`
		} `json:"Ports"`
	} `json:"NetworkSettings"`
}

// ShortName is the container name without Docker's leading slash.
func (c Container) ShortName() string { return strings.TrimPrefix(c.Name, "/") }

// ImageInfo holds the parts of `docker image inspect` the checks use.
type ImageInfo struct {
	ID           string   `json:"Id"`
	RepoTags     []string `json:"RepoTags"`
	Architecture string   `json:"Architecture"`
	Variant      string   `json:"Variant"`
	Config       struct {
		Healthcheck *struct {
			Test []string `json:"Test"`
		} `json:"Healthcheck"`
	} `json:"Config"`
}

// Project is the parts of `docker compose config --format json` the checks use.
type Project struct {
	Name     string
	Services map[string]Service
}

// Service is one Compose service.
type Service struct {
	Image       string `json:"image"`
	Platform    string `json:"platform"`
	User        string `json:"user"`
	Restart     string `json:"restart"`
	Healthcheck *struct {
		Test    []string `json:"test"`
		Disable bool     `json:"disable"`
	} `json:"healthcheck"`
	DependsOn map[string]struct {
		Condition string `json:"condition"`
	} `json:"depends_on"`
	Env        map[string]*string `json:"environment"`
	Ports      []Port             `json:"ports"`
	Volumes    []Volume           `json:"volumes"`
	ExtraHosts json.RawMessage    `json:"extra_hosts"`
	Build      *struct {
		Context    string `json:"context"`
		Dockerfile string `json:"dockerfile"`
	} `json:"build"`
	raw map[string]json.RawMessage
}

// Port is one published port of a service.
type Port struct {
	Target    int        `json:"target"`
	Published flexString `json:"published"`
	Protocol  string     `json:"protocol"`
	HostIP    string     `json:"host_ip"`
}

// Volume is one mount of a service.
type Volume struct {
	Type     string `json:"type"`
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only"`
	Bind     *struct {
		CreateHostPath bool `json:"create_host_path"`
	} `json:"bind"`
}

// flexString accepts a JSON string or number; Compose versions differ.
type flexString string

func (f *flexString) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*f = flexString(s)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	*f = flexString(n.String())
	return nil
}

// HostPorts expands the published port, or range, into host port numbers.
func (p Port) HostPorts() []int {
	s := strings.TrimSpace(string(p.Published))
	if s == "" {
		return nil
	}
	lo, hi, isRange := strings.Cut(s, "-")
	a, err := strconv.Atoi(lo)
	if err != nil {
		return nil
	}
	if !isRange {
		return []int{a}
	}
	b, err := strconv.Atoi(hi)
	if err != nil || b < a || b-a > 1000 {
		return []int{a}
	}
	ports := make([]int, 0, b-a+1)
	for i := a; i <= b; i++ {
		ports = append(ports, i)
	}
	return ports
}

func (p Port) proto() string {
	if p.Protocol == "" {
		return "tcp"
	}
	return p.Protocol
}

// mentions reports whether the service config contains s anywhere other
// than in extra_hosts.
func (s Service) mentions(needle string) bool {
	for key, value := range s.raw {
		if key == "extra_hosts" {
			continue
		}
		if bytes.Contains(value, []byte(needle)) {
			return true
		}
	}
	return false
}

// ParseProject reads the JSON printed by `docker compose config --format json`.
func ParseProject(data []byte) (*Project, error) {
	var top struct {
		Name     string                     `json:"name"`
		Services map[string]json.RawMessage `json:"services"`
	}
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, err
	}
	p := &Project{Name: top.Name, Services: map[string]Service{}}
	for name, raw := range top.Services {
		var svc Service
		if err := json.Unmarshal(raw, &svc); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &svc.raw); err != nil {
			return nil, err
		}
		p.Services[name] = svc
	}
	return p, nil
}

// composeFileNames are the files `docker compose` picks up by default.
var composeFileNames = []string{"compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"}

// Gather collects facts. composeFiles may be empty, in which case a Compose
// file in sys.Dir is used when there is one.
func Gather(ctx context.Context, sys System, composeFiles []string) *Facts {
	f := &Facts{GOOS: sys.GOOS, Home: sys.Home, Dir: sys.Dir, Now: time.Now(), PortInUse: sys.PortInUse, Exists: sys.Exists, IsDir: sys.IsDir, Owner: sys.Owner, FSType: sys.FSType}

	path, err := sys.LookPath("docker")
	if err != nil {
		return f
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	f.DockerPath = path

	gatherInfo(ctx, sys, f)
	gatherCompose(ctx, sys, f)
	if f.Info != nil {
		gatherContainers(ctx, sys, f)
	}
	gatherProject(ctx, sys, f, composeFiles)
	gatherCRLF(sys, f)
	if f.Info != nil {
		gatherNetworks(ctx, sys, f)
		gatherImages(ctx, sys, f)
		gatherLogSizes(sys, f)
	}

	if sys.GOOS == "darwin" && f.Info != nil && strings.Contains(strings.ToLower(f.Info.OperatingSystem), "docker desktop") {
		f.SharedDirs, f.SharedDirsFromFile = desktopSharedDirs(sys)
	}

	if sys.GOOS == "linux" {
		if data, err := sys.ReadFile("/etc/ufw/ufw.conf"); err == nil {
			f.UFWEnabled = ufwEnabled(string(data))
		}
		if sys.ListDir != nil {
			if names, err := sys.ListDir("/proc/sys/fs/binfmt_misc"); err == nil {
				f.Emulated = emulatedArchs(names)
			}
		}
		if f.Info != nil {
			gatherVPN(ctx, sys, f)
			gatherFileMounts(sys, f)
			gatherListeners(sys, f)
			if _, err := sys.LookPath("systemctl"); err == nil && !f.Info.Rootless() && !f.snapDocker() {
				out, _, _ := sys.Run(ctx, "systemctl", "is-enabled", "docker")
				f.DockerBootState = strings.TrimSpace(firstLine(out))
			}
		}
		if data, err := sys.ReadFile("/proc/sys/net/ipv4/ip_forward"); err == nil {
			f.IPForward = strings.TrimSpace(string(data))
		}
		if data, err := sys.ReadFile("/proc/sys/net/ipv4/ip_unprivileged_port_start"); err == nil {
			f.UnprivPortStart, _ = strconv.Atoi(strings.TrimSpace(string(data)))
		}
		gatherStorage(sys, f)
	}
	return f
}

func gatherInfo(ctx context.Context, sys System, f *Facts) {
	out, errOut, err := sys.Run(ctx, "docker", "info", "--format", "{{json .}}")
	var info DockerInfo
	if jsonErr := json.Unmarshal([]byte(strings.TrimSpace(out)), &info); jsonErr == nil && info.ServerVersion != "" {
		f.Info = &info
		return
	}
	switch {
	case len(info.ServerErrors) > 0:
		f.DaemonErr = strings.Join(info.ServerErrors, "\n")
	case strings.TrimSpace(errOut) != "":
		f.DaemonErr = strings.TrimSpace(errOut)
	case err != nil:
		f.DaemonErr = err.Error()
	default:
		f.DaemonErr = "docker info returned no server details"
	}
}

func gatherCompose(ctx context.Context, sys System, f *Facts) {
	if out, _, err := sys.Run(ctx, "docker", "compose", "version", "--short"); err == nil && strings.TrimSpace(out) != "" {
		f.ComposeVersion = strings.TrimPrefix(strings.TrimSpace(out), "v")
		f.composeCmd = []string{"docker", "compose"}
		return
	}
	if _, err := sys.LookPath("docker-compose"); err != nil {
		return
	}
	out, _, err := sys.Run(ctx, "docker-compose", "version", "--short")
	version := strings.TrimPrefix(strings.TrimSpace(out), "v")
	if err == nil && strings.HasPrefix(version, "2.") {
		// The standalone v2 binary works the same as the plugin.
		f.ComposeVersion = version
		f.composeCmd = []string{"docker-compose"}
		return
	}
	f.ComposeV1 = true
}

func gatherContainers(ctx context.Context, sys System, f *Facts) {
	out, _, err := sys.Run(ctx, "docker", "ps", "-aq")
	if err != nil {
		return
	}
	ids := strings.Fields(out)
	if len(ids) == 0 {
		return
	}
	out, _, err = sys.Run(ctx, "docker", append([]string{"inspect"}, ids...)...)
	if err != nil {
		return
	}
	_ = json.Unmarshal([]byte(out), &f.Containers)
}

func gatherProject(ctx context.Context, sys System, f *Facts, files []string) {
	if len(files) == 0 {
		for _, name := range composeFileNames {
			if p := filepath.Join(sys.Dir, name); sys.Exists(p) {
				files = []string{p}
				break
			}
		}
	}
	if len(files) == 0 {
		return
	}
	f.ComposeFiles = files
	if f.composeCmd == nil {
		f.ComposeErr = "Compose v2 is not installed, so the Compose file was not checked"
		return
	}
	args := append([]string{}, f.composeCmd[1:]...)
	for _, file := range files {
		args = append(args, "-f", file)
	}
	args = append(args, "config", "--format", "json")
	out, errOut, err := sys.Run(ctx, f.composeCmd[0], args...)
	f.ComposeWarnings = unsetVariables(errOut)
	if err != nil {
		f.ComposeErr = strings.TrimSpace(errOut)
		if f.ComposeErr == "" {
			f.ComposeErr = err.Error()
		}
		return
	}
	p, err := ParseProject([]byte(out))
	if err != nil {
		f.ComposeErr = "could not read `docker compose config` output: " + err.Error()
		return
	}
	f.Project = p
	dir := filepath.Dir(files[0])
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(sys.Dir, dir)
	}
	f.ProjectDir = realPath(dir)
	for _, c := range f.Containers {
		if wd := c.Config.Labels["com.docker.compose.project.working_dir"]; wd != "" {
			if f.realDirs == nil {
				f.realDirs = map[string]string{}
			}
			f.realDirs[wd] = realPath(wd)
		}
	}
}

// realPath resolves symlinks in path, or returns it cleaned when it can't.
func realPath(path string) string {
	if r, err := filepath.EvalSymlinks(path); err == nil {
		return r
	}
	return filepath.Clean(path)
}

// unsetVariables pulls the variable names out of Compose's
// `The "X" variable is not set` warnings.
func unsetVariables(stderr string) []string {
	var names []string
	seen := map[string]bool{}
	for _, line := range strings.Split(stderr, "\n") {
		if !strings.Contains(line, "variable is not set") {
			continue
		}
		line = strings.ReplaceAll(line, `\"`, `"`)
		start := strings.Index(line, `The "`)
		if start < 0 {
			continue
		}
		rest := line[start+len(`The "`):]
		end := strings.Index(rest, `"`)
		if end <= 0 {
			continue
		}
		name := rest[:end]
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	return names
}

func ufwEnabled(conf string) bool {
	for _, line := range strings.Split(conf, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") {
			continue
		}
		if key, value, ok := strings.Cut(line, "="); ok && strings.TrimSpace(key) == "ENABLED" {
			return strings.EqualFold(strings.Trim(strings.TrimSpace(value), `"'`), "yes")
		}
	}
	return false
}

// imageRef adds the implicit :latest tag so Compose image names match RepoTags.
func imageRef(name string) string {
	if name == "" || strings.Contains(name, "@") {
		return name
	}
	if !strings.Contains(name[strings.LastIndex(name, "/")+1:], ":") {
		return name + ":latest"
	}
	return name
}

func gatherImages(ctx context.Context, sys System, f *Facts) {
	seen := map[string]bool{}
	var refs []string
	add := func(ref string) {
		if ref != "" && !seen[ref] {
			seen[ref] = true
			refs = append(refs, ref)
		}
	}
	for _, c := range f.Containers {
		add(c.Image)
		// and what its tag points to now, to notice a newer pull
		if ref := c.Config.Image; ref != "" && !strings.HasPrefix(ref, "sha256:") {
			add(imageRef(ref))
		}
	}
	if f.Project != nil {
		for _, name := range sortedServices(f.Project) {
			add(f.Project.Services[name].Image)
		}
	}
	if len(refs) == 0 {
		return
	}
	// Images that aren't pulled yet make the command fail, but the ones it
	// found are still printed.
	out, _, _ := sys.Run(ctx, "docker", append([]string{"image", "inspect"}, refs...)...)
	var images []ImageInfo
	if json.Unmarshal([]byte(strings.TrimSpace(out)), &images) != nil {
		return
	}
	f.Images = map[string]ImageInfo{}
	for _, img := range images {
		f.Images[img.ID] = img
		for _, tag := range img.RepoTags {
			f.Images[tag] = img
		}
	}
}

func gatherLogSizes(sys System, f *Facts) {
	if sys.FileSize == nil {
		return
	}
	for _, c := range f.Containers {
		if c.LogPath == "" {
			continue
		}
		// Usually only root can read /var/lib/docker; then the size is unknown.
		if size, err := sys.FileSize(c.LogPath); err == nil {
			if f.LogSize == nil {
				f.LogSize = map[string]int64{}
			}
			f.LogSize[c.ShortName()] = size
		}
	}
}

// emulatedArchs reads binfmt_misc entry names such as qemu-aarch64.
func emulatedArchs(names []string) map[string]bool {
	archs := map[string]bool{}
	for _, name := range names {
		if rest, ok := strings.CutPrefix(name, "qemu-"); ok {
			archs[normArch(rest)] = true
		}
	}
	return archs
}

// normArch maps kernel and Docker architecture names to Docker's.
func normArch(a string) string {
	switch strings.ToLower(a) {
	case "x86_64", "x86-64", "amd64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	case "arm", "armhf", "armv7", "armv7l":
		return "arm"
	case "i386", "i686", "386":
		return "386"
	}
	return strings.ToLower(a)
}

// DockerNetwork is a Docker network and the subnets it hands out.
type DockerNetwork struct {
	ID      string
	Name    string
	Bridge  string // host interface, for bridge networks
	Subnets []string
	MTU     int // from com.docker.network.driver.mtu; 0 means Docker's default, 1500
}

// HostRoute is one route from `ip -j route show table all`.
type HostRoute struct {
	Dst   string `json:"dst"`
	Dev   string `json:"dev"`
	Table string `json:"table"`
	Type  string `json:"type"`
}

// HostLink is one interface from `ip -j link show`.
type HostLink struct {
	Name string `json:"ifname"`
	MTU  int    `json:"mtu"`
}

func gatherNetworks(ctx context.Context, sys System, f *Facts) {
	if out, _, err := sys.Run(ctx, "docker", "network", "ls", "-q"); err == nil {
		if ids := strings.Fields(out); len(ids) > 0 {
			if out, _, err := sys.Run(ctx, "docker", append([]string{"network", "inspect"}, ids...)...); err == nil {
				var raw []struct {
					ID      string            `json:"Id"`
					Name    string            `json:"Name"`
					Driver  string            `json:"Driver"`
					Options map[string]string `json:"Options"`
					IPAM    struct {
						Config []struct {
							Subnet string `json:"Subnet"`
						} `json:"Config"`
					} `json:"IPAM"`
				}
				if json.Unmarshal([]byte(out), &raw) == nil {
					for _, n := range raw {
						dn := DockerNetwork{ID: n.ID, Name: n.Name}
						if n.Driver == "bridge" {
							dn.Bridge = n.Options["com.docker.network.bridge.name"]
							if dn.Bridge == "" && len(n.ID) >= 12 {
								dn.Bridge = "br-" + n.ID[:12]
							}
							dn.MTU, _ = strconv.Atoi(n.Options["com.docker.network.driver.mtu"])
						}
						for _, c := range n.IPAM.Config {
							if c.Subnet != "" {
								dn.Subnets = append(dn.Subnets, c.Subnet)
							}
						}
						f.Networks = append(f.Networks, dn)
					}
				}
			}
		}
	}
	if sys.GOOS != "linux" {
		return
	}
	for _, family := range []string{"-4", "-6"} {
		out, _, err := sys.Run(ctx, "ip", "-j", family, "route", "show", "table", "all")
		if err != nil {
			continue
		}
		var routes []HostRoute
		if json.Unmarshal([]byte(out), &routes) == nil {
			f.Routes = append(f.Routes, routes...)
		}
	}
	if out, _, err := sys.Run(ctx, "ip", "-j", "link", "show"); err == nil {
		_ = json.Unmarshal([]byte(out), &f.Links)
	}
}

// defaultSharedDirs are Docker Desktop for Mac's File sharing defaults.
var defaultSharedDirs = []string{"/Users", "/Volumes", "/private", "/tmp", "/var/folders"}

// desktopSharedDirs reads Docker Desktop's File sharing list. The settings file
// only has FilesharingDirectories once the list was changed from the defaults.
func desktopSharedDirs(sys System) ([]string, bool) {
	path := filepath.Join(sys.Home, "Library", "Group Containers", "group.com.docker", "settings-store.json")
	data, err := sys.ReadFile(path)
	if err == nil {
		var settings struct {
			FilesharingDirectories []string `json:"FilesharingDirectories"`
		}
		if json.Unmarshal(data, &settings) == nil && len(settings.FilesharingDirectories) > 0 {
			return settings.FilesharingDirectories, true
		}
	}
	return defaultSharedDirs, false
}

// gatherStorage measures free space and inodes where Docker keeps its data:
// the data root, and containerd's root when images live in its snapshotter.
// When they are on different filesystems, the tighter one counts.
func gatherStorage(sys System, f *Facts) {
	if f.Info == nil || f.Info.DockerRootDir == "" {
		return
	}
	roots := []string{f.Info.DockerRootDir}
	if f.Info.containerdStore() && (sys.Exists == nil || sys.Exists("/var/lib/containerd")) {
		roots = append(roots, "/var/lib/containerd")
	}
	for _, root := range roots {
		if sys.DiskUsage != nil {
			if free, total, err := sys.DiskUsage(root); err == nil && total > 0 && (f.DiskTotal == 0 || free < f.DiskFree) {
				f.DiskFree, f.DiskTotal, f.DiskPath = free, total, root
			}
		}
		if sys.Inodes != nil {
			if free, total, err := sys.Inodes(root); err == nil && total > 0 &&
				(f.InodesTotal == 0 || float64(free)/float64(total) < float64(f.InodesFree)/float64(f.InodesTotal)) {
				f.InodesFree, f.InodesTotal, f.InodePath = free, total, root
			}
		}
	}
}
