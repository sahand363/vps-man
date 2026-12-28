// Package netmon measures live network speed: the whole server per interface
// (/proc/net/dev) and every program by its TCP connections (kernel tcp_info
// byte counters read with `ss`), including programs inside Docker containers
// and other network namespaces.
//
// It only samples while somebody watches (the panel's Live speed tab or the
// SSH menu), once per second, and totals count from the moment watching started.
package netmon

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sahand363/vps-man/internal/scan"
)

// ---------- public snapshot ----------

type IfaceRate struct {
	Name      string  `json:"name"`
	Down      float64 `json:"down"` // bytes per second
	Up        float64 `json:"up"`
	DownTotal uint64  `json:"down_total"` // bytes since watching started
	UpTotal   uint64  `json:"up_total"`
}

type App struct {
	Name      string  `json:"name"`
	Container string  `json:"container,omitempty"`
	Unit      string  `json:"unit,omitempty"`
	PIDs      []int   `json:"pids"`
	Conns     int     `json:"conns"` // open connections right now
	Down      float64 `json:"down"`  // bytes per second
	Up        float64 `json:"up"`
	DownTotal uint64  `json:"down_total"`
	UpTotal   uint64  `json:"up_total"`
}

type Snapshot struct {
	Time    int64       `json:"t"` // unix ms
	Elapsed float64     `json:"elapsed"`
	Default string      `json:"default"` // interface of the default route
	Ifaces  []IfaceRate `json:"ifaces"`
	Apps    []App       `json:"apps"`
	TCP     bool        `json:"tcp"` // per-program data is available (ss works)
	Error   string      `json:"error,omitempty"`
}

// ---------- interfaces ----------

func readDev() map[string][2]uint64 { return readDevAt("/proc/net/dev") }

// readDevAt reads a net/dev file, e.g. /proc/<pid>/net/dev for another namespace.
func readDevAt(path string) map[string][2]uint64 {
	m := map[string][2]uint64{}
	b, err := os.ReadFile(path)
	if err != nil {
		return m
	}
	for _, ln := range strings.Split(string(b), "\n") {
		name, rest, ok := strings.Cut(ln, ":")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 9 {
			continue
		}
		rx, _ := strconv.ParseUint(f[0], 10, 64)
		tx, _ := strconv.ParseUint(f[8], 10, 64)
		m[strings.TrimSpace(name)] = [2]uint64{rx, tx}
	}
	return m
}

// DefaultIface is the interface the default route goes through (the internet side).
func DefaultIface() string {
	b, err := os.ReadFile("/proc/net/route")
	if err == nil {
		for _, ln := range strings.Split(string(b), "\n")[1:] {
			f := strings.Fields(ln)
			if len(f) > 2 && f[1] == "00000000" {
				return f[0]
			}
		}
	}
	b, err = os.ReadFile("/proc/net/ipv6_route")
	if err == nil {
		for _, ln := range strings.Split(string(b), "\n") {
			f := strings.Fields(ln)
			if len(f) == 10 && f[0] == strings.Repeat("0", 32) && f[1] == "00" && f[9] != "lo" {
				return f[9]
			}
		}
	}
	return ""
}

// ---------- sockets ----------

type sock struct {
	key       string
	prog      string
	pid       int
	rx, tx    uint64
	container string
}

var (
	reUsers = regexp.MustCompile(`users:\(\("((?:[^"\\]|\\.)*)",pid=(\d+)`)
	reIno   = regexp.MustCompile(`\bino:(\d+)`)
	reRecv  = regexp.MustCompile(`\bbytes_received:(\d+)`)
	reSent  = regexp.MustCompile(`\bbytes_sent:(\d+)`)
	reAcked = regexp.MustCompile(`\bbytes_acked:(\d+)`)
)

func num(re *regexp.Regexp, s string) (uint64, bool) {
	if m := re.FindStringSubmatch(s); m != nil {
		n, err := strconv.ParseUint(m[1], 10, 64)
		return n, err == nil
	}
	return 0, false
}

// hostOf turns "10.0.0.5:22", "[::ffff:1.2.3.4]:443" or "fe80::1%eth0:22" into an IP.
func hostOf(addr string) net.IP {
	i := strings.LastIndex(addr, ":")
	if i < 0 {
		return nil
	}
	h := strings.Trim(addr[:i], "[]")
	if j := strings.Index(h, "%"); j >= 0 {
		h = h[:j]
	}
	return net.ParseIP(h)
}

// parseSS reads `ss -tinpeH` output. Each socket is a header line followed by an
// indented line with tcp_info (bytes_sent / bytes_received / ...).
func parseSS(out, ns string, internal func(net.IP) bool) []sock {
	var res []sock
	var cur *sock
	skip := false
	flush := func() {
		if cur != nil && !skip && cur.prog != "" {
			res = append(res, *cur)
		}
		cur = nil
	}
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		ln := sc.Text()
		if ln == "" {
			continue
		}
		if ln[0] != ' ' && ln[0] != '\t' { // header line
			flush()
			f := strings.Fields(ln)
			if len(f) < 5 {
				continue
			}
			local, peer := f[3], f[4]
			cur = &sock{key: ns + "|" + local + "|" + peer}
			skip = false
			if ip := hostOf(peer); ip != nil && internal(ip) {
				skip = true // traffic inside the server (loopback, docker bridge): not internet
			}
			if m := reUsers.FindStringSubmatch(ln); m != nil {
				cur.prog = m[1]
				cur.pid, _ = strconv.Atoi(m[2])
			}
			if m := reIno.FindStringSubmatch(ln); m != nil && m[1] != "0" {
				cur.key += "|" + m[1]
			}
			// some ss versions print tcp_info on the same line
			cur.rx, _ = num(reRecv, ln)
			if n, ok := num(reSent, ln); ok {
				cur.tx = n
			} else if n, ok := num(reAcked, ln); ok {
				cur.tx = n
			}
			continue
		}
		if cur == nil {
			continue
		}
		if n, ok := num(reRecv, ln); ok {
			cur.rx = n
		}
		if n, ok := num(reSent, ln); ok {
			cur.tx = n
		} else if n, ok := num(reAcked, ln); ok && cur.tx == 0 {
			cur.tx = n
		}
	}
	flush()
	return res
}

func haveSS() bool { _, err := exec.LookPath("ss"); return err == nil }

func runSS(nsPID int) (string, error) {
	var cmd *exec.Cmd
	if nsPID == 0 {
		cmd = exec.Command("ss", "-tinpeH")
	} else {
		cmd = exec.Command("nsenter", "-t", strconv.Itoa(nsPID), "-n", "ss", "-tinpeH")
	}
	b, err := cmd.Output()
	return string(b), err
}

// ---------- namespaces (Docker containers etc.) ----------

type netns struct {
	id    string // namespace identity (net:[inode])
	pid   int    // a process inside it (0 = host)
	label string
}

func nsOf(pid string) string {
	l, err := os.Readlink("/proc/" + pid + "/ns/net")
	if err != nil {
		return ""
	}
	return l
}

// namespaces lists the host plus every other network namespace a process lives in.
func namespaces() []netns {
	host := nsOf("1")
	names := dockerNames()
	seen := map[string]bool{host: true}
	res := []netns{{host, 0, ""}}
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	for _, d := range dirs {
		pid := filepath.Base(d)
		ns := nsOf(pid)
		if ns == "" || seen[ns] {
			continue
		}
		seen[ns] = true
		n, _ := strconv.Atoi(pid)
		label := names[ns]
		if label == "" {
			comm, _ := os.ReadFile(d + "/comm")
			label = "netns " + strings.TrimSpace(string(comm))
		}
		res = append(res, netns{ns, n, label})
	}
	return res
}

// dockerNames maps a network namespace to the container name that owns it.
func dockerNames() map[string]string {
	m := map[string]string{}
	if _, err := exec.LookPath("docker"); err != nil {
		return m
	}
	ids, err := exec.Command("docker", "ps", "-q").Output()
	if err != nil || strings.TrimSpace(string(ids)) == "" {
		return m
	}
	args := append([]string{"inspect", "-f", "{{.State.Pid}} {{.Name}}"}, strings.Fields(string(ids))...)
	out, err := exec.Command("docker", args...).Output()
	if err != nil {
		return m
	}
	for _, ln := range strings.Split(string(out), "\n") {
		f := strings.Fields(ln)
		if len(f) == 2 && f[0] != "0" {
			if ns := nsOf(f[0]); ns != "" {
				m[ns] = strings.TrimPrefix(f[1], "/")
			}
		}
	}
	return m
}

// internalNets are subnets that never leave the server: loopback and container bridges.
func internalNets() []*net.IPNet {
	var res []*net.IPNet
	for _, c := range []string{"127.0.0.0/8", "::1/128"} {
		_, n, _ := net.ParseCIDR(c)
		res = append(res, n)
	}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		n := i.Name
		if !(strings.HasPrefix(n, "docker") || strings.HasPrefix(n, "br-") || strings.HasPrefix(n, "veth") ||
			strings.HasPrefix(n, "cni") || strings.HasPrefix(n, "podman") || strings.HasPrefix(n, "virbr") || strings.HasPrefix(n, "lxdbr")) {
			continue
		}
		as, _ := i.Addrs()
		for _, a := range as {
			if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLinkLocalUnicast() {
				res = append(res, &net.IPNet{IP: ipn.IP.Mask(ipn.Mask), Mask: ipn.Mask})
			}
		}
	}
	return res
}

// ---------- monitor ----------

type appAcc struct {
	App
	pids map[int]bool
}

type state struct {
	start     time.Time
	last      time.Time
	dev0      map[string][2]uint64 // at start
	devPrev   map[string][2]uint64
	socks     map[string][2]uint64 // key -> rx, tx at last sample
	apps      map[string]*appAcc
	nss       []netns
	nsAt      time.Time
	internal  []*net.IPNet
	units     map[int]string
	nsSeen    map[string]bool // namespaces with a baseline
	tcpOK     bool
	firstPass bool
}

type Monitor struct {
	mu   sync.Mutex
	subs map[chan []byte]bool
	stop chan struct{}
}

var M = &Monitor{subs: map[chan []byte]bool{}}

// Subscribe starts sampling if needed and returns a channel of JSON snapshots.
// Call the returned function when done; sampling stops with the last watcher.
func (m *Monitor) Subscribe() (<-chan []byte, func()) {
	ch := make(chan []byte, 4)
	m.mu.Lock()
	m.subs[ch] = true
	if m.stop == nil {
		m.stop = make(chan struct{})
		go m.loop(m.stop)
	}
	m.mu.Unlock()
	return ch, func() {
		m.mu.Lock()
		delete(m.subs, ch)
		if len(m.subs) == 0 && m.stop != nil {
			close(m.stop)
			m.stop = nil
		}
		m.mu.Unlock()
	}
}

func (m *Monitor) loop(stop chan struct{}) {
	st := newState()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
			snap := st.sample()
			b, _ := json.Marshal(snap)
			m.mu.Lock()
			for ch := range m.subs {
				select {
				case ch <- b:
				default: // slow watcher: drop this frame
				}
			}
			m.mu.Unlock()
		}
	}
}

func newState() *state {
	now := time.Now()
	st := &state{start: now, last: now, dev0: readDev(), socks: map[string][2]uint64{},
		apps: map[string]*appAcc{}, units: map[int]string{}, nsSeen: map[string]bool{}, firstPass: true, tcpOK: haveSS()}
	st.devPrev = st.dev0
	st.internal = internalNets()
	st.nss = namespaces()
	st.nsAt = now
	st.readSockets() // baseline: only what is transferred from now on counts
	st.firstPass = false
	return st
}

func (st *state) isInternal(ip net.IP) bool {
	for _, n := range st.internal {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (st *state) unit(pid int) string {
	if u, ok := st.units[pid]; ok {
		return u
	}
	u := scan.ProcessInfo(pid).Unit
	st.units[pid] = u
	return u
}

// readSockets returns per-app byte deltas since the previous call.
func (st *state) readSockets() map[string][2]uint64 {
	delta := map[string][2]uint64{}
	if !st.tcpOK {
		return delta
	}
	cur := map[string][2]uint64{}
	for _, ns := range st.nss {
		out, err := runSS(ns.pid)
		if err != nil {
			if ns.pid == 0 {
				st.tcpOK = false
				return delta
			}
			delete(st.nsSeen, ns.id) // re-baseline when it answers again, so no fake spike
			continue
		}
		label := ns.label
		baseline := st.firstPass || !st.nsSeen[ns.id]
		st.nsSeen[ns.id] = true
		for _, s := range parseSS(out, ns.id, st.isInternal) {
			cur[s.key] = [2]uint64{s.rx, s.tx}
			key := s.prog + "\x00" + label
			a := st.apps[key]
			if a == nil {
				a = &appAcc{App: App{Name: s.prog, Container: label}, pids: map[int]bool{}}
				st.apps[key] = a
			}
			if !a.pids[s.pid] {
				a.pids[s.pid] = true
				if a.Unit == "" && label == "" {
					a.Unit = st.unit(s.pid)
				}
			}
			a.Conns++
			if baseline {
				continue
			}
			prev, seen := st.socks[s.key]
			var d [2]uint64
			if seen {
				if s.rx >= prev[0] {
					d[0] = s.rx - prev[0]
				}
				if s.tx >= prev[1] {
					d[1] = s.tx - prev[1]
				}
			} else {
				d = [2]uint64{s.rx, s.tx} // new connection: everything it moved happened since the last sample
			}
			x := delta[key]
			delta[key] = [2]uint64{x[0] + d[0], x[1] + d[1]}
		}
	}
	st.socks = cur
	return delta
}

func (st *state) sample() Snapshot {
	now := time.Now()
	dt := now.Sub(st.last).Seconds()
	if dt <= 0 {
		dt = 1
	}
	if now.Sub(st.nsAt) > 10*time.Second { // containers come and go
		st.nss, st.nsAt, st.internal = namespaces(), now, internalNets()
	}
	snap := Snapshot{Time: now.UnixMilli(), Elapsed: now.Sub(st.start).Seconds(), Default: DefaultIface()}

	dev := readDev()
	for name, v := range dev {
		if name == "lo" {
			continue
		}
		p, ok := st.devPrev[name]
		z, ok0 := st.dev0[name]
		if !ok || !ok0 {
			st.dev0[name] = v
			continue
		}
		r := IfaceRate{Name: name}
		if v[0] >= p[0] {
			r.Down = float64(v[0]-p[0]) / dt
		}
		if v[1] >= p[1] {
			r.Up = float64(v[1]-p[1]) / dt
		}
		if v[0] >= z[0] {
			r.DownTotal = v[0] - z[0]
		}
		if v[1] >= z[1] {
			r.UpTotal = v[1] - z[1]
		}
		snap.Ifaces = append(snap.Ifaces, r)
	}
	st.devPrev = dev
	sort.Slice(snap.Ifaces, func(i, j int) bool {
		if (snap.Ifaces[i].Name == snap.Default) != (snap.Ifaces[j].Name == snap.Default) {
			return snap.Ifaces[i].Name == snap.Default
		}
		return snap.Ifaces[i].DownTotal+snap.Ifaces[i].UpTotal > snap.Ifaces[j].DownTotal+snap.Ifaces[j].UpTotal
	})

	for _, a := range st.apps {
		a.Conns, a.Down, a.Up = 0, 0, 0
	}
	for key, d := range st.readSockets() {
		a := st.apps[key]
		a.Down, a.Up = float64(d[0])/dt, float64(d[1])/dt
		a.DownTotal += d[0]
		a.UpTotal += d[1]
	}
	snap.TCP = st.tcpOK
	if !st.tcpOK {
		snap.Error = "per-program data needs the `ss` command (package iproute2)"
	}
	for _, a := range st.apps {
		if a.Conns == 0 && a.DownTotal+a.UpTotal == 0 {
			continue
		}
		app := a.App
		for p := range a.pids {
			app.PIDs = append(app.PIDs, p)
		}
		sort.Ints(app.PIDs)
		if len(app.PIDs) > 8 {
			app.PIDs = app.PIDs[:8]
		}
		snap.Apps = append(snap.Apps, app)
	}
	sort.Slice(snap.Apps, func(i, j int) bool {
		a, b := snap.Apps[i], snap.Apps[j]
		if a.Down+a.Up != b.Down+b.Up {
			return a.Down+a.Up > b.Down+b.Up
		}
		return a.DownTotal+a.UpTotal > b.DownTotal+b.UpTotal
	})
	st.last = now
	return snap
}
