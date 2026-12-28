package netmon

// Usage history: how much the server downloaded and uploaded each day.
//
// The kernel keeps a running byte counter per interface (/proc/net/dev), so
// reading it rarely loses nothing: the difference between two reads is every
// byte that passed in between. The recorder reads it once a minute (so a day
// boundary is off by at most a minute), keeps the totals in memory and writes
// a small JSON file every 5 minutes and when the service stops. After a reboot
// the counter starts again from zero; only the bytes after the last save and
// before the reboot (at most 5 minutes) can be lost.
//
// Days are in the server's local time zone.

import (
	"encoding/json"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	appSample   = 15 * time.Second
	usageSample = time.Minute
	usageSave   = 5 * time.Minute
	usageKeep   = 1200 // days of history kept (a bit over 3 years)
)

type usageFile struct {
	Version int                  `json:"version"`
	Since   string               `json:"since"` // first day recorded
	Boot    string               `json:"boot"`  // kernel boot id the counters below belong to
	Last    map[string][2]uint64 `json:"last"`  // last counter seen per interface
	Days    map[string][2]uint64 `json:"days"`  // "2006-01-02" -> [down, up] bytes
	Iface   string               `json:"iface"` // interface counted most recently
	// Apps: "2006-01-02" -> program -> [down, up]. Host programs by name (from
	// their TCP connections, sampled every 15 s), containers and other network
	// namespaces as one row each ("docker:name", "netns:name") from their own
	// interface counters, so UDP is included there.
	Apps map[string]map[string][2]uint64 `json:"apps,omitempty"`
}

type UsageDay struct {
	Day  string `json:"d"`
	Down uint64 `json:"down"`
	Up   uint64 `json:"up"`
}

type UsageReport struct {
	Iface   string     `json:"iface"`
	TZ      string     `json:"tz"`
	Since   string     `json:"since"`
	Today   string     `json:"today"`
	Days    []UsageDay `json:"days"` // oldest first, only days with data
	Running bool       `json:"running"`
	Apps    []UsageApp `json:"apps,omitempty"` // summed over [From, Today] when asked
	From    string     `json:"from,omitempty"`
	// AppsSince is the first day with per-program data (older days only have totals)
	AppsSince string `json:"apps_since,omitempty"`
	TCP       bool   `json:"tcp"`
}

type UsageApp struct {
	Name string `json:"name"`
	Kind string `json:"kind"` // program, docker, netns
	Down uint64 `json:"down"`
	Up   uint64 `json:"up"`
}

type Recorder struct {
	mu      sync.Mutex
	path    string
	f       usageFile
	dirty   bool
	running bool
}

var U = &Recorder{}

func bootID() string {
	b, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(b))
}

// StartUsage loads the history from path and records in the background until
// the process gets SIGTERM/SIGINT, when it saves and exits.
func StartUsage(path string) {
	r := U
	r.mu.Lock()
	r.path = path
	if b, err := os.ReadFile(path); err == nil {
		json.Unmarshal(b, &r.f)
	}
	if r.f.Days == nil {
		r.f.Days = map[string][2]uint64{}
	}
	r.running = true
	r.mu.Unlock()

	r.tick(time.Now(), readDev(), DefaultIface(), bootID())
	r.save()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	apps := newAppRec()
	go func() {
		appT := time.NewTicker(appSample)
		sample := time.NewTicker(usageSample)
		save := time.NewTicker(usageSave)
		for {
			select {
			case <-appT.C:
				r.addApps(time.Now(), apps.sample())
			case <-sample.C:
				r.tick(time.Now(), readDev(), DefaultIface(), bootID())
			case <-save.C:
				r.save()
			case <-sig:
				r.tick(time.Now(), readDev(), DefaultIface(), bootID())
				r.save()
				os.Exit(0)
			}
		}
	}()
}

// tick adds what the default interface moved since the last read to today.
func (r *Recorder) tick(now time.Time, dev map[string][2]uint64, iface, boot string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	day := now.Format("2006-01-02")
	if r.f.Since == "" {
		r.f.Since = day
	}
	if iface == "" {
		iface = r.f.Iface
	}
	newBoot := boot != r.f.Boot
	if cur, ok := dev[iface]; ok && iface != "" {
		last, seen := r.f.Last[iface]
		var d [2]uint64
		switch {
		case r.f.Boot == "" && len(r.f.Last) == 0:
			// very first run: start counting from now
		case newBoot || !seen:
			// counters restarted from zero at boot (or a new interface): all of it is new
			if newBoot {
				d = cur
			}
		default:
			for i := 0; i < 2; i++ {
				if cur[i] >= last[i] {
					d[i] = cur[i] - last[i]
				} else {
					d[i] = cur[i] // counter was reset (interface re-created)
				}
			}
		}
		if d[0] > 0 || d[1] > 0 {
			t := r.f.Days[day]
			r.f.Days[day] = [2]uint64{t[0] + d[0], t[1] + d[1]}
			r.dirty = true
		}
		r.f.Iface = iface
	}
	if r.f.Last == nil || newBoot {
		r.f.Last = map[string][2]uint64{}
	}
	for k, v := range dev {
		if k != "lo" {
			r.f.Last[k] = v
		}
	}
	if r.f.Boot != boot {
		r.f.Boot = boot
		r.dirty = true
	}
	r.prune(now)
}

func (r *Recorder) prune(now time.Time) {
	if len(r.f.Days) <= usageKeep && len(r.f.Apps) <= usageKeep {
		return
	}
	cut := now.AddDate(0, 0, -usageKeep).Format("2006-01-02")
	for d := range r.f.Days {
		if d < cut {
			delete(r.f.Days, d)
		}
	}
	for d := range r.f.Apps {
		if d < cut {
			delete(r.f.Apps, d)
		}
	}
}

func (r *Recorder) addApps(now time.Time, d map[string][2]uint64) {
	if len(d) == 0 {
		return
	}
	day := now.Format("2006-01-02")
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f.Apps == nil {
		r.f.Apps = map[string]map[string][2]uint64{}
	}
	m := r.f.Apps[day]
	if m == nil {
		m = map[string][2]uint64{}
		r.f.Apps[day] = m
	}
	for k, v := range d {
		x := m[k]
		m[k] = [2]uint64{x[0] + v[0], x[1] + v[1]}
	}
	r.dirty = true
}

// ---------- per-program sampling ----------

type appRec struct {
	st     *state               // TCP sockets of host programs (shared with the live view's code)
	nsDev  map[string][2]uint64 // namespace id -> last counters (sum of its interfaces)
	nsAt   time.Time
	dock   map[string]string
	dockAt time.Time
	first  bool
}

func newAppRec() *appRec {
	a := &appRec{nsDev: map[string][2]uint64{}, first: true}
	a.st = &state{socks: map[string][2]uint64{}, apps: map[string]*appAcc{}, units: map[int]string{},
		nsSeen: map[string]bool{}, firstPass: true, tcpOK: haveSS(), internal: internalNets()}
	a.sample() // baseline
	return a
}

func nsDevSum(pid int) ([2]uint64, bool) {
	m := readDevAt("/proc/" + strconv.Itoa(pid) + "/net/dev")
	if len(m) == 0 {
		return [2]uint64{}, false
	}
	var t [2]uint64
	for k, v := range m {
		if k != "lo" {
			t[0] += v[0]
			t[1] += v[1]
		}
	}
	return t, true
}

// sample returns bytes per row since the previous call.
func (a *appRec) sample() map[string][2]uint64 {
	now := time.Now()
	out := map[string][2]uint64{}
	if a.first || now.Sub(a.nsAt) > 2*time.Minute { // containers come and go
		if a.first || now.Sub(a.dockAt) > 5*time.Minute {
			a.dock, a.dockAt = dockerNames(), now
		}
		a.st.nss = namespaces()
		a.st.internal = internalNets()
		a.nsAt = now
	}
	// host programs: TCP connections in the host namespace only
	var host []netns
	cur := map[string][2]uint64{}
	for _, ns := range a.st.nss {
		if ns.pid == 0 {
			host = append(host, ns)
			continue
		}
		v, ok := nsDevSum(ns.pid)
		if !ok {
			continue
		}
		cur[ns.id] = v
		name := "netns:" + strings.TrimPrefix(ns.label, "netns ")
		if n := a.dock[ns.id]; n != "" {
			name = "docker:" + n
		}
		prev, seen := a.nsDev[ns.id]
		var d [2]uint64
		switch {
		case a.first:
		case !seen:
			d = v // new namespace: everything since it was created
		default:
			for i := 0; i < 2; i++ {
				if v[i] >= prev[i] {
					d[i] = v[i] - prev[i]
				}
			}
		}
		// a container's interface rx is the container downloading
		if d[0] > 0 || d[1] > 0 {
			x := out[name]
			out[name] = [2]uint64{x[0] + d[0], x[1] + d[1]}
		}
	}
	a.nsDev = cur
	all := a.st.nss
	a.st.nss = host
	for key, d := range a.st.readSockets() {
		name, _, _ := strings.Cut(key, "\x00")
		if d[0] > 0 || d[1] > 0 {
			x := out[name]
			out[name] = [2]uint64{x[0] + d[0], x[1] + d[1]}
		}
	}
	a.st.nss = all
	a.st.firstPass = false
	for k, ap := range a.st.apps { // keep memory flat: totals live in the recorder
		if ap.Conns == 0 {
			delete(a.st.apps, k)
		}
		ap.Conns = 0
	}
	if len(a.st.units) > 5000 {
		a.st.units = map[int]string{}
	}
	a.first = false
	return out
}

func (r *Recorder) save() {
	r.mu.Lock()
	r.f.Version = 1
	b, err := json.Marshal(r.f)
	path := r.path
	r.mu.Unlock()
	if err != nil || path == "" {
		return
	}
	os.MkdirAll(filepath.Dir(path), 0o700)
	tmp := path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, path)
	}
}

// Report reads the counters once more so today is up to the second.
func (r *Recorder) Report() UsageReport { return r.ReportFrom("") }

// ReportFrom also sums every program's usage from the day `from` to today.
func (r *Recorder) ReportFrom(from string) UsageReport {
	now := time.Now()
	r.mu.Lock()
	running := r.running
	r.mu.Unlock()
	if running {
		r.tick(now, readDev(), DefaultIface(), bootID())
	} else if r.path == "" {
		// not the panel service (e.g. the SSH menu): read what the service saved
		if b, err := os.ReadFile(UsagePath); err == nil {
			r.mu.Lock()
			json.Unmarshal(b, &r.f)
			r.mu.Unlock()
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	tz, _ := now.Zone()
	if n := time.Local.String(); n != "Local" && n != "" {
		tz = n + " (" + tz + ")"
	}
	rep := UsageReport{Iface: r.f.Iface, TZ: tz, Since: r.f.Since, Today: now.Format("2006-01-02"), Running: running}
	for d, v := range r.f.Days {
		rep.Days = append(rep.Days, UsageDay{d, v[0], v[1]})
	}
	sort.Slice(rep.Days, func(i, j int) bool { return rep.Days[i].Day < rep.Days[j].Day })
	rep.TCP = haveSS()
	if from != "" {
		rep.From = from
		sum := map[string][2]uint64{}
		for d, m := range r.f.Apps {
			if rep.AppsSince == "" || d < rep.AppsSince {
				rep.AppsSince = d
			}
			if d < from {
				continue
			}
			for k, v := range m {
				x := sum[k]
				sum[k] = [2]uint64{x[0] + v[0], x[1] + v[1]}
			}
		}
		for k, v := range sum {
			kind, name := "program", k
			if n, ok := strings.CutPrefix(k, "docker:"); ok {
				kind, name = "docker", n
			} else if n, ok := strings.CutPrefix(k, "netns:"); ok {
				kind, name = "netns", n
			}
			rep.Apps = append(rep.Apps, UsageApp{name, kind, v[0], v[1]})
		}
		sort.Slice(rep.Apps, func(i, j int) bool {
			return rep.Apps[i].Down+rep.Apps[i].Up > rep.Apps[j].Down+rep.Apps[j].Up
		})
	}
	return rep
}

// UsagePath is where the panel service keeps the history.
var UsagePath = "/etc/vps-man/usage.json"

// Sum adds the days from `from` (inclusive, "2006-01-02") to the end.
func (rep UsageReport) Sum(from string) (down, up uint64) {
	for _, d := range rep.Days {
		if d.Day >= from {
			down += d.Down
			up += d.Up
		}
	}
	return
}
