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
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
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
	go func() {
		sample := time.NewTicker(usageSample)
		save := time.NewTicker(usageSave)
		for {
			select {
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
	if len(r.f.Days) <= usageKeep {
		return
	}
	cut := now.AddDate(0, 0, -usageKeep).Format("2006-01-02")
	for d := range r.f.Days {
		if d < cut {
			delete(r.f.Days, d)
		}
	}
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
func (r *Recorder) Report() UsageReport {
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
