package netmon

import (
	"path/filepath"
	"testing"
	"time"
)

func TestUsageTick(t *testing.T) {
	r := &Recorder{path: filepath.Join(t.TempDir(), "u.json")}
	r.f.Days = map[string][2]uint64{}
	d1 := time.Date(2026, 12, 28, 23, 59, 0, 0, time.Local)
	r.tick(d1, map[string][2]uint64{"eth0": {1000, 500}}, "eth0", "A") // first run: baseline only
	if len(r.f.Days) != 0 {
		t.Fatalf("first run counted: %v", r.f.Days)
	}
	r.tick(d1.Add(30*time.Second), map[string][2]uint64{"eth0": {3000, 900}}, "eth0", "A")
	if got := r.f.Days["2026-12-28"]; got != [2]uint64{2000, 400} {
		t.Fatalf("day1 = %v", got)
	}
	d2 := d1.Add(2 * time.Minute) // next day
	r.tick(d2, map[string][2]uint64{"eth0": {4000, 1000}}, "eth0", "A")
	if got := r.f.Days["2026-12-29"]; got != [2]uint64{1000, 100} {
		t.Fatalf("day2 = %v", got)
	}
	// reboot: counters restart from zero, everything since boot is new
	r.tick(d2.Add(time.Hour), map[string][2]uint64{"eth0": {700, 70}}, "eth0", "B")
	if got := r.f.Days["2026-12-29"]; got != [2]uint64{1700, 170} {
		t.Fatalf("after reboot = %v", got)
	}
	// save and load keeps everything
	r.save()
	r2 := &Recorder{}
	UsagePath = r.path
	rep := r2.Report()
	if len(rep.Days) != 2 || rep.Days[1].Down != 1700 || rep.Since != "2026-12-28" {
		t.Fatalf("report = %+v", rep)
	}
}

func TestUsageApps(t *testing.T) {
	r := &Recorder{}
	r.f.Days = map[string][2]uint64{}
	now := time.Now()
	r.addApps(now.AddDate(0, 0, -10), map[string][2]uint64{"nginx": {5, 5}})
	r.addApps(now, map[string][2]uint64{"nginx": {100, 10}, "docker:xray": {1000, 900}})
	r.addApps(now, map[string][2]uint64{"nginx": {1, 1}})
	r.path = "x" // pretend: do not read the saved file
	rep := r.ReportFrom(now.AddDate(0, 0, -6).Format("2006-01-02"))
	if len(rep.Apps) != 2 || rep.Apps[0].Name != "xray" || rep.Apps[0].Kind != "docker" || rep.Apps[1].Down != 101 {
		t.Fatalf("apps = %+v", rep.Apps)
	}
	if rep.AppsSince != now.AddDate(0, 0, -10).Format("2006-01-02") {
		t.Fatalf("since = %s", rep.AppsSince)
	}
}
