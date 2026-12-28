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
