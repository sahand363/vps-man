package sysinfo

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type Info struct {
	Hostname  string  `json:"hostname"`
	OS        string  `json:"os"`
	Kernel    string  `json:"kernel"`
	Uptime    int64   `json:"uptime_sec"`
	Load      string  `json:"load"`
	CPUs      int     `json:"cpus"`
	MemTotal  int64   `json:"mem_total"`
	MemUsed   int64   `json:"mem_used"`
	DiskTotal uint64  `json:"disk_total"`
	DiskUsed  uint64  `json:"disk_used"`
	MemPct    float64 `json:"mem_pct"`
	DiskPct   float64 `json:"disk_pct"`
}

func Get() Info {
	var i Info
	i.Hostname, _ = os.Hostname()
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, ln := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(ln, "PRETTY_NAME=") {
				i.OS = strings.Trim(ln[12:], `"`)
			}
		}
	}
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		i.Kernel = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		f, _ := strconv.ParseFloat(strings.Fields(string(b))[0], 64)
		i.Uptime = int64(f)
	}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		f := strings.Fields(string(b))
		if len(f) >= 3 {
			i.Load = strings.Join(f[:3], " ")
		}
	}
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		i.CPUs = strings.Count(string(b), "processor\t:")
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		m := map[string]int64{}
		for _, ln := range strings.Split(string(b), "\n") {
			f := strings.Fields(ln)
			if len(f) >= 2 {
				v, _ := strconv.ParseInt(f[1], 10, 64)
				m[strings.TrimSuffix(f[0], ":")] = v * 1024
			}
		}
		i.MemTotal = m["MemTotal"]
		i.MemUsed = m["MemTotal"] - m["MemAvailable"]
		if i.MemTotal > 0 {
			i.MemPct = float64(i.MemUsed) * 100 / float64(i.MemTotal)
		}
	}
	var st syscall.Statfs_t
	if syscall.Statfs("/", &st) == nil {
		i.DiskTotal = st.Blocks * uint64(st.Bsize)
		i.DiskUsed = (st.Blocks - st.Bfree) * uint64(st.Bsize)
		if i.DiskTotal > 0 {
			i.DiskPct = float64(i.DiskUsed) * 100 / float64(i.DiskTotal)
		}
	}
	return i
}

// PublicIP tries an external lookup, then falls back to the primary local address.
func PublicIP() string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for _, u := range []string{"https://api.ipify.org", "https://ifconfig.me/ip"} {
		req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
			resp.Body.Close()
			if ip := net.ParseIP(strings.TrimSpace(string(b))); ip != nil {
				return ip.String()
			}
		}
	}
	if c, err := net.Dial("udp", "1.1.1.1:80"); err == nil {
		defer c.Close()
		return c.LocalAddr().(*net.UDPAddr).IP.String()
	}
	return "SERVER_IP"
}
