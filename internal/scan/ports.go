package scan

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

type Proc struct {
	PID       int    `json:"pid"`
	Name      string `json:"name"`
	Cmdline   string `json:"cmdline"`
	User      string `json:"user"`
	Unit      string `json:"unit,omitempty"`      // systemd unit owning the process
	Container string `json:"container,omitempty"` // docker container behind docker-proxy
}

type Port struct {
	Proto   string `json:"proto"` // tcp, tcp6, udp, udp6
	Address string `json:"address"`
	Port    int    `json:"port"`
	Procs   []Proc `json:"procs"`
	Shared  bool   `json:"shared"` // more than one distinct program holds this socket/port
	Public  bool   `json:"public"` // bound to all interfaces / non-loopback
}

func parseHexAddr(s string) (string, int) {
	parts := strings.Split(s, ":")
	if len(parts) != 2 {
		return "", 0
	}
	port64, _ := strconv.ParseInt(parts[1], 16, 32)
	b, err := hex.DecodeString(parts[0])
	if err != nil {
		return "", int(port64)
	}
	// kernel stores 32-bit words in host (little-endian) order
	for i := 0; i+4 <= len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	return net.IP(b).String(), int(port64)
}

func socketInodes() map[string][]int {
	m := map[string][]int{}
	dirs, _ := filepath.Glob("/proc/[0-9]*/fd")
	for _, d := range dirs {
		pid, _ := strconv.Atoi(strings.Split(d, "/")[2])
		ents, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range ents {
			l, err := os.Readlink(filepath.Join(d, e.Name()))
			if err == nil && strings.HasPrefix(l, "socket:[") {
				ino := l[8 : len(l)-1]
				m[ino] = append(m[ino], pid)
			}
		}
	}
	return m
}

var unitRe = regexp.MustCompile(`/([^/]+\.service)`)
var proxyIPRe = regexp.MustCompile(`-container-ip\s+(\S+)`)

func procInfo(pid int, cIP map[string]string) Proc {
	p := Proc{PID: pid}
	base := fmt.Sprintf("/proc/%d/", pid)
	if b, err := os.ReadFile(base + "comm"); err == nil {
		p.Name = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile(base + "cmdline"); err == nil {
		p.Cmdline = strings.TrimSpace(strings.ReplaceAll(string(b), "\x00", " "))
	}
	if b, err := os.ReadFile(base + "cgroup"); err == nil {
		if m := unitRe.FindAllStringSubmatch(string(b), -1); len(m) > 0 {
			p.Unit = m[len(m)-1][1]
		}
	}
	if b, err := os.ReadFile(base + "status"); err == nil {
		sc := bufio.NewScanner(strings.NewReader(string(b)))
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), "Uid:") {
				f := strings.Fields(sc.Text())
				if len(f) > 1 {
					p.User = uidName(f[1])
				}
			}
		}
	}
	if p.Name == "docker-proxy" {
		if m := proxyIPRe.FindStringSubmatch(p.Cmdline); m != nil {
			p.Container = cIP[m[1]]
		}
	}
	return p
}

var (
	uidMu    sync.Mutex
	uidCache = map[string]string{}
)

func uidName(uid string) string {
	uidMu.Lock()
	defer uidMu.Unlock()
	if n, ok := uidCache[uid]; ok {
		return n
	}
	n := uid
	if b, err := os.ReadFile("/etc/passwd"); err == nil {
		for _, ln := range strings.Split(string(b), "\n") {
			f := strings.Split(ln, ":")
			if len(f) > 2 && f[2] == uid {
				n = f[0]
				break
			}
		}
	}
	uidCache[uid] = n
	return n
}

// Ports lists every listening TCP socket and bound UDP socket with the processes that hold it.
func Ports() ([]Port, error) {
	inodes := socketInodes()
	cIP := containerByIP()
	cache := map[int]Proc{}
	var res []Port
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		f, err := os.Open("/proc/net/" + proto)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Scan() // header
		for sc.Scan() {
			fl := strings.Fields(sc.Text())
			if len(fl) < 10 {
				continue
			}
			st := fl[3]
			if strings.HasPrefix(proto, "tcp") && st != "0A" { // LISTEN
				continue
			}
			if strings.HasPrefix(proto, "udp") && st != "07" {
				continue
			}
			addr, port := parseHexAddr(fl[1])
			pt := Port{Proto: proto, Address: addr, Port: port}
			seen := map[int]bool{}
			for _, pid := range inodes[fl[9]] {
				if seen[pid] {
					continue
				}
				seen[pid] = true
				p, ok := cache[pid]
				if !ok {
					p = procInfo(pid, cIP)
					cache[pid] = p
				}
				pt.Procs = append(pt.Procs, p)
			}
			ip := net.ParseIP(addr)
			pt.Public = ip != nil && !ip.IsLoopback()
			res = append(res, pt)
		}
		f.Close()
	}
	// mark ports where more than one distinct program is involved (same socket shared by
	// several processes, or several sockets on the same port number via SO_REUSEPORT / other IPs)
	byPort := map[string]map[string]bool{}
	for _, p := range res {
		k := strings.TrimSuffix(p.Proto, "6") + ":" + strconv.Itoa(p.Port)
		if byPort[k] == nil {
			byPort[k] = map[string]bool{}
		}
		for _, pr := range p.Procs {
			byPort[k][strconv.Itoa(pr.PID)] = true
		}
	}
	for i := range res {
		k := strings.TrimSuffix(res[i].Proto, "6") + ":" + strconv.Itoa(res[i].Port)
		res[i].Shared = len(byPort[k]) > 1
	}
	sort.Slice(res, func(i, j int) bool {
		if res[i].Port != res[j].Port {
			return res[i].Port < res[j].Port
		}
		return res[i].Proto < res[j].Proto
	})
	return res, nil
}

// ProcessInfo returns name, command line, user and systemd unit of one process.
func ProcessInfo(pid int) Proc { return procInfo(pid, nil) }
