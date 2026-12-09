package security

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/sahand363/vps-man/internal/config"
)

// Blocked is an IP the user banned by hand. It stays in this list (and in the
// firewall) until the user unbans it, so a wrong ban is easy to undo.
type Blocked struct {
	IP     string    `json:"ip"`
	Note   string    `json:"note,omitempty"`
	At     time.Time `json:"at"`
	Method string    `json:"method"` // ufw, firewalld, fail2ban
}

func blockFile() string { return filepath.Join(config.Dir, "blocked.json") }

func BlockList() []Blocked {
	var l []Blocked
	b, err := os.ReadFile(blockFile())
	if err == nil {
		json.Unmarshal(b, &l)
	}
	sort.Slice(l, func(i, j int) bool { return l[i].At.After(l[j].At) })
	return l
}

func saveBlockList(l []Blocked) error {
	b, _ := json.MarshalIndent(l, "", "  ")
	os.MkdirAll(config.Dir, 0o700)
	return os.WriteFile(blockFile(), b, 0o600)
}

// BlockListAdd / BlockListRemove are called by the `vps-man blocklist` helper
// after the firewall command succeeded.
func BlockListAdd(ip, method, note string) error {
	if net.ParseIP(ip) == nil {
		return os.ErrInvalid
	}
	l := BlockList()
	for i := range l {
		if l[i].IP == ip {
			l[i].Method, l[i].Note = method, note
			return saveBlockList(l)
		}
	}
	return saveBlockList(append(l, Blocked{IP: ip, Note: note, At: time.Now(), Method: method}))
}

func BlockListRemove(ip string) error {
	l := BlockList()
	var n []Blocked
	for _, b := range l {
		if b.IP != ip {
			n = append(n, b)
		}
	}
	return saveBlockList(n)
}

func BlockedMethod(ip string) string {
	for _, b := range BlockList() {
		if b.IP == ip {
			return b.Method
		}
	}
	return ""
}

// MyIPs are addresses of people logged in over SSH right now (never ban these).
func MyIPs() map[string]bool {
	m := map[string]bool{}
	for _, s := range Sessions() {
		h, _, err := net.SplitHostPort(s.From)
		if err != nil {
			h = s.From
		}
		if net.ParseIP(h) != nil {
			m[h] = true
		}
	}
	return m
}
