package scan

import (
	"sort"
	"strings"
	"time"
)

type Service struct {
	Name        string `json:"name"`
	Load        string `json:"load"`
	Active      string `json:"active"`
	Sub         string `json:"sub"`
	Enabled     string `json:"enabled"`
	Description string `json:"description"`
	MainPID     string `json:"main_pid,omitempty"`
	Protected   bool   `json:"protected"`
}

var protectedServices = []string{"ssh", "sshd", "systemd-", "dbus", "networking", "NetworkManager",
	"vps-man", "getty@", "serial-getty@", "polkit", "user@", "user-runtime-dir@", "cloud-init", "rsyslog", "udev"}

func IsProtectedService(name string) bool {
	n := strings.TrimSuffix(name, ".service")
	for _, p := range protectedServices {
		if n == p || (strings.HasSuffix(p, "-") || strings.HasSuffix(p, "@")) && strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

func Services() ([]Service, error) {
	if !have("systemctl") {
		return nil, nil
	}
	m := map[string]*Service{}
	out, err := run(20*time.Second, "systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager", "--plain")
	if err != nil {
		return nil, err
	}
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(ln)
		if len(f) < 4 {
			continue
		}
		s := &Service{Name: f[0], Load: f[1], Active: f[2], Sub: f[3], Description: strings.Join(f[4:], " ")}
		m[s.Name] = s
	}
	out, _ = run(20*time.Second, "systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager")
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(ln)
		if len(f) < 2 {
			continue
		}
		s, ok := m[f[0]]
		if !ok {
			if strings.HasSuffix(f[0], "@.service") {
				continue // templates
			}
			s = &Service{Name: f[0], Load: "not-loaded", Active: "inactive", Sub: "dead"}
			m[f[0]] = s
		}
		s.Enabled = f[1]
	}
	res := make([]Service, 0, len(m))
	for _, s := range m {
		s.Protected = IsProtectedService(s.Name)
		res = append(res, *s)
	}
	sort.Slice(res, func(i, j int) bool {
		if (res[i].Active == "active") != (res[j].Active == "active") {
			return res[i].Active == "active"
		}
		return res[i].Name < res[j].Name
	})
	return res, nil
}
