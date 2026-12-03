package scan

import (
	"sort"
	"strconv"
	"strings"
	"time"
)

type Package struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	SizeKB    int64  `json:"size_kb"`
	Summary   string `json:"summary"`
	Manager   string `json:"manager"` // apt, rpm, snap, flatpak, pip?
	Manual    bool   `json:"manual"`  // explicitly installed (not a dependency)
	Protected bool   `json:"protected"`
}

var protectedPkgPrefixes = []string{"openssh-", "systemd", "linux-image", "linux-modules", "linux-headers", "kernel",
	"apt", "dpkg", "libc6", "libc-bin", "glibc", "bash", "sudo", "coreutils", "base-files", "base-passwd", "init",
	"grub", "dnf", "yum", "rpm", "util-linux", "login", "passwd", "netplan", "ifupdown", "iproute2", "ca-certificates",
	"shim", "dbus", "udev", "mount", "tar", "gzip", "sed", "grep", "findutils", "debianutils", "ubuntu-minimal", "ubuntu-server"}

func IsProtectedPackage(name string) bool {
	for _, p := range protectedPkgPrefixes {
		if name == p || strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func Packages() ([]Package, error) {
	var res []Package
	if have("dpkg-query") {
		manual := map[string]bool{}
		if out, err := run(30*time.Second, "apt-mark", "showmanual"); err == nil {
			for _, n := range strings.Fields(out) {
				manual[n] = true
			}
		}
		out, err := run(60*time.Second, "dpkg-query", "-W", "-f=${Package}\t${Version}\t${Installed-Size}\t${db:Status-Abbrev}\t${binary:Summary}\n")
		if err == nil {
			for _, ln := range strings.Split(out, "\n") {
				f := strings.SplitN(ln, "\t", 5)
				if len(f) < 5 || !strings.HasPrefix(f[3], "ii") {
					continue
				}
				sz, _ := strconv.ParseInt(f[2], 10, 64)
				res = append(res, Package{Name: f[0], Version: f[1], SizeKB: sz, Summary: f[4], Manager: "apt", Manual: manual[f[0]]})
			}
		}
	} else if have("rpm") {
		userInstalled := map[string]bool{}
		if have("dnf") {
			if out, err := run(60*time.Second, "dnf", "repoquery", "--userinstalled", "--qf", "%{name}"); err == nil {
				for _, n := range strings.Fields(out) {
					userInstalled[n] = true
				}
			}
		}
		out, err := run(60*time.Second, "rpm", "-qa", "--queryformat", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{SIZE}\t%{SUMMARY}\n")
		if err == nil {
			for _, ln := range strings.Split(out, "\n") {
				f := strings.SplitN(ln, "\t", 4)
				if len(f) < 4 {
					continue
				}
				sz, _ := strconv.ParseInt(f[2], 10, 64)
				res = append(res, Package{Name: f[0], Version: f[1], SizeKB: sz / 1024, Summary: f[3], Manager: "rpm", Manual: userInstalled[f[0]]})
			}
		}
	}
	if have("snap") {
		if out, err := run(30*time.Second, "snap", "list"); err == nil {
			for i, ln := range strings.Split(out, "\n") {
				f := strings.Fields(ln)
				if i == 0 || len(f) < 2 {
					continue
				}
				res = append(res, Package{Name: f[0], Version: f[1], Manager: "snap", Manual: true})
			}
		}
	}
	if have("flatpak") {
		if out, err := run(30*time.Second, "flatpak", "list", "--app", "--columns=application,version,name"); err == nil {
			for _, ln := range strings.Split(out, "\n") {
				f := strings.Split(ln, "\t")
				if len(f) < 3 || f[0] == "" {
					continue
				}
				res = append(res, Package{Name: f[0], Version: f[1], Summary: f[2], Manager: "flatpak", Manual: true})
			}
		}
	}
	for i := range res {
		res[i].Protected = res[i].Manager != "snap" && res[i].Manager != "flatpak" && IsProtectedPackage(res[i].Name)
	}
	sort.Slice(res, func(i, j int) bool {
		if res[i].Manual != res[j].Manual {
			return res[i].Manual
		}
		return res[i].Name < res[j].Name
	})
	return res, nil
}
