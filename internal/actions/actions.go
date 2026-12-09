// Package actions turns a requested change into an explicit plan of shell steps,
// so the UI can show exactly what will run (dry-run) before anything is executed.
package actions

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/sahand363/vps-man/internal/config"
	"github.com/sahand363/vps-man/internal/scan"
)

type Request struct {
	Kind    string   `json:"kind"`   // service, package, container, image, process, site, cleanup
	Op      string   `json:"op"`     // start, stop, restart, enable, disable, remove, kill, ...
	Target  string   `json:"target"` // name / id / pid / site config file
	Manager string   `json:"manager,omitempty"`
	Root    string   `json:"root,omitempty"` // site root (to pick the right block)
	Files   bool     `json:"delete_files,omitempty"`
	DropDB  bool     `json:"drop_db,omitempty"`
	Value   string   `json:"value,omitempty"` // extra parameter (new port, setting value, protocol…)
	Domains []string `json:"domains,omitempty"`
	Email   string   `json:"email,omitempty"`
	Client  string   `json:"-"` // IP of the panel user (set by the server, never from JSON)
}

type Step struct {
	Desc string `json:"desc"`
	Cmd  string `json:"cmd"`
}

type Result struct {
	Step   Step   `json:"step"`
	OK     bool   `json:"ok"`
	Output string `json:"output"`
}

var safeName = regexp.MustCompile(`^[A-Za-z0-9@._+:\-]+$`)

func q(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func have(b string) bool { _, err := exec.LookPath(b); return err == nil }

func out(cmd string) string {
	b, _ := exec.Command("sh", "-c", cmd).Output()
	return strings.TrimSpace(string(b))
}

func Plan(r Request) ([]Step, error) {
	if r.Kind != "site" && r.Kind != "cleanup" && r.Kind != "ssl" && !safeName.MatchString(r.Target) {
		return nil, errors.New("invalid target name")
	}
	switch r.Kind {
	case "service":
		return planService(r)
	case "package":
		return planPackage(r.Target, r.Manager)
	case "container":
		m := map[string]string{"start": "docker start", "stop": "docker stop", "restart": "docker restart", "remove": "docker rm -f"}
		c, ok := m[r.Op]
		if !ok {
			return nil, errors.New("unknown op")
		}
		return []Step{{fmt.Sprintf("%s container %s", r.Op, r.Target), c + " " + q(r.Target)}}, nil
	case "image":
		return []Step{{"Remove image " + r.Target, "docker rmi " + q(r.Target)}}, nil
	case "process":
		pid, err := strconv.Atoi(r.Target)
		if err != nil || pid <= 1 || pid == os.Getpid() {
			return nil, errors.New("refusing to kill this pid")
		}
		sig := "TERM"
		if r.Op == "force-kill" {
			sig = "KILL"
		}
		return []Step{{fmt.Sprintf("Send SIG%s to PID %d", sig, pid), fmt.Sprintf("kill -%s %d", sig, pid)}}, nil
	case "site":
		return planSite(r)
	case "cleanup":
		return planCleanup(r.Op)
	case "security":
		return planSecurity(r)
	case "ssl":
		return planSSL(r)
	}
	return nil, errors.New("unknown kind")
}

func planService(r Request) ([]Step, error) {
	name := r.Target
	if !strings.HasSuffix(name, ".service") {
		name += ".service"
	}
	if scan.IsProtectedService(name) && r.Op != "start" && r.Op != "restart" {
		return nil, fmt.Errorf("%s is protected (needed to keep the server reachable)", name)
	}
	switch r.Op {
	case "start", "stop", "restart", "enable", "disable":
		return []Step{{r.Op + " " + name, "systemctl " + r.Op + " " + q(name)}}, nil
	case "remove":
		steps := []Step{{"Stop and disable " + name, "systemctl disable --now " + q(name)}}
		frag := out("systemctl show -p FragmentPath --value " + q(name))
		owner := ""
		if frag != "" && have("dpkg") {
			// merged /usr: systemd reports /usr/lib/... while dpkg may have recorded /lib/... (or the reverse)
			for _, p := range []string{frag, strings.Replace(frag, "/usr/lib/", "/lib/", 1), strings.Replace(frag, "/lib/", "/usr/lib/", 1)} {
				if o := out("dpkg -S " + q(p) + " 2>/dev/null"); o != "" {
					owner = strings.TrimSpace(strings.Split(o, ":")[0])
					break
				}
			}
		} else if frag != "" && have("rpm") {
			if o := out("rpm -qf --qf '%{NAME}' " + q(frag) + " 2>/dev/null"); o != "" && !strings.Contains(o, "not owned") {
				owner = o
			}
		}
		if owner != "" {
			p, err := planPackage(owner, "")
			if err != nil {
				return nil, fmt.Errorf("unit belongs to package %s: %v", owner, err)
			}
			steps = append(steps, p...)
		} else if frag != "" {
			steps = append(steps,
				Step{"Delete unit file " + frag, "rm -f " + q(frag) + " && rm -rf " + q(frag+".d")},
				Step{"Reload systemd", "systemctl daemon-reload && systemctl reset-failed"})
			if exe := execStart(frag); exe != "" && userBinary(exe) {
				steps = append(steps, Step{"Delete program binary " + exe + " (not owned by any package)", "rm -f " + q(exe)})
			}
		}
		return steps, nil
	}
	return nil, errors.New("unknown op")
}

// userBinary is true only for hand-installed programs that no package owns.
func userBinary(exe string) bool {
	ok := false
	for _, p := range []string{"/usr/local/bin/", "/usr/local/sbin/", "/opt/", "/root/", "/home/"} {
		ok = ok || strings.HasPrefix(exe, p)
	}
	if !ok || exe == config.BinaryPath {
		return false
	}
	if have("dpkg") && out("dpkg -S "+q(exe)+" 2>/dev/null") != "" {
		return false
	}
	if have("rpm") && !strings.Contains(out("rpm -qf "+q(exe)+" 2>&1"), "not owned") {
		return false
	}
	return true
}

func execStart(unit string) string {
	b, err := os.ReadFile(unit)
	if err != nil {
		return ""
	}
	for _, ln := range strings.Split(string(b), "\n") {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(ln, "ExecStart=") {
			f := strings.Fields(strings.TrimLeft(strings.TrimPrefix(ln, "ExecStart="), "@-+!:"))
			if len(f) > 0 && filepath.IsAbs(f[0]) {
				return f[0]
			}
		}
	}
	return ""
}

func planPackage(name, mgr string) ([]Step, error) {
	if mgr == "" {
		switch {
		case have("apt-get"):
			mgr = "apt"
		case have("dnf"), have("yum"):
			mgr = "rpm"
		}
	}
	if mgr != "snap" && mgr != "flatpak" && scan.IsProtectedPackage(name) {
		return nil, fmt.Errorf("%s is a protected system package", name)
	}
	switch mgr {
	case "apt":
		// show what else apt would remove so the user can see the blast radius
		sim := out("apt-get -s purge " + q(name) + " 2>/dev/null | grep '^Purg' | awk '{print $2}' | tr '\\n' ' '")
		for _, p := range strings.Fields(sim) {
			if scan.IsProtectedPackage(p) {
				return nil, fmt.Errorf("removing %s would also remove protected package %s", name, p)
			}
		}
		d := "Purge " + name
		if sim != "" {
			d += " (removes: " + sim + ")"
		}
		return []Step{{d, "DEBIAN_FRONTEND=noninteractive apt-get purge -y " + q(name)},
			{"Remove unused dependencies", "DEBIAN_FRONTEND=noninteractive apt-get autoremove -y"}}, nil
	case "rpm":
		bin := "dnf"
		if !have("dnf") {
			bin = "yum"
		}
		return []Step{{"Remove " + name, bin + " remove -y " + q(name)}}, nil
	case "snap":
		return []Step{{"Remove snap " + name, "snap remove --purge " + q(name)}}, nil
	case "flatpak":
		return []Step{{"Remove flatpak " + name, "flatpak uninstall -y " + q(name)}}, nil
	}
	return nil, errors.New("no supported package manager")
}

var forbiddenRoots = map[string]bool{"/": true, "/var": true, "/var/www": true, "/usr": true, "/etc": true, "/home": true,
	"/root": true, "/opt": true, "/srv": true, "/var/lib": true, "/usr/share/nginx": true, "/usr/share/nginx/html": true, "/var/www/html": true}

func planSite(r Request) ([]Step, error) {
	var site *scan.Site
	for _, s := range scan.Sites() {
		if s.ConfigFile == r.Target && (r.Root == "" || s.Root == r.Root) {
			s := s
			site = &s
			break
		}
	}
	if site == nil {
		return nil, errors.New("site not found (rescan and try again)")
	}
	name := "site"
	if len(site.Domains) > 0 {
		name = site.Domains[0]
	}
	reload := map[string]string{"nginx": "nginx -t && systemctl reload nginx", "apache": "(apachectl configtest || apache2ctl configtest) && (systemctl reload apache2 || systemctl reload httpd)", "caddy": "systemctl reload caddy"}[site.Server]
	switch r.Op {
	case "disable":
		var st Step
		switch {
		case site.Server == "nginx" && site.EnabledLink != "" && site.EnabledLink != "(disabled)" && site.EnabledLink != site.ConfigFile:
			st = Step{"Disable " + name + " (remove sites-enabled link)", "rm -f " + q(site.EnabledLink)}
		case site.Server == "nginx" && strings.HasSuffix(site.ConfigFile, ".disabled"):
			return nil, errors.New("site is already disabled")
		case site.Server == "nginx":
			st = Step{"Disable " + name + " (rename config)", "mv " + q(site.ConfigFile) + " " + q(site.ConfigFile+".disabled")}
		case site.Server == "apache" && have("a2dissite"):
			st = Step{"Disable " + name, "a2dissite " + q(filepath.Base(site.ConfigFile))}
		default:
			return nil, errors.New("disable is not supported for this server; use remove")
		}
		return []Step{st, {"Test config and reload " + site.Server, reload}}, nil
	case "enable":
		if site.Server == "nginx" && strings.HasSuffix(site.ConfigFile, ".conf.disabled") {
			return []Step{{"Enable " + name, "mv " + q(site.ConfigFile) + " " + q(strings.TrimSuffix(site.ConfigFile, ".disabled"))}, {"Reload nginx", reload}}, nil
		}
		if site.Server == "nginx" && site.EnabledLink == "(disabled)" {
			return []Step{{"Enable " + name, "ln -s " + q(site.ConfigFile) + " /etc/nginx/sites-enabled/"}, {"Reload nginx", reload}}, nil
		}
		if site.Server == "apache" && have("a2ensite") {
			return []Step{{"Enable " + name, "a2ensite " + q(filepath.Base(site.ConfigFile))}, {"Reload apache", reload}}, nil
		}
		return nil, errors.New("site is already enabled or cannot be enabled automatically")
	case "remove":
		if site.Server == "caddy" {
			return nil, errors.New("Caddyfile holds every site in one file; edit it by hand")
		}
		ts := time.Now().Format("20060102-150405")
		bk := filepath.Join(config.BackupDir, "site-"+sanitize(name)+"-"+ts)
		items := []string{q(site.ConfigFile)}
		root := filepath.Clean(site.Root)
		delFiles := r.Files && site.Root != ""
		if delFiles && (forbiddenRoots[root] || strings.Count(root, "/") < 2) {
			return nil, fmt.Errorf("refusing to delete %s: too broad", root)
		}
		if delFiles {
			items = append(items, q(root))
		}
		steps := []Step{{"Backup to " + bk + ".tar.gz", "mkdir -p " + q(config.BackupDir) + " && tar czPf " + q(bk+".tar.gz") + " " + strings.Join(items, " ")}}
		if r.DropDB && site.Database != "" {
			steps = append(steps, Step{"Dump database " + site.Database, "mysqldump --single-transaction " + q(site.Database) + " | gzip > " + q(bk+"-db.sql.gz")})
		}
		if site.EnabledLink != "" && site.EnabledLink != "(disabled)" && site.EnabledLink != site.ConfigFile {
			steps = append(steps, Step{"Remove enabled link", "rm -f " + q(site.EnabledLink)})
		}
		steps = append(steps, Step{"Delete config " + site.ConfigFile + " (all server blocks in this file)", "rm -f " + q(site.ConfigFile)})
		if delFiles {
			steps = append(steps, Step{"Delete site files " + root, "rm -rf --one-file-system " + q(root)})
		}
		if r.DropDB && site.Database != "" {
			steps = append(steps, Step{"Drop database " + site.Database, "mysql -e " + q("DROP DATABASE `"+strings.ReplaceAll(site.Database, "`", "")+"`")})
		}
		steps = append(steps, Step{"Test config and reload " + site.Server, reload})
		return steps, nil
	}
	return nil, errors.New("unknown op")
}

func sanitize(s string) string {
	return regexp.MustCompile(`[^A-Za-z0-9._-]`).ReplaceAllString(s, "_")
}

func planCleanup(op string) ([]Step, error) {
	switch op {
	case "apt":
		return []Step{{"Remove unused packages", "DEBIAN_FRONTEND=noninteractive apt-get autoremove --purge -y"}, {"Clear package cache", "apt-get clean"}}, nil
	case "journal":
		return []Step{{"Shrink system logs to 200 MB", "journalctl --vacuum-size=200M"}}, nil
	case "docker":
		return []Step{{"Remove stopped containers, unused networks and dangling images", "docker system prune -f"}}, nil
	case "tmp":
		return []Step{{"Delete files in /tmp older than 7 days", "find /tmp -xdev -type f -mtime +7 -delete"}}, nil
	}
	return nil, errors.New("unknown cleanup")
}

// Execute runs the steps in order and stops at the first failure.
func Execute(steps []Step) []Result {
	var res []Result
	for _, s := range steps {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		b, err := exec.CommandContext(ctx, "sh", "-c", s.Cmd).CombinedOutput()
		cancel()
		o := string(b)
		if len(o) > 8000 {
			o = o[len(o)-8000:]
		}
		res = append(res, Result{Step: s, OK: err == nil, Output: o})
		Log(s.Desc+"\t"+s.Cmd, err)
		if err != nil {
			break
		}
	}
	return res
}

// Log appends one line to /etc/vps-man/actions.log.
func Log(what string, err error) {
	os.MkdirAll(config.Dir, 0o700)
	f, e := os.OpenFile(filepath.Join(config.Dir, "actions.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if e != nil {
		return
	}
	defer f.Close()
	st := "ok"
	if err != nil {
		st = "FAIL: " + err.Error()
	}
	fmt.Fprintf(f, "%s\t%s\t%s\n", time.Now().Format(time.RFC3339), st, what)
}
