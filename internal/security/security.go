// Package security reads the server's security state (SSH, firewall, fail2ban, BBR,
// keys, risky open ports) and produces a checklist for the Security tab and SSH menu.
package security

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sahand363/vps-man/internal/scan"
)

const (
	DropIn      = "/etc/ssh/sshd_config.d/00-vps-man.conf"
	MainConfig  = "/etc/ssh/sshd_config"
	BBRFile     = "/etc/sysctl.d/60-vps-man-bbr.conf"
	JailFile    = "/etc/fail2ban/jail.d/vps-man.conf"
	includeLine = "Include /etc/ssh/sshd_config.d/*.conf"
)

func have(b string) bool { _, err := exec.LookPath(b); return err == nil }

func out(name string, args ...string) string {
	b, _ := exec.Command(name, args...).CombinedOutput()
	return strings.TrimSpace(string(b))
}

// SSHD returns the effective sshd settings (`sshd -T`), keys lower-cased.
func SSHD() map[string][]string {
	m := map[string][]string{}
	bin := "sshd"
	if !have(bin) && exists("/usr/sbin/sshd") {
		bin = "/usr/sbin/sshd"
	}
	b, err := exec.Command(bin, "-T").Output()
	if err != nil {
		return m
	}
	for _, ln := range strings.Split(string(b), "\n") {
		f := strings.SplitN(strings.TrimSpace(ln), " ", 2)
		if len(f) == 2 {
			m[f[0]] = append(m[f[0]], f[1])
		}
	}
	return m
}

func get(m map[string][]string, k, def string) string {
	if v := m[k]; len(v) > 0 {
		return v[0]
	}
	return def
}

func SSHPorts() []int {
	var ps []int
	for _, p := range SSHD()["port"] {
		if n, err := strconv.Atoi(p); err == nil {
			ps = append(ps, n)
		}
	}
	if len(ps) == 0 {
		ps = []int{22}
	}
	sort.Ints(ps)
	return ps
}

// SocketActivated is true on Ubuntu 22.10+ style setups where ssh.socket owns the port.
func SocketActivated() bool {
	return strings.TrimSpace(out("systemctl", "is-enabled", "ssh.socket")) == "enabled" ||
		strings.TrimSpace(out("systemctl", "is-active", "ssh.socket")) == "active"
}

// SetSSH writes key = values into the vps-man drop-in (first match wins in sshd, so the
// drop-in must be included at the top of sshd_config) and keeps the other keys.
func SetSSH(key string, values ...string) error {
	if err := ensureInclude(); err != nil {
		return err
	}
	type kv struct{ k, v string }
	var lines []kv
	if b, err := os.ReadFile(DropIn); err == nil {
		for _, ln := range strings.Split(string(b), "\n") {
			f := strings.Fields(ln)
			if len(f) >= 2 && !strings.HasPrefix(f[0], "#") && !strings.EqualFold(f[0], key) {
				lines = append(lines, kv{f[0], strings.Join(f[1:], " ")})
			}
		}
	}
	for _, v := range values {
		lines = append(lines, kv{key, v})
	}
	var sb strings.Builder
	sb.WriteString("# Managed by VPS-Man. Settings here override sshd_config.\n")
	for _, l := range lines {
		sb.WriteString(l.k + " " + l.v + "\n")
	}
	os.MkdirAll(filepath.Dir(DropIn), 0o755)
	return os.WriteFile(DropIn, []byte(sb.String()), 0o644)
}

func ensureInclude() error {
	b, err := os.ReadFile(MainConfig)
	if err != nil {
		return err
	}
	for _, ln := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "Include") && strings.Contains(t, "sshd_config.d") {
			return nil
		}
		if t != "" && !strings.HasPrefix(t, "#") {
			break // first real directive is not the Include: add ours on top
		}
	}
	return os.WriteFile(MainConfig, append([]byte(includeLine+"\n"), b...), 0o644)
}

// ---------- firewall ----------

type Firewall struct {
	Tool   string `json:"tool"` // ufw, firewalld, "" (none installed)
	Active bool   `json:"active"`
	Rules  string `json:"rules"`
}

func FirewallStatus() Firewall {
	switch {
	case have("ufw"):
		s := out("ufw", "status", "numbered")
		return Firewall{Tool: "ufw", Active: strings.Contains(s, "Status: active"), Rules: s}
	case have("firewall-cmd"):
		act := out("firewall-cmd", "--state") == "running"
		r := ""
		if act {
			r = out("firewall-cmd", "--list-all")
		}
		return Firewall{Tool: "firewalld", Active: act, Rules: r}
	}
	return Firewall{}
}

// FirewallAllows reports whether an active ufw/firewalld lets the port in (best effort).
func FirewallAllows(fw Firewall, port int) bool {
	if !fw.Active {
		return true
	}
	p := strconv.Itoa(port)
	re := regexp.MustCompile(`(?m)(^|\s|\])\s*` + p + `(/(tcp|udp))?\s+.*ALLOW|ports:.*\b` + p + `/`)
	return re.MatchString(fw.Rules)
}

// ---------- fail2ban ----------

type Fail2ban struct {
	Installed bool     `json:"installed"`
	Active    bool     `json:"active"`
	MaxRetry  int      `json:"max_retry"`
	BanMin    int      `json:"ban_min"`
	FindMin   int      `json:"find_min"`
	Banned    []string `json:"banned"`
}

func Fail2banStatus() Fail2ban {
	f := Fail2ban{Installed: have("fail2ban-client"), MaxRetry: 5, BanMin: 60, FindMin: 10}
	if !f.Installed {
		return f
	}
	f.Active = out("systemctl", "is-active", "fail2ban") == "active"
	if b, err := os.ReadFile(JailFile); err == nil {
		for _, ln := range strings.Split(string(b), "\n") {
			kv := strings.SplitN(ln, "=", 2)
			if len(kv) != 2 {
				continue
			}
			n, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimSpace(kv[1]), "m"))
			switch strings.TrimSpace(kv[0]) {
			case "maxretry":
				f.MaxRetry = n
			case "bantime":
				f.BanMin = n
			case "findtime":
				f.FindMin = n
			}
		}
	}
	if f.Active {
		s := out("fail2ban-client", "status", "sshd")
		if i := strings.Index(s, "Banned IP list:"); i >= 0 {
			f.Banned = strings.Fields(s[i+len("Banned IP list:"):])
		}
	}
	return f
}

// ---------- BBR ----------

func BBR() (string, bool) {
	b, _ := os.ReadFile("/proc/sys/net/ipv4/tcp_congestion_control")
	cc := strings.TrimSpace(string(b))
	return cc, cc == "bbr"
}

// ---------- keys ----------

type Key struct {
	User    string `json:"user"`
	Line    int    `json:"line"`
	Type    string `json:"type"`
	Comment string `json:"comment"`
	FP      string `json:"fingerprint"`
}

type User struct{ Name, Home string }

// LoginUsers returns root plus regular users (uid >= 1000) that have a login shell.
func LoginUsers() []User {
	var us []User
	b, _ := os.ReadFile("/etc/passwd")
	for _, ln := range strings.Split(string(b), "\n") {
		f := strings.Split(ln, ":")
		if len(f) < 7 {
			continue
		}
		uid, _ := strconv.Atoi(f[2])
		if (uid == 0 || (uid >= 1000 && uid < 60000)) && !strings.HasSuffix(f[6], "nologin") && !strings.HasSuffix(f[6], "false") {
			us = append(us, User{f[0], f[5]})
		}
	}
	return us
}

func FindUser(name string) (User, bool) {
	for _, u := range LoginUsers() {
		if u.Name == name {
			return u, true
		}
	}
	return User{}, false
}

func Keys() []Key {
	var ks []Key
	for _, u := range LoginUsers() {
		p := filepath.Join(u.Home, ".ssh/authorized_keys")
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for i, ln := range strings.Split(string(b), "\n") {
			ln = strings.TrimSpace(ln)
			if ln == "" || strings.HasPrefix(ln, "#") {
				continue
			}
			k := Key{User: u.Name, Line: i + 1}
			f := strings.Fields(ln)
			for j, x := range f {
				if strings.HasPrefix(x, "ssh-") || strings.HasPrefix(x, "ecdsa-") || strings.HasPrefix(x, "sk-") {
					k.Type = x
					if len(f) > j+2 {
						k.Comment = strings.Join(f[j+2:], " ")
					}
					if len(f) > j+1 {
						k.FP = fingerprint(x + " " + f[j+1])
					}
					break
				}
			}
			ks = append(ks, k)
		}
	}
	return ks
}

func fingerprint(pub string) string {
	tmp, err := os.CreateTemp("", "vpsman-key-*.pub")
	if err != nil {
		return ""
	}
	defer os.Remove(tmp.Name())
	tmp.WriteString(pub + "\n")
	tmp.Close()
	f := strings.Fields(out("ssh-keygen", "-lf", tmp.Name()))
	if len(f) >= 2 {
		return f[1]
	}
	return ""
}

// GenerateKey makes a new ed25519 key pair, installs the public half for the user and
// returns the private key. The private key is never stored on the server.
func GenerateKey(user, comment string) (priv string, pub string, err error) {
	u, ok := FindUser(user)
	if !ok {
		return "", "", fmt.Errorf("user %q not found", user)
	}
	if !have("ssh-keygen") {
		return "", "", fmt.Errorf("ssh-keygen is not installed")
	}
	dir, err := os.MkdirTemp("", "vpsman-kg-")
	if err != nil {
		return "", "", err
	}
	defer os.RemoveAll(dir)
	kf := filepath.Join(dir, "id")
	if b, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", kf).CombinedOutput(); err != nil {
		return "", "", fmt.Errorf("ssh-keygen: %s", b)
	}
	pb, _ := os.ReadFile(kf + ".pub")
	vb, _ := os.ReadFile(kf)
	sshDir := filepath.Join(u.Home, ".ssh")
	os.MkdirAll(sshDir, 0o700)
	ak := filepath.Join(sshDir, "authorized_keys")
	f, err := os.OpenFile(ak, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return "", "", err
	}
	if st, _ := f.Stat(); st != nil && st.Size() > 0 {
		if b, _ := os.ReadFile(ak); len(b) > 0 && b[len(b)-1] != '\n' {
			f.WriteString("\n")
		}
	}
	f.Write(pb)
	f.Close()
	exec.Command("chown", "-R", u.Name+":", sshDir).Run()
	exec.Command("chmod", "700", sshDir).Run()
	exec.Command("chmod", "600", ak).Run()
	if have("restorecon") {
		exec.Command("restorecon", "-R", sshDir).Run()
	}
	return string(vb), strings.TrimSpace(string(pb)), nil
}

// ---------- risky ports ----------

var riskyPorts = map[int]string{
	21: "FTP (plain text)", 23: "Telnet (plain text)", 25: "SMTP", 111: "rpcbind", 135: "MS RPC", 139: "NetBIOS", 445: "SMB",
	1433: "MS SQL", 2375: "Docker API (no TLS!)", 2376: "Docker API", 2379: "etcd", 3306: "MySQL / MariaDB",
	3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 5984: "CouchDB", 6379: "Redis", 8086: "InfluxDB",
	9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB", 10250: "Kubelet",
}

type Risk struct {
	Port      int    `json:"port"`
	Proto     string `json:"proto"`
	Address   string `json:"address"`
	Service   string `json:"service"`
	Program   string `json:"program"`
	Blocked   bool   `json:"blocked"` // firewall active and port not allowed
	Severity  string `json:"severity"`
	Advice    string `json:"advice"`
	Container string `json:"container,omitempty"`
}

func Risks(fw Firewall, panelPort int, sshPorts []int) []Risk {
	ports, _ := scan.Ports()
	skip := map[int]bool{panelPort: true, 80: true, 443: true}
	for _, p := range sshPorts {
		skip[p] = true
	}
	seen := map[string]bool{}
	var res []Risk
	for _, p := range ports {
		if !p.Public || skip[p.Port] {
			continue
		}
		k := strings.TrimSuffix(p.Proto, "6") + strconv.Itoa(p.Port)
		if seen[k] {
			continue
		}
		seen[k] = true
		r := Risk{Port: p.Port, Proto: strings.TrimSuffix(p.Proto, "6"), Address: p.Address}
		if len(p.Procs) > 0 {
			r.Program = p.Procs[0].Name
			r.Container = p.Procs[0].Container
		}
		r.Blocked = fw.Active && !FirewallAllows(fw, p.Port)
		if name, ok := riskyPorts[p.Port]; ok {
			r.Service, r.Severity = name, "high"
			r.Advice = "Should not face the internet. Bind it to 127.0.0.1 or block it in the firewall."
		} else {
			r.Severity = "info"
			r.Advice = "Open to the internet. Fine if you use it from outside; otherwise block it."
		}
		if r.Blocked {
			r.Severity = "ok"
			r.Advice = "Listening on all interfaces, but the firewall blocks it."
		}
		if r.Container != "" && fw.Tool == "ufw" && !r.Blocked {
			r.Advice += " Note: Docker-published ports bypass ufw; publish it as 127.0.0.1:port instead."
		}
		res = append(res, r)
	}
	return res
}

// ---------- checklist ----------

type Check struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Level  string `json:"level"` // ok, warn, bad
	Detail string `json:"detail"`
}

type Status struct {
	SSHPorts        []int     `json:"ssh_ports"`
	SocketActivated bool      `json:"socket_activated"`
	RootLogin       string    `json:"root_login"`
	PasswordAuth    string    `json:"password_auth"`
	MaxAuthTries    string    `json:"max_auth_tries"`
	LoginGrace      string    `json:"login_grace"`
	X11             string    `json:"x11"`
	Firewall        Firewall  `json:"firewall"`
	Fail2ban        Fail2ban  `json:"fail2ban"`
	Blocked         []Blocked `json:"blocked"`
	Congestion      string    `json:"congestion"`
	BBR             bool      `json:"bbr"`
	AutoUpdates     bool      `json:"auto_updates"`
	AptBased        bool      `json:"apt"`
	Keys            []Key     `json:"keys"`
	Users           []string  `json:"users"`
	Risks           []Risk    `json:"risks"`
	Checks          []Check   `json:"checks"`
	Score           int       `json:"score"`
	PanelPort       int       `json:"panel_port"`
	Time            time.Time `json:"time"`
}

func GetStatus(panelPort int) Status {
	m := SSHD()
	s := Status{SSHPorts: SSHPorts(), SocketActivated: SocketActivated(), RootLogin: get(m, "permitrootlogin", "?"),
		PasswordAuth: get(m, "passwordauthentication", "?"), MaxAuthTries: get(m, "maxauthtries", "6"),
		LoginGrace: get(m, "logingracetime", "120"), X11: get(m, "x11forwarding", "no"),
		Firewall: FirewallStatus(), Fail2ban: Fail2banStatus(), Blocked: BlockList(), Keys: Keys(), PanelPort: panelPort,
		AptBased: have("apt-get"), Time: time.Now()}
	s.Congestion, s.BBR = BBR()
	for _, u := range LoginUsers() {
		s.Users = append(s.Users, u.Name)
	}
	if s.AptBased {
		s.AutoUpdates = exists("/etc/apt/apt.conf.d/20auto-upgrades") && strings.Contains(read("/etc/apt/apt.conf.d/20auto-upgrades"), `Unattended-Upgrade "1"`)
	} else {
		s.AutoUpdates = out("systemctl", "is-enabled", "dnf-automatic.timer") == "enabled"
	}
	s.Risks = Risks(s.Firewall, panelPort, s.SSHPorts)
	add := func(id, title string, ok bool, warnOnly bool, detail string) {
		lv := "ok"
		if !ok {
			lv = "bad"
			if warnOnly {
				lv = "warn"
			}
		}
		s.Checks = append(s.Checks, Check{id, title, lv, detail})
	}
	only22 := len(s.SSHPorts) == 1 && s.SSHPorts[0] == 22
	add("ssh-port", "SSH on a non-default port", !only22, true, fmt.Sprintf("SSH listens on %v", s.SSHPorts))
	add("keys", "Login key installed", len(s.Keys) > 0, true, fmt.Sprintf("%d authorized key(s)", len(s.Keys)))
	add("password", "Password login disabled (keys only)", s.PasswordAuth == "no", true, "PasswordAuthentication "+s.PasswordAuth)
	add("root", "Root cannot log in with a password", s.RootLogin != "yes", false, "PermitRootLogin "+s.RootLogin)
	mat, _ := strconv.Atoi(s.MaxAuthTries)
	add("maxauth", "Few password tries per connection", mat > 0 && mat <= 4, true, "MaxAuthTries "+s.MaxAuthTries)
	add("fail2ban", "Brute-force protection (fail2ban)", s.Fail2ban.Active, false, map[bool]string{true: fmt.Sprintf("%d tries → %d min ban", s.Fail2ban.MaxRetry, s.Fail2ban.BanMin), false: "not running"}[s.Fail2ban.Active])
	add("firewall", "Firewall active", s.Firewall.Active, false, map[bool]string{true: s.Firewall.Tool + " is on", false: "no active firewall"}[s.Firewall.Active])
	bad := 0
	for _, r := range s.Risks {
		if r.Severity == "high" {
			bad++
		}
	}
	add("ports", "No risky service open to the internet", bad == 0, false, fmt.Sprintf("%d risky public port(s)", bad))
	add("updates", "Automatic security updates", s.AutoUpdates, true, map[bool]string{true: "enabled", false: "disabled"}[s.AutoUpdates])
	add("bbr", "TCP BBR (faster network)", s.BBR, true, "congestion control: "+s.Congestion)
	okN := 0
	for _, c := range s.Checks {
		if c.Level == "ok" {
			okN++
		}
	}
	s.Score = okN * 100 / len(s.Checks)
	return s
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }
func read(p string) string { b, _ := os.ReadFile(p); return string(b) }

// ---------- live SSH activity ----------

type Event struct {
	Time string `json:"time"`
	Kind string `json:"kind"` // accepted, failed, invalid, closed, banned, other
	User string `json:"user,omitempty"`
	IP   string `json:"ip,omitempty"`
	Port string `json:"port,omitempty"`
	How  string `json:"how,omitempty"`
	Raw  string `json:"raw"`
}

var (
	reAccepted = regexp.MustCompile(`Accepted (\S+) for (\S+) from (\S+) port (\d+)`)
	reFailed   = regexp.MustCompile(`Failed (\S+) for (?:invalid user )?(\S+) from (\S+) port (\d+)`)
	reInvalid  = regexp.MustCompile(`Invalid user (\S*) from (\S+)(?: port (\d+))?`)
	reClosed   = regexp.MustCompile(`(?:Disconnected from|Connection closed by|Received disconnect from)(?: (?:invalid |authenticating )?user (\S+))? (\S+) port (\d+)`)
	reTime     = regexp.MustCompile(`^(\S+T\S+|\w{3}\s+\d+ \d\d:\d\d:\d\d)`)
)

func ParseLine(ln string) Event {
	e := Event{Raw: ln, Kind: "other"}
	if m := reTime.FindStringSubmatch(ln); m != nil {
		e.Time = m[1]
	}
	switch {
	case reAccepted.MatchString(ln):
		m := reAccepted.FindStringSubmatch(ln)
		e.Kind, e.How, e.User, e.IP, e.Port = "accepted", m[1], m[2], m[3], m[4]
	case reFailed.MatchString(ln):
		m := reFailed.FindStringSubmatch(ln)
		e.Kind, e.How, e.User, e.IP, e.Port = "failed", m[1], m[2], m[3], m[4]
	case reInvalid.MatchString(ln):
		m := reInvalid.FindStringSubmatch(ln)
		e.Kind, e.User, e.IP, e.Port = "invalid", m[1], m[2], m[3]
	case reClosed.MatchString(ln):
		m := reClosed.FindStringSubmatch(ln)
		e.Kind, e.User, e.IP, e.Port = "closed", m[1], m[2], m[3]
	}
	return e
}

// LogCommand returns the command that follows sshd's log (journal first, files as fallback).
func LogCommand(follow bool, since string) *exec.Cmd {
	if have("journalctl") && out("journalctl", "-n", "1", "-q", "-t", "sshd", "-t", "sshd-session", "--no-pager") != "" {
		a := []string{"-o", "short-iso", "--no-pager", "-q", "-t", "sshd", "-t", "sshd-session"}
		if follow {
			a = append(a, "-f", "-n", "80")
		}
		if since != "" {
			a = append(a, "--since", since)
		}
		return exec.Command("journalctl", a...)
	}
	for _, f := range []string{"/var/log/auth.log", "/var/log/secure"} {
		if exists(f) {
			if follow {
				return exec.Command("tail", "-n", "80", "-F", f)
			}
			return exec.Command("tail", "-n", "20000", f)
		}
	}
	return exec.Command("true")
}

type Session struct {
	User  string `json:"user"`
	TTY   string `json:"tty"`
	Since string `json:"since"`
	From  string `json:"from"`
}

func Sessions() []Session {
	var ss []Session
	sc := bufio.NewScanner(strings.NewReader(out("who")))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		s := Session{User: f[0], TTY: f[1]}
		if len(f) >= 4 {
			s.Since = f[2] + " " + f[3]
		}
		if l := f[len(f)-1]; strings.HasPrefix(l, "(") {
			s.From = strings.Trim(l, "()")
		}
		ss = append(ss, s)
	}
	return ss
}

type Attacker struct {
	IP    string `json:"ip"`
	Count int    `json:"count"`
	Users string `json:"users"`
}

// Summary counts the last 24 hours of SSH log.
func Summary() (accepted, failed int, top []Attacker) {
	b, _ := LogCommand(false, "-24h").Output()
	cnt := map[string]int{}
	users := map[string]map[string]bool{}
	for _, ln := range strings.Split(string(b), "\n") {
		e := ParseLine(ln)
		switch e.Kind {
		case "accepted":
			accepted++
		case "failed", "invalid":
			if e.Kind == "invalid" || !strings.Contains(ln, "invalid user") {
				failed++
				cnt[e.IP]++
				if users[e.IP] == nil {
					users[e.IP] = map[string]bool{}
				}
				if len(users[e.IP]) < 6 {
					users[e.IP][e.User] = true
				}
			}
		}
	}
	for ip, c := range cnt {
		var us []string
		for u := range users[ip] {
			us = append(us, u)
		}
		sort.Strings(us)
		top = append(top, Attacker{ip, c, strings.Join(us, ", ")})
	}
	sort.Slice(top, func(i, j int) bool { return top[i].Count > top[j].Count })
	if len(top) > 15 {
		top = top[:15]
	}
	return
}

// ---------- per-port firewall view ----------

// FwPort is one port a program listens on from the internet, with its firewall state.
type FwPort struct {
	Port      int      `json:"port"`
	Proto     string   `json:"proto"` // tcp / udp
	Programs  []string `json:"programs"`
	Container string   `json:"container,omitempty"`
	Allowed   bool     `json:"allowed"`   // the firewall lets it in (always true when the firewall is off)
	Locked    bool     `json:"locked"`    // SSH / panel: always kept open
	Suggested bool     `json:"suggested"` // keep open by default when turning the firewall on
	Note      string   `json:"note,omitempty"`
}

var noisyUDP = map[int]bool{68: true, 546: true, 5353: true, 323: true}

// FirewallAllowsProto is FirewallAllows that also respects tcp/udp and port ranges.
func FirewallAllowsProto(fw Firewall, port int, proto string) bool {
	if !fw.Active {
		return true
	}
	if fw.Tool == "firewalld" {
		for _, l := range strings.Split(fw.Rules, "\n") {
			l = strings.TrimSpace(l)
			if strings.HasPrefix(l, "ports:") {
				for _, f := range strings.Fields(strings.TrimPrefix(l, "ports:")) {
					if inRange(f, port, proto) {
						return true
					}
				}
			}
			if strings.HasPrefix(l, "services:") {
				svc := " " + strings.TrimPrefix(l, "services:") + " "
				if (port == 22 && strings.Contains(svc, " ssh ")) || (port == 80 && strings.Contains(svc, " http ")) || (port == 443 && strings.Contains(svc, " https ")) {
					return proto == "tcp" || port == 443 && strings.Contains(svc, " http3 ")
				}
			}
		}
		return false
	}
	for _, l := range strings.Split(fw.Rules, "\n") {
		if !strings.Contains(l, "ALLOW") || strings.Contains(l, "(out)") {
			continue
		}
		if i := strings.Index(l, "]"); i >= 0 {
			l = l[i+1:]
		}
		f := strings.Fields(l)
		if len(f) > 0 && inRange(f[0], port, proto) {
			return true
		}
	}
	return false
}

// inRange matches "443", "443/tcp", "8000:9000/udp", "8000-9000/tcp".
func inRange(spec string, port int, proto string) bool {
	p := spec
	if i := strings.Index(spec, "/"); i >= 0 {
		p = spec[:i]
		if spec[i+1:] != proto {
			return false
		}
	}
	p = strings.ReplaceAll(p, "-", ":")
	for _, part := range strings.Split(p, ",") {
		lo, hi, ok := strings.Cut(part, ":")
		a, err := strconv.Atoi(lo)
		if err != nil {
			continue
		}
		b := a
		if ok {
			if b, err = strconv.Atoi(hi); err != nil {
				continue
			}
		}
		if port >= a && port <= b {
			return true
		}
	}
	return false
}

// ListenPorts lists every port programs listen on from the internet, merged by port+proto.
func ListenPorts(fw Firewall, panelPort int, sshPorts []int) []FwPort {
	ports, _ := scan.Ports()
	locked := map[int]bool{panelPort: true}
	for _, p := range sshPorts {
		locked[p] = true
	}
	idx := map[string]int{}
	var res []FwPort
	for _, p := range ports {
		if !p.Public {
			continue
		}
		proto := strings.TrimSuffix(p.Proto, "6")
		if proto == "udp" && noisyUDP[p.Port] {
			continue
		}
		k := proto + strconv.Itoa(p.Port)
		i, ok := idx[k]
		if !ok {
			fp := FwPort{Port: p.Port, Proto: proto, Locked: locked[p.Port] && proto == "tcp"}
			fp.Allowed = fp.Locked && !fw.Active || FirewallAllowsProto(fw, p.Port, proto)
			fp.Suggested = true
			if name, risky := riskyPorts[p.Port]; risky {
				fp.Suggested, fp.Note = false, name+": usually should not face the internet"
			}
			if fp.Locked {
				fp.Note = "SSH / panel, always open"
			}
			res = append(res, fp)
			i = len(res) - 1
			idx[k] = i
		}
		for _, pr := range p.Procs {
			if !contains(res[i].Programs, pr.Name) {
				res[i].Programs = append(res[i].Programs, pr.Name)
			}
			if pr.Container != "" {
				res[i].Container = pr.Container
			}
		}
	}
	for i := range res {
		if res[i].Container != "" || contains(res[i].Programs, "docker-proxy") {
			res[i].Note = strings.TrimPrefix(res[i].Note+"; ", "; ") + "Docker-published ports skip ufw rules"
		}
	}
	sort.Slice(res, func(a, b int) bool {
		if res[a].Port != res[b].Port {
			return res[a].Port < res[b].Port
		}
		return res[a].Proto < res[b].Proto
	})
	return res
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
