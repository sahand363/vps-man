package actions

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/sahand363/vps-man/internal/config"
	"github.com/sahand363/vps-man/internal/security"
)

const self = config.BinaryPath

var restartSSH = Step{"Test the SSH config and restart SSH (open sessions stay connected)",
	"sshd -t && (systemctl restart ssh 2>/dev/null || systemctl restart sshd)"}

func intIn(s string, lo, hi int) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < lo || n > hi {
		return 0, fmt.Errorf("value must be a number between %d and %d", lo, hi)
	}
	return n, nil
}

func joinInts(a []int) string {
	var s []string
	for _, x := range a {
		s = append(s, strconv.Itoa(x))
	}
	return strings.Join(s, " ")
}

func fwAllowSteps(port int, proto string) []Step {
	fw := security.FirewallStatus()
	if !fw.Active {
		return nil
	}
	p := strconv.Itoa(port)
	if fw.Tool == "ufw" {
		return []Step{{"Allow port " + p + "/" + proto + " in ufw", "ufw allow " + p + "/" + proto}}
	}
	return []Step{{"Allow port " + p + "/" + proto + " in firewalld", "firewall-cmd --permanent --add-port=" + p + "/" + proto + " && firewall-cmd --reload"}}
}

func installCmd(pkgs string) string {
	return "(command -v apt-get >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y " + pkgs + ") || (command -v dnf >/dev/null && dnf install -y " + pkgs + ") || yum install -y " + pkgs
}

func hasKey() bool { return len(security.Keys()) > 0 }

func planSecurity(r Request) ([]Step, error) {
	switch r.Op {
	case "ssh-port-add": // open a new SSH port while keeping the current one(s)
		n, err := intIn(r.Value, 1, 65535)
		if err != nil {
			return nil, err
		}
		cur := security.SSHPorts()
		for _, p := range cur {
			if p == n {
				return nil, errors.New("SSH already listens on that port")
			}
		}
		if c, _ := config.Load(); c != nil && c.Port == n {
			return nil, errors.New("that port is used by the VPS-Man panel")
		}
		steps := fwAllowSteps(n, "tcp")
		if security.SocketActivated() {
			steps = append(steps, Step{"Switch SSH from socket activation to the normal service (so the port setting is honored)",
				"systemctl disable --now ssh.socket && systemctl enable ssh.service"})
		}
		if out("command -v semanage") != "" && out("getenforce") == "Enforcing" {
			steps = append(steps, Step{"Allow the port in SELinux", fmt.Sprintf("semanage port -a -t ssh_port_t -p tcp %d || semanage port -m -t ssh_port_t -p tcp %d", n, n)})
		}
		steps = append(steps,
			Step{fmt.Sprintf("Listen on ports %s and %d (old port stays open until you confirm)", joinInts(cur), n),
				fmt.Sprintf("%s sshset Port %s %d", self, joinInts(cur), n)},
			restartSSH)
		return steps, nil
	case "ssh-port-only": // close every other SSH port
		n, err := intIn(r.Value, 1, 65535)
		if err != nil {
			return nil, err
		}
		cur := security.SSHPorts()
		found := false
		for _, p := range cur {
			found = found || p == n
		}
		if !found {
			return nil, errors.New("add the port first and log in with it before closing the others")
		}
		steps := []Step{{fmt.Sprintf("Keep SSH only on port %d", n), fmt.Sprintf("%s sshset Port %d", self, n)}, restartSSH}
		fw := security.FirewallStatus()
		for _, p := range cur {
			if p != n && fw.Active && fw.Tool == "ufw" {
				steps = append(steps, Step{fmt.Sprintf("Remove firewall rule for old port %d", p), fmt.Sprintf("ufw delete allow %d/tcp || true", p)})
			}
		}
		return steps, nil
	case "ssh-set":
		allowed := map[string][]string{
			"PermitRootLogin": {"yes", "prohibit-password", "no"}, "PasswordAuthentication": {"yes", "no"},
			"X11Forwarding": {"yes", "no"},
		}
		key, val := r.Target, strings.TrimSpace(r.Value)
		switch key {
		case "MaxAuthTries":
			if _, err := intIn(val, 1, 10); err != nil {
				return nil, err
			}
		case "LoginGraceTime":
			if _, err := intIn(val, 10, 600); err != nil {
				return nil, err
			}
		default:
			ok := false
			for _, v := range allowed[key] {
				ok = ok || v == val
			}
			if !ok {
				return nil, errors.New("unsupported setting")
			}
		}
		if key == "PasswordAuthentication" && val == "no" && !hasKey() {
			return nil, errors.New("no login key is installed yet: create a key and log in with it first, or you will be locked out")
		}
		if key == "PermitRootLogin" && val == "prohibit-password" && rootOnly() && !hasSudoUser() {
			return nil, errors.New("root has no login key: create one for root and log in with it first")
		}
		if key == "PermitRootLogin" && val == "no" && !hasSudoUser() {
			return nil, errors.New("no other user with sudo exists; root login can't be turned off without locking you out")
		}
		steps := []Step{{"Set " + key + " " + val, fmt.Sprintf("%s sshset %s %s", self, key, val)}}
		if key == "PasswordAuthentication" {
			steps = append(steps, Step{"Set KbdInteractiveAuthentication " + val, fmt.Sprintf("%s sshset KbdInteractiveAuthentication %s", self, val)})
		}
		return append(steps, restartSSH), nil
	case "key-remove":
		f := strings.SplitN(r.Target, ":", 2)
		if len(f) != 2 {
			return nil, errors.New("bad key id")
		}
		u, ok := security.FindUser(f[0])
		line, err := intIn(f[1], 1, 100000)
		if !ok || err != nil {
			return nil, errors.New("bad key id")
		}
		if len(security.Keys()) == 1 && strings.Join(security.SSHD()["passwordauthentication"], "") == "no" {
			return nil, errors.New("this is the last key and password login is off: removing it would lock you out")
		}
		return []Step{{fmt.Sprintf("Remove key #%d of %s", line, u.Name), fmt.Sprintf("sed -i '%dd' %s", line, q(u.Home+"/.ssh/authorized_keys"))}}, nil
	case "firewall-on":
		c, _ := config.Load()
		ports := security.SSHPorts()
		fw := security.FirewallStatus()
		var steps []Step
		tool := fw.Tool
		if tool == "" {
			tool = "ufw"
			if out("command -v apt-get") == "" {
				tool = "firewalld"
			}
			steps = append(steps, Step{"Install " + tool, installCmd(tool)})
		}
		var allow []int
		allow = append(allow, ports...)
		if c != nil {
			allow = append(allow, c.Port)
		}
		// extra ports the user chose to keep open: "443/tcp,51820/udp"
		var extra []string
		seen := map[string]bool{}
		for _, p := range allow {
			seen[fmt.Sprintf("%d/tcp", p)] = true
		}
		for _, f := range strings.Split(r.Value, ",") {
			f = strings.TrimSpace(f)
			if f == "" {
				continue
			}
			ps, proto, ok := strings.Cut(f, "/")
			n, err := intIn(ps, 1, 65535)
			if !ok || err != nil || (proto != "tcp" && proto != "udp") {
				return nil, fmt.Errorf("invalid port %q (use 443/tcp)", f)
			}
			k := fmt.Sprintf("%d/%s", n, proto)
			if !seen[k] {
				seen[k] = true
				extra = append(extra, k)
			}
		}
		if tool == "ufw" {
			for _, p := range allow {
				steps = append(steps, Step{fmt.Sprintf("Allow %d/tcp (SSH / panel) so you stay connected", p), fmt.Sprintf("ufw allow %d/tcp", p)})
			}
			for _, k := range extra {
				steps = append(steps, Step{"Keep " + k + " open", "ufw allow " + k})
			}
			steps = append(steps, Step{"Turn ufw on (deny incoming, allow outgoing)", "ufw default deny incoming && ufw default allow outgoing && ufw --force enable"})
		} else {
			steps = append(steps, Step{"Start firewalld", "systemctl enable --now firewalld"})
			for _, p := range allow {
				steps = append(steps, Step{fmt.Sprintf("Allow %d/tcp (SSH / panel)", p), fmt.Sprintf("firewall-cmd --permanent --add-port=%d/tcp", p)})
			}
			for _, k := range extra {
				steps = append(steps, Step{"Keep " + k + " open", "firewall-cmd --permanent --add-port=" + k})
			}
			steps = append(steps, Step{"Reload firewalld", "firewall-cmd --reload"})
		}
		return steps, nil
	case "firewall-off":
		if security.FirewallStatus().Tool == "ufw" {
			return []Step{{"Turn ufw off (all ports reachable)", "ufw disable"}}, nil
		}
		return []Step{{"Stop firewalld (all ports reachable)", "systemctl disable --now firewalld"}}, nil
	case "fw-allow", "fw-deny":
		n, err := intIn(r.Target, 1, 65535)
		if err != nil {
			return nil, err
		}
		proto := r.Value
		if proto != "tcp" && proto != "udp" {
			return nil, errors.New("protocol must be tcp or udp")
		}
		fw := security.FirewallStatus()
		if !fw.Active {
			return nil, errors.New("the firewall is off; turn it on first")
		}
		if r.Op == "fw-deny" {
			for _, p := range security.SSHPorts() {
				if p == n && proto == "tcp" {
					return nil, errors.New("that is your SSH port; blocking it would lock you out")
				}
			}
			if c, _ := config.Load(); c != nil && c.Port == n && proto == "tcp" {
				return nil, errors.New("that is the panel port")
			}
		}
		pp := fmt.Sprintf("%d/%s", n, proto)
		if fw.Tool == "ufw" {
			if r.Op == "fw-allow" {
				return []Step{{"Allow " + pp, "ufw delete deny " + pp + " >/dev/null 2>&1; ufw allow " + pp}}, nil
			}
			return []Step{{"Remove allow rule for " + pp, "ufw delete allow " + pp + " || true"}, {"Block " + pp, "ufw deny " + pp}}, nil
		}
		if r.Op == "fw-allow" {
			return []Step{{"Allow " + pp, "firewall-cmd --permanent --add-port=" + pp + " && firewall-cmd --reload"}}, nil
		}
		return []Step{{"Close " + pp, "firewall-cmd --permanent --remove-port=" + pp + " && firewall-cmd --reload"}}, nil
	case "fw-delete":
		n, err := intIn(r.Target, 1, 10000)
		if err != nil {
			return nil, err
		}
		if security.FirewallStatus().Tool != "ufw" {
			return nil, errors.New("rule numbers are a ufw feature")
		}
		return []Step{{fmt.Sprintf("Delete ufw rule #%d", n), fmt.Sprintf("ufw --force delete %d", n)}}, nil
	case "bbr-on":
		return []Step{
			{"Load the BBR module", "modprobe tcp_bbr 2>/dev/null; echo tcp_bbr > /etc/modules-load.d/vps-man-bbr.conf"},
			{"Enable fq + BBR (persists after reboot)", "printf 'net.core.default_qdisc=fq\\nnet.ipv4.tcp_congestion_control=bbr\\n' > " + security.BBRFile + " && sysctl -p " + security.BBRFile},
		}, nil
	case "bbr-off":
		return []Step{{"Disable BBR (back to cubic)", "rm -f " + security.BBRFile + " /etc/modules-load.d/vps-man-bbr.conf && sysctl -w net.ipv4.tcp_congestion_control=cubic net.core.default_qdisc=fq_codel"}}, nil
	case "f2b-on":
		p := strings.Split(r.Value, ":")
		if len(p) != 3 {
			return nil, errors.New("need tries:ban-minutes:window-minutes")
		}
		tries, e1 := intIn(p[0], 1, 50)
		ban, e2 := intIn(p[1], 1, 525600)
		find, e3 := intIn(p[2], 1, 1440)
		if e1 != nil || e2 != nil || e3 != nil {
			return nil, errors.New("invalid fail2ban values")
		}
		pk := "fail2ban"
		if out("command -v apt-get") != "" {
			pk += " python3-systemd"
		}
		var steps []Step
		if out("command -v fail2ban-client") == "" {
			steps = append(steps, Step{"Install fail2ban", installCmd(pk)})
		}
		jail := fmt.Sprintf("[sshd]\\nenabled = true\\nport = 0:65535\\nbackend = systemd\\nmaxretry = %d\\nfindtime = %dm\\nbantime = %dm\\n", tries, find, ban)
		if out("command -v journalctl") == "" {
			jail = strings.Replace(jail, "backend = systemd", "backend = auto", 1)
		}
		steps = append(steps,
			Step{fmt.Sprintf("Ban an IP for %d min after %d failed logins within %d min (all ports)", ban, tries, find),
				"mkdir -p /etc/fail2ban/jail.d && printf '" + jail + "' > " + security.JailFile},
			Step{"Start fail2ban", "systemctl enable fail2ban && systemctl restart fail2ban"})
		return steps, nil
	case "f2b-off":
		return []Step{{"Stop fail2ban", "systemctl disable --now fail2ban"}}, nil
	case "ban", "unban":
		ip := net.ParseIP(r.Target)
		if ip == nil {
			return nil, errors.New("invalid IP")
		}
		a := ip.String()
		if ip.IsLoopback() || ip.IsUnspecified() {
			return nil, errors.New("refusing to ban a local address")
		}
		f2b := out("command -v fail2ban-client") != "" && out("systemctl is-active fail2ban") == "active"
		fw := security.FirewallStatus()
		note := strings.Map(func(c rune) rune {
			if c < 32 || strings.ContainsRune("'\"`$\\", c) {
				return -1
			}
			return c
		}, r.Value)
		if len(note) > 80 {
			note = note[:80]
		}
		if r.Op == "ban" {
			if r.Client == a || security.MyIPs()[a] {
				return nil, errors.New("that is your own IP; banning it would lock you out")
			}
			var st []Step
			method := ""
			switch {
			case fw.Active && fw.Tool == "ufw":
				method = "ufw"
				st = append(st, Step{"Block every connection from " + a + " (firewall, permanent)", "ufw prepend deny from " + a})
			case fw.Active && fw.Tool == "firewalld":
				method = "firewalld"
				fam := "ipv4"
				if ip.To4() == nil {
					fam = "ipv6"
				}
				st = append(st, Step{"Block every connection from " + a + " (firewall, permanent)",
					fmt.Sprintf("firewall-cmd --permanent --add-rich-rule='rule family=%s source address=%s drop' && firewall-cmd --reload", fam, a)})
			case f2b:
				method = "fail2ban"
				st = append(st, Step{"Ban " + a + " with fail2ban (turn on the firewall for a permanent block)", "fail2ban-client set sshd banip " + a})
			default:
				return nil, errors.New("turn on the firewall (or fail2ban) first")
			}
			if f2b && method != "fail2ban" {
				st = append(st, Step{"Also drop it from fail2ban's list (the firewall rule replaces it)", "fail2ban-client unban " + a + " >/dev/null 2>&1 || true"})
			}
			st = append(st, Step{"Add " + a + " to VPS-Man's banned list (undo anytime with Unban)", fmt.Sprintf("%s blocklist add %s %s %s", self, a, method, q(note))})
			return st, nil
		}
		var st []Step
		switch security.BlockedMethod(a) {
		case "ufw":
			st = append(st, Step{"Remove the firewall block for " + a, "ufw delete deny from " + a})
		case "firewalld":
			st = append(st, Step{"Remove the firewall block for " + a,
				fmt.Sprintf("firewall-cmd --permanent --remove-rich-rule='rule family=ipv4 source address=%[1]s drop' 2>/dev/null; firewall-cmd --permanent --remove-rich-rule='rule family=ipv6 source address=%[1]s drop' 2>/dev/null; firewall-cmd --reload", a)})
		}
		if f2b {
			st = append(st, Step{"Unban " + a + " in fail2ban (every jail)", "fail2ban-client unban " + a + " || true"})
		}
		st = append(st, Step{"Remove " + a + " from the banned list", self + " blocklist rm " + a})
		return st, nil
	case "auto-updates-on":
		if out("command -v apt-get") != "" {
			return []Step{{"Install unattended-upgrades", installCmd("unattended-upgrades")},
				{"Turn on daily security updates", `printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' > /etc/apt/apt.conf.d/20auto-upgrades`}}, nil
		}
		return []Step{{"Install dnf-automatic", installCmd("dnf-automatic")},
			{"Apply security updates automatically", "sed -i 's/^apply_updates.*/apply_updates = yes/; s/^upgrade_type.*/upgrade_type = security/' /etc/dnf/automatic.conf && systemctl enable --now dnf-automatic.timer"}}, nil
	case "session-kill":
		n, err := intIn(r.Target, 0, 9999)
		if err != nil {
			return nil, err
		}
		return []Step{{fmt.Sprintf("Disconnect the SSH session on pts/%d", n), fmt.Sprintf("pkill -KILL -t pts/%d", n)}}, nil
	}
	return nil, errors.New("unknown security action")
}

func rootOnly() bool {
	for _, k := range security.Keys() {
		if k.User == "root" {
			return false
		}
	}
	return true
}

func hasSudoUser() bool {
	for _, u := range security.LoginUsers() {
		if u.Name == "root" {
			continue
		}
		g := out("id -nG " + q(u.Name))
		if strings.Contains(" "+g+" ", " sudo ") || strings.Contains(" "+g+" ", " wheel ") {
			return true
		}
	}
	return false
}
