package menu

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sahand363/vps-man/internal/actions"
	"github.com/sahand363/vps-man/internal/auth"
	"github.com/sahand363/vps-man/internal/config"
	"github.com/sahand363/vps-man/internal/netmon"
	"github.com/sahand363/vps-man/internal/security"
	"github.com/sahand363/vps-man/internal/ssl"
	"github.com/sahand363/vps-man/internal/sysinfo"
	"github.com/sahand363/vps-man/internal/version"
)

const (
	reset  = "\033[0m"
	bold   = "\033[1m"
	dim    = "\033[2m"
	purple = "\033[38;5;141m"
	cyan   = "\033[38;5;87m"
	green  = "\033[38;5;84m"
	red    = "\033[38;5;204m"
	yellow = "\033[38;5;221m"
)

var in = bufio.NewReader(os.Stdin)

func ask(prompt string) string {
	fmt.Print(cyan + "› " + reset + prompt)
	s, _ := in.ReadString('\n')
	return strings.TrimSpace(s)
}

func stty(arg string) {
	c := exec.Command("stty", arg)
	c.Stdin = os.Stdin // stty acts on its stdin; without this the password was echoed
	c.Run()
}

func askSecret(prompt string) string {
	stty("-echo")
	defer func() { stty("echo"); fmt.Println() }()
	return ask(prompt)
}

func sh(cmd string) error {
	c := exec.Command("sh", "-c", cmd)
	c.Stdout, c.Stderr, c.Stdin = os.Stdout, os.Stderr, os.Stdin
	return c.Run()
}

func PanelURL(c *config.Config) string {
	host := c.Domain
	if host == "" {
		host = sysinfo.PublicIP()
	}
	return fmt.Sprintf("https://%s:%d/%s/", host, c.Port, strings.Trim(c.BasePath, "/"))
}

func serviceState() string {
	out, _ := exec.Command("systemctl", "is-active", config.UnitName).Output()
	s := strings.TrimSpace(string(out))
	if s == "active" {
		return green + "● running" + reset
	}
	return red + "● " + s + reset
}

func header(c *config.Config, url string) {
	fmt.Print("\033[H\033[2J")
	line := purple + strings.Repeat("━", 52) + reset
	fmt.Println(line)
	fmt.Printf("  %s%sVPS-Man%s  %s%s%s   %s\n", bold, purple, reset, dim, version.Version, reset, serviceState())
	fmt.Println(line)
	fmt.Printf("  %sPanel%s     %s%s%s\n", dim, reset, cyan, url, reset)
	fmt.Printf("  %sUsername%s  %s\n", dim, reset, c.Username)
	fmt.Println(line)
}

func Run() {
	if os.Geteuid() != 0 {
		fmt.Println(red + "Run as root: sudo vps-man" + reset)
		os.Exit(1)
	}
	c, err := config.Load()
	if err != nil {
		fmt.Println(red+"Not configured yet. Run: vps-man init"+reset, err)
		os.Exit(1)
	}
	url := PanelURL(c)
	for {
		header(c, url)
		items := []string{
			"Show panel address",
			"Change username / password",
			"Change panel port",
			"Regenerate secret panel path",
			"Restart panel",
			"View panel logs",
			"Update VPS-Man",
			"Security status",
			"Change SSH port",
			"Firewall on / off",
			"Brute-force protection (fail2ban)",
			"BBR on / off",
			"Live SSH log",
			"SSL certificates",
			"Live network speed (per program)",
			"Uninstall VPS-Man",
		}
		for i, it := range items {
			col := reset
			if i == len(items)-1 {
				col = red
			}
			fmt.Printf("  %s%d)%s %s%s%s\n", yellow, i+1, reset, col, it, reset)
		}
		fmt.Printf("  %s0)%s Exit\n\n", yellow, reset)
		switch ask("Choose: ") {
		case "1":
			fmt.Printf("\n  %s%s%s\n  %s(self-signed certificate: your browser will warn once, accept it)%s\n", cyan, url, reset, dim, reset)
		case "2":
			changeCreds(c)
		case "3":
			p, err := strconv.Atoi(ask("New port (1024-65535): "))
			if err != nil || p < 1024 || p > 65535 {
				fmt.Println(red + "Invalid port" + reset)
				break
			}
			old := c.Port
			c.Port = p
			if fw := security.FirewallStatus(); fw.Active {
				if fw.Tool == "ufw" {
					sh(fmt.Sprintf("ufw allow %d/tcp", p))
				} else {
					sh(fmt.Sprintf("firewall-cmd --permanent --add-port=%d/tcp && firewall-cmd --reload", p))
				}
				fmt.Printf("%sOpened %d/tcp in %s (old port %d left as is)%s\n", green, p, fw.Tool, old, reset)
			}
			saveRestart(c)
			url = PanelURL(c)
		case "4":
			c.BasePath = config.RandomString(12)
			saveRestart(c)
			url = PanelURL(c)
		case "5":
			sh("systemctl restart " + config.UnitName)
			fmt.Println(green + "Restarted" + reset)
		case "6":
			sh("journalctl -u " + config.UnitName + " -n 60 --no-pager")
		case "7":
			if err := Update(); err != nil {
				fmt.Println(red+"Update failed: "+reset, err)
			}
		case "8":
			securityStatus(c)
		case "9":
			changeSSHPort()
		case "10":
			if security.FirewallStatus().Active {
				runPlan(actions.Request{Kind: "security", Op: "firewall-off", Target: "fw"})
			} else {
				runPlan(actions.Request{Kind: "security", Op: "firewall-on", Target: "fw", Value: choosePorts()})
			}
		case "11":
			f := security.Fail2banStatus()
			if f.Active && strings.ToLower(ask("fail2ban is on. Turn it off? [y/N]: ")) == "y" {
				runPlan(actions.Request{Kind: "security", Op: "f2b-off", Target: "f2b"})
				break
			}
			tries := askDef("Failed logins before ban", strconv.Itoa(f.MaxRetry))
			ban := askDef("Ban time in minutes", strconv.Itoa(f.BanMin))
			find := askDef("Counting window in minutes", strconv.Itoa(f.FindMin))
			runPlan(actions.Request{Kind: "security", Op: "f2b-on", Target: "f2b", Value: tries + ":" + ban + ":" + find})
		case "12":
			if _, on := security.BBR(); on {
				runPlan(actions.Request{Kind: "security", Op: "bbr-off", Target: "bbr"})
			} else {
				runPlan(actions.Request{Kind: "security", Op: "bbr-on", Target: "bbr"})
			}
		case "13":
			fmt.Println(dim + "Following the SSH log. Press Ctrl+C to go back." + reset)
			liveLog()
		case "14":
			sslMenu()
		case "15":
			liveNet()
		case "16":
			if strings.ToLower(ask("Type 'uninstall' to remove VPS-Man completely: ")) == "uninstall" {
				Uninstall()
				return
			}
		case "0", "q", "exit":
			return
		default:
			continue
		}
		ask(dim + "Press Enter to continue…" + reset)
	}
}

func changeCreds(c *config.Config) {
	u := ask(fmt.Sprintf("New username [%s]: ", c.Username))
	if u != "" {
		c.Username = u
	}
	p := askSecret("New password (empty = keep): ")
	if p != "" {
		if len(p) < 8 {
			fmt.Println(red + "Password must be at least 8 characters" + reset)
			return
		}
		if askSecret("Repeat password: ") != p {
			fmt.Println(red + "Passwords do not match" + reset)
			return
		}
		h, err := auth.HashPassword(p)
		if err != nil {
			fmt.Println(red+"Error:"+reset, err)
			return
		}
		c.PassHash = h
	}
	saveRestart(c)
}

func saveRestart(c *config.Config) {
	if err := c.Save(); err != nil {
		fmt.Println(red+"Save failed:"+reset, err)
		return
	}
	sh("systemctl restart " + config.UnitName)
	fmt.Println(green + "Saved and panel restarted" + reset)
}

// Update downloads the latest release binary from GitHub and replaces the running one.
func Update() error {
	fmt.Println("Checking latest release of " + version.Repo + " …")
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Get("https://api.github.com/repos/" + version.Repo + "/releases/latest")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var rel struct {
		Tag    string `json:"tag_name"`
		Assets []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return err
	}
	if rel.Tag == "" {
		return fmt.Errorf("no release found")
	}
	if rel.Tag == version.Version {
		fmt.Println(green + "Already on the latest version " + rel.Tag + reset)
		return nil
	}
	want := "vps-man-linux-" + runtime.GOARCH
	var url, sumsURL string
	for _, a := range rel.Assets {
		if a.Name == want {
			url = a.URL
		}
		if a.Name == "SHA256SUMS" {
			sumsURL = a.URL
		}
	}
	if url == "" {
		return fmt.Errorf("release %s has no asset %s", rel.Tag, want)
	}
	fmt.Printf("Downloading %s → %s\n", version.Version, rel.Tag)
	r2, err := client.Get(url)
	if err != nil {
		return err
	}
	defer r2.Body.Close()
	if r2.StatusCode != 200 {
		return fmt.Errorf("download: %s", r2.Status)
	}
	tmp := config.BinaryPath + ".new"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	hs := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, hs), r2.Body); err != nil {
		f.Close()
		return err
	}
	f.Close()
	if sumsURL != "" {
		r3, err := client.Get(sumsURL)
		if err != nil {
			os.Remove(tmp)
			return err
		}
		sums, _ := io.ReadAll(io.LimitReader(r3.Body, 1<<16))
		r3.Body.Close()
		got, okSum := hex.EncodeToString(hs.Sum(nil)), false
		for _, ln := range strings.Split(string(sums), "\n") {
			fl := strings.Fields(ln)
			if len(fl) == 2 && strings.TrimPrefix(fl[1], "*") == want {
				okSum = fl[0] == got
			}
		}
		if !okSum {
			os.Remove(tmp)
			return fmt.Errorf("checksum mismatch: download was corrupted or tampered with")
		}
		fmt.Println(green + "✓ Checksum verified" + reset)
	}
	if out, err := exec.Command(tmp, "version").Output(); err != nil || !strings.Contains(string(out), "vps-man") {
		os.Remove(tmp)
		return fmt.Errorf("downloaded binary does not run")
	}
	if err := os.Rename(tmp, config.BinaryPath); err != nil {
		return err
	}
	sh("systemctl restart " + config.UnitName)
	fmt.Println(green + "Updated to " + rel.Tag + ". Reopen the menu with: vps-man" + reset)
	os.Exit(0)
	return nil
}

func Uninstall() {
	sh("systemctl disable --now " + config.UnitName + " 2>/dev/null")
	os.Remove(config.UnitPath)
	sh("systemctl daemon-reload")
	if strings.ToLower(ask("Also delete backups in "+config.BackupDir+"? [y/N]: ")) == "y" {
		os.RemoveAll(config.BackupDir)
	}
	os.RemoveAll(config.Dir)
	os.Remove(config.BinaryPath)
	fmt.Println(green + "VPS-Man has been removed." + reset)
}

func askDef(prompt, def string) string {
	v := ask(prompt + " [" + def + "]: ")
	if v == "" {
		return def
	}
	return v
}

// runPlan shows the exact commands, asks for confirmation, then runs them.
func runPlan(req actions.Request) bool {
	steps, err := actions.Plan(req)
	if err != nil {
		fmt.Println(red+"✗ "+reset, err)
		return false
	}
	fmt.Println()
	for i, s := range steps {
		fmt.Printf("  %s%d.%s %s\n     %s$ %s%s\n", yellow, i+1, reset, s.Desc, dim, s.Cmd, reset)
	}
	if strings.ToLower(ask("Run these steps? [y/N]: ")) != "y" {
		return false
	}
	ok := true
	for _, r := range actions.Execute(steps) {
		if r.OK {
			fmt.Println(green + "  ✓ " + reset + r.Step.Desc)
		} else {
			ok = false
			fmt.Println(red + "  ✗ " + reset + r.Step.Desc + "\n" + r.Output)
		}
	}
	return ok
}

func securityStatus(c *config.Config) {
	s := security.GetStatus(c.Port)
	fmt.Printf("\n  %sSecurity score: %d%%%s\n\n", bold, s.Score, reset)
	for _, ch := range s.Checks {
		ic := map[string]string{"ok": green + "✓", "warn": yellow + "!", "bad": red + "✗"}[ch.Level]
		fmt.Printf("  %s%s %-40s %s%s%s\n", ic, reset, ch.Title, dim, ch.Detail, reset)
	}
	for _, r := range s.Risks {
		if r.Severity == "high" {
			fmt.Printf("  %s⚠ %d/%s %s (%s) is open to the internet%s\n", red, r.Port, r.Proto, r.Service, r.Program, reset)
		}
	}
	fmt.Println(dim + "\n  Fix everything from the panel's Security tab." + reset)
}

func changeSSHPort() {
	cur := security.SSHPorts()
	fmt.Printf("  SSH now listens on: %s%v%s\n", cyan, cur, reset)
	if len(cur) > 1 {
		keep := ask("Several ports are open. Port to KEEP (others close), or Enter to add a new one: ")
		if keep != "" {
			runPlan(actions.Request{Kind: "security", Op: "ssh-port-only", Target: "ssh", Value: keep})
			return
		}
	}
	p := ask("New SSH port (1024-65535 recommended): ")
	if p == "" {
		return
	}
	if runPlan(actions.Request{Kind: "security", Op: "ssh-port-add", Target: "ssh", Value: p}) {
		fmt.Printf("\n  %sNow open a NEW terminal and log in with port %s.%s\n  When it works, come back here (option 9) and keep only port %s.\n", yellow, p, reset, p)
	}
}

func liveLog() {
	cmd := security.LogCommand(true, "")
	pipe, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		fmt.Println(red + "Cannot read the SSH log" + reset)
		return
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)
	go func() { <-sig; cmd.Process.Kill() }()
	sc := bufio.NewScanner(pipe)
	for sc.Scan() {
		e := security.ParseLine(sc.Text())
		col := dim
		switch e.Kind {
		case "accepted":
			col = green
		case "failed", "invalid":
			col = red
		}
		if e.Kind == "other" || e.Kind == "closed" {
			fmt.Println(dim + sc.Text() + reset)
			continue
		}
		fmt.Printf("%s%-9s%s %s  user=%s  ip=%s %s\n", col, e.Kind, reset, e.Time, e.User, e.IP, e.How)
	}
	cmd.Wait()
}

func sslMenu() {
	st := ssl.GetStatus()
	fmt.Println()
	if len(st.Certs) == 0 {
		fmt.Println(dim + "  No certificates found." + reset)
	}
	for _, c := range st.Certs {
		col := green
		if c.DaysLeft < 7 {
			col = red
		} else if c.DaysLeft < 21 {
			col = yellow
		}
		kind := c.Source
		if c.SelfSigned {
			kind += ", self-signed"
		}
		fmt.Printf("  %s%4d days%s  %-30s %s(%s) %s%s\n", col, c.DaysLeft, reset, strings.Join(c.Domains, ","), dim, kind, strings.Join(c.UsedBy, ", "), reset)
	}
	auto := red + "off" + reset
	if st.AutoRenew {
		auto = green + "on (" + st.RenewHow + ")" + reset
	}
	fmt.Printf("\n  Auto-renew: %s   Panel domain: %s\n\n", auto, map[bool]string{true: st.PanelDomain, false: "none (self-signed)"}[st.PanelDomain != ""])
	fmt.Println("  1) Get a Let's Encrypt certificate for the panel (needs a domain pointing here)")
	fmt.Println("  2) Renew all due certificates")
	fmt.Println("  3) Turn on auto-renew")
	fmt.Println("  4) Back to self-signed panel certificate")
	fmt.Println(dim + "  Certificates for websites: panel → SSL tab." + reset)
	switch ask("Choose (Enter = back): ") {
	case "1":
		d := strings.ToLower(ask("Domain (e.g. panel.example.com): "))
		if d == "" {
			return
		}
		for _, r := range ssl.DNSCheck([]string{d}) {
			if !r.OK && !r.Proxied {
				fmt.Printf("  %s! %s points to %v, this server is %s%s\n", yellow, d, r.IPs, r.ServerIP, reset)
			}
		}
		e := ask("Email for expiry notices (optional): ")
		runPlan(actions.Request{Kind: "ssl", Op: "panel", Target: "-", Domains: []string{d}, Email: e})
	case "2":
		runPlan(actions.Request{Kind: "ssl", Op: "renew-all", Target: "-"})
	case "3":
		runPlan(actions.Request{Kind: "ssl", Op: "auto-renew-on", Target: "-"})
	case "4":
		runPlan(actions.Request{Kind: "ssl", Op: "panel-self", Target: "-"})
	}
}

// choosePorts asks which listening ports stay open when the firewall turns on.
func choosePorts() string {
	c, _ := config.Load()
	pp := 0
	if c != nil {
		pp = c.Port
	}
	ps := security.ListenPorts(security.FirewallStatus(), pp, security.SSHPorts())
	var list []security.FwPort
	fmt.Println("\n  Programs listening on the internet (SSH and panel always stay open):")
	for _, p := range ps {
		if p.Locked {
			continue
		}
		list = append(list, p)
		mark := green + "[x]" + reset
		if !p.Suggested {
			mark = "[ ]"
		}
		fmt.Printf("  %s %2d) %5d/%s  %s %s%s%s\n", mark, len(list), p.Port, p.Proto, strings.Join(p.Programs, ","), dim, p.Note, reset)
	}
	if len(list) == 0 {
		return ""
	}
	a := strings.ToLower(ask("Enter = keep the [x] ones open, 'all', 'none', or numbers to keep open (e.g. 1 3): "))
	var keep []string
	for i, p := range list {
		on := p.Suggested
		switch a {
		case "":
		case "all":
			on = true
		case "none":
			on = false
		default:
			on = false
			for _, f := range strings.Fields(strings.ReplaceAll(a, ",", " ")) {
				if f == strconv.Itoa(i+1) {
					on = true
				}
			}
		}
		if on {
			keep = append(keep, fmt.Sprintf("%d/%s", p.Port, p.Proto))
		}
	}
	return strings.Join(keep, ",")
}

func fmtRate(bps float64) string {
	b := bps * 8
	switch {
	case b >= 1e9:
		return fmt.Sprintf("%.2f Gbit/s", b/1e9)
	case b >= 1e6:
		return fmt.Sprintf("%.2f Mbit/s", b/1e6)
	case b >= 1e3:
		return fmt.Sprintf("%.1f kbit/s", b/1e3)
	}
	return fmt.Sprintf("%.0f bit/s", b)
}

func fmtBytes(n uint64) string {
	f, u := float64(n), []string{"B", "KB", "MB", "GB", "TB"}
	i := 0
	for f >= 1024 && i < len(u)-1 {
		f /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%d B", n)
	}
	return fmt.Sprintf("%.1f %s", f, u[i])
}

// liveNet shows the server's speed and every program's share, refreshed each second.
func liveNet() {
	fmt.Println("  Sort programs by: 1) speed now  2) total downloaded  3) total uploaded")
	by := ask("Choose [1]: ")
	ch, done := netmon.M.Subscribe()
	defer done()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)
	fmt.Println(dim + "  Measuring… (Ctrl+C to go back)" + reset)
	now := time.Now()
	rep := netmon.U.Report()
	td, tu := rep.Sum(rep.Today)
	md, mu := rep.Sum(now.Format("2006-01") + "-01")
	usage := fmt.Sprintf("  %sUsage  today ↓ %s ↑ %s · this month ↓ %s ↑ %s%s\n", dim, fmtBytes(td), fmtBytes(tu), fmtBytes(md), fmtBytes(mu), reset)
	if len(rep.Days) == 0 {
		usage = dim + "  Usage history starts once the panel service runs this version.\n" + reset
	}
	for {
		select {
		case <-sig:
			fmt.Println()
			return
		case b := <-ch:
			var s netmon.Snapshot
			if json.Unmarshal(b, &s) != nil {
				continue
			}
			var ifc netmon.IfaceRate
			for _, i := range s.Ifaces {
				if i.Name == s.Default || ifc.Name == "" {
					ifc = i
				}
				if i.Name == s.Default {
					break
				}
			}
			apps := s.Apps
			switch by {
			case "2":
				sort.SliceStable(apps, func(i, j int) bool { return apps[i].DownTotal > apps[j].DownTotal })
			case "3":
				sort.SliceStable(apps, func(i, j int) bool { return apps[i].UpTotal > apps[j].UpTotal })
			}
			fmt.Print("\033[H\033[2J")
			fmt.Printf("  %s%sLive network speed%s  %s%s · %ds · Ctrl+C to go back%s\n\n", bold, purple, reset, dim, ifc.Name, int(s.Elapsed), reset)
			fmt.Printf("  %s↓ %-16s%s  %s↑ %-16s%s\n", green, fmtRate(ifc.Down), reset, red, fmtRate(ifc.Up), reset)
			fmt.Printf("  %stotal ↓ %-10s total ↑ %s%s\n", dim, fmtBytes(ifc.DownTotal), fmtBytes(ifc.UpTotal), reset)
			fmt.Println(usage)
			if s.Error != "" {
				fmt.Println(yellow + "  " + s.Error + reset)
			}
			fmt.Printf("  %s%-24s %14s %14s %10s %10s %5s%s\n", dim, "PROGRAM", "↓ NOW", "↑ NOW", "↓ TOTAL", "↑ TOTAL", "CONN", reset)
			for i, a := range apps {
				if i >= 20 {
					fmt.Printf("  %s… %d more%s\n", dim, len(apps)-20, reset)
					break
				}
				name := a.Name
				if a.Container != "" {
					name += " [" + a.Container + "]"
				}
				if len(name) > 24 {
					name = name[:23] + "…"
				}
				fmt.Printf("  %-24s %s%14s%s %s%14s%s %10s %10s %5d\n", name, green, fmtRate(a.Down), reset, red, fmtRate(a.Up), reset,
					fmtBytes(a.DownTotal), fmtBytes(a.UpTotal), a.Conns)
			}
		}
	}
}
