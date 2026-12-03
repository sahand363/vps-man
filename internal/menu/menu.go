package menu

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/sahand363/vps-man/internal/auth"
	"github.com/sahand363/vps-man/internal/config"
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

func askSecret(prompt string) string {
	exec.Command("stty", "-echo").Run()
	defer func() { exec.Command("stty", "echo").Run(); fmt.Println() }()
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
			c.Port = p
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
	var url string
	for _, a := range rel.Assets {
		if a.Name == want {
			url = a.URL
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
	if _, err := io.Copy(f, r2.Body); err != nil {
		f.Close()
		return err
	}
	f.Close()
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
