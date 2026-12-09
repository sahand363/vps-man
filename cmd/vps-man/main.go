package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/sahand363/vps-man/internal/auth"
	"github.com/sahand363/vps-man/internal/config"
	"github.com/sahand363/vps-man/internal/menu"
	"github.com/sahand363/vps-man/internal/security"
	"github.com/sahand363/vps-man/internal/sysinfo"
	"github.com/sahand363/vps-man/internal/version"
	"github.com/sahand363/vps-man/internal/web"
)

func main() {
	cmd := ""
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "", "menu":
		menu.Run()
	case "serve":
		c, err := config.Load()
		if err != nil {
			log.Fatal("load config: ", err)
		}
		log.Fatal(web.Run(c))
	case "init":
		initCmd(os.Args[2:])
	case "url":
		c, err := config.Load()
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(menu.PanelURL(c))
	case "update":
		if err := menu.Update(); err != nil {
			log.Fatal(err)
		}
	case "uninstall":
		menu.Uninstall()
	case "sshset": // internal helper used by security actions: vps-man sshset Key value...
		allowed := map[string]bool{"Port": true, "PermitRootLogin": true, "PasswordAuthentication": true,
			"KbdInteractiveAuthentication": true, "MaxAuthTries": true, "LoginGraceTime": true, "X11Forwarding": true}
		if len(os.Args) < 4 || !allowed[os.Args[2]] {
			log.Fatal("usage: vps-man sshset <Key> <value>...")
		}
		if err := security.SetSSH(os.Args[2], os.Args[3:]...); err != nil {
			log.Fatal(err)
		}
	case "blocklist": // internal helper: vps-man blocklist add <ip> <method> [note] | rm <ip>
		var err error
		switch {
		case len(os.Args) >= 5 && os.Args[2] == "add":
			err = security.BlockListAdd(os.Args[3], os.Args[4], strings.Join(os.Args[5:], " "))
		case len(os.Args) == 4 && os.Args[2] == "rm":
			err = security.BlockListRemove(os.Args[3])
		default:
			log.Fatal("usage: vps-man blocklist add <ip> <method> [note] | rm <ip>")
		}
		if err != nil {
			log.Fatal(err)
		}
	case "setcert": // internal helper: vps-man setcert <cert> <key> <domain|->
		if len(os.Args) != 5 {
			log.Fatal("usage: vps-man setcert <cert.pem> <key.pem> <domain|->")
		}
		if _, err := tls.LoadX509KeyPair(os.Args[2], os.Args[3]); err != nil {
			log.Fatal("certificate/key do not load: ", err)
		}
		c, err := config.Load()
		if err != nil {
			log.Fatal(err)
		}
		c.CertFile, c.KeyFile, c.Domain = os.Args[2], os.Args[3], strings.TrimPrefix(os.Args[4], "-")
		if err := c.Save(); err != nil {
			log.Fatal(err)
		}
	case "version", "-v", "--version":
		fmt.Println("vps-man", version.Version)
	default:
		fmt.Println(`usage: vps-man [menu|serve|init|url|update|uninstall|version]`)
		os.Exit(2)
	}
}

// init writes the first config. The password is read from VPSMAN_PASS so it never shows in `ps`.
func initCmd(args []string) {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	user := fs.String("user", "admin", "panel username")
	port := fs.Int("port", 0, "panel port (0 = random)")
	domain := fs.String("domain", "", "domain for the panel URL (optional)")
	fs.Parse(args)
	pass := os.Getenv("VPSMAN_PASS")
	if len(pass) < 8 {
		log.Fatal("set VPSMAN_PASS (min 8 characters)")
	}
	h, err := auth.HashPassword(pass)
	if err != nil {
		log.Fatal(err)
	}
	c := &config.Config{Username: strings.TrimSpace(*user), PassHash: h, Port: *port, BasePath: config.RandomString(12),
		Listen: "0.0.0.0", Domain: *domain,
		CertFile: filepath.Join(config.Dir, "cert.pem"), KeyFile: filepath.Join(config.Dir, "key.pem")}
	if c.Port == 0 {
		c.Port = config.RandomPort()
	}
	if err := os.MkdirAll(config.Dir, 0o700); err != nil {
		log.Fatal(err)
	}
	host := *domain
	if host == "" {
		host = sysinfo.PublicIP()
	}
	if err := web.SelfSigned(c.CertFile, c.KeyFile, host); err != nil {
		log.Fatal("cert: ", err)
	}
	if err := c.Save(); err != nil {
		log.Fatal(err)
	}
	fmt.Println("config written to", config.File)
}
