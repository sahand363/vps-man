// Package ssl lists TLS certificates on the server (Let's Encrypt, files used by
// web server sites, the panel's own) with their expiry, and checks domain DNS.
package ssl

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/sahand363/vps-man/internal/config"
	"github.com/sahand363/vps-man/internal/scan"
	"github.com/sahand363/vps-man/internal/sysinfo"
)

const LiveDir = "/etc/letsencrypt/live"

var reDomain = regexp.MustCompile(`^(\*\.)?([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$`)

func ValidDomain(d string) bool { return len(d) <= 253 && reDomain.MatchString(d) }

type Cert struct {
	Name       string    `json:"name"`   // certbot cert name, or file name
	Source     string    `json:"source"` // letsencrypt, file, panel
	File       string    `json:"file"`
	Domains    []string  `json:"domains"`
	Issuer     string    `json:"issuer"`
	NotAfter   time.Time `json:"not_after"`
	DaysLeft   int       `json:"days_left"`
	SelfSigned bool      `json:"self_signed"`
	UsedBy     []string  `json:"used_by"` // site domains / "VPS-Man panel"
	Error      string    `json:"error,omitempty"`
}

type SiteSSL struct {
	Server     string   `json:"server"`
	ConfigFile string   `json:"config_file"`
	Root       string   `json:"root,omitempty"`
	Domains    []string `json:"domains"`
	SSL        bool     `json:"ssl"`
	CertFile   string   `json:"cert_file,omitempty"`
	DaysLeft   *int     `json:"days_left,omitempty"`
	Disabled   bool     `json:"disabled"`
}

type Status struct {
	Certbot        bool      `json:"certbot"`
	AutoRenew      bool      `json:"auto_renew"`
	RenewHow       string    `json:"renew_how"`
	Certs          []Cert    `json:"certs"`
	Sites          []SiteSSL `json:"sites"`
	PanelDomain    string    `json:"panel_domain"`
	PanelCert      string    `json:"panel_cert"`
	PanelLE        bool      `json:"panel_le"`
	Email          string    `json:"email"`
	NginxPlugin    bool      `json:"nginx_plugin"`
	ApachePlugin   bool      `json:"apache_plugin"`
	Port80Listener string    `json:"port80"`
	Time           time.Time `json:"time"`
}

func have(b string) bool { _, err := exec.LookPath(b); return err == nil }

func out(name string, a ...string) string {
	b, _ := exec.Command(name, a...).CombinedOutput()
	return strings.TrimSpace(string(b))
}

func readCert(path string) (*x509.Certificate, error) {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		real = path
	}
	b, err := os.ReadFile(real)
	if err != nil {
		return nil, err
	}
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return nil, os.ErrInvalid
		}
		if blk.Type == "CERTIFICATE" {
			return x509.ParseCertificate(blk.Bytes)
		}
	}
}

func fill(c *Cert) {
	x, err := readCert(c.File)
	if err != nil {
		c.Error = "cannot read certificate"
		return
	}
	c.Domains = x.DNSNames
	if len(c.Domains) == 0 && x.Subject.CommonName != "" {
		c.Domains = []string{x.Subject.CommonName}
	}
	c.Issuer = x.Issuer.CommonName
	if len(x.Issuer.Organization) > 0 {
		c.Issuer = x.Issuer.Organization[0] + " " + c.Issuer
	}
	c.NotAfter = x.NotAfter
	c.DaysLeft = int(time.Until(x.NotAfter).Hours() / 24)
	c.SelfSigned = x.Issuer.String() == x.Subject.String()
}

// CertDays returns days left for a certificate file (and false when unreadable).
func CertDays(path string) (int, bool) {
	x, err := readCert(path)
	if err != nil {
		return 0, false
	}
	return int(time.Until(x.NotAfter).Hours() / 24), true
}

func GetStatus() Status {
	cfg, _ := config.Load()
	s := Status{Certbot: have("certbot"), Time: time.Now()}
	if s.Certbot {
		plug := out("certbot", "plugins", "--text")
		s.NginxPlugin = strings.Contains(plug, "* nginx")
		s.ApachePlugin = strings.Contains(plug, "* apache")
	}
	switch {
	case out("systemctl", "is-enabled", "certbot.timer") == "enabled" || out("systemctl", "is-active", "certbot.timer") == "active":
		s.AutoRenew, s.RenewHow = true, "certbot.timer"
	case out("systemctl", "is-active", "snap.certbot.renew.timer") == "active":
		s.AutoRenew, s.RenewHow = true, "snap timer"
	default:
		if b, err := os.ReadFile("/etc/cron.d/certbot"); err == nil && strings.Contains(string(b), "renew") {
			s.AutoRenew, s.RenewHow = true, "cron"
		}
	}
	byFile := map[string]*Cert{}
	var certs []*Cert
	ents, _ := os.ReadDir(LiveDir)
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		c := &Cert{Name: e.Name(), Source: "letsencrypt", File: filepath.Join(LiveDir, e.Name(), "fullchain.pem")}
		fill(c)
		certs = append(certs, c)
		byFile[c.File] = c
		byFile[filepath.Join(LiveDir, e.Name(), "cert.pem")] = c
	}
	use := func(file, who string) *Cert {
		c := byFile[file]
		if c == nil {
			c = &Cert{Name: filepath.Base(filepath.Dir(file)) + "/" + filepath.Base(file), Source: "file", File: file}
			fill(c)
			certs = append(certs, c)
			byFile[file] = c
		}
		c.UsedBy = append(c.UsedBy, who)
		return c
	}
	for _, st := range scan.Sites() {
		ss := SiteSSL{Server: st.Server, ConfigFile: st.ConfigFile, Root: st.Root, Domains: st.Domains, SSL: st.SSL, CertFile: st.CertFile,
			Disabled: st.EnabledLink == "(disabled)"}
		if st.CertFile != "" {
			name := st.ConfigFile
			if len(st.Domains) > 0 {
				name = st.Domains[0]
			}
			c := use(st.CertFile, name)
			if c.Error == "" {
				d := c.DaysLeft
				ss.DaysLeft = &d
			}
		}
		s.Sites = append(s.Sites, ss)
	}
	if cfg != nil {
		s.PanelDomain, s.PanelCert = cfg.Domain, cfg.CertFile
		s.PanelLE = strings.HasPrefix(cfg.CertFile, LiveDir)
		c := use(cfg.CertFile, "VPS-Man panel")
		if !s.PanelLE {
			c.Source = "panel"
		}
	}
	for _, c := range certs {
		s.Certs = append(s.Certs, *c)
	}
	sort.Slice(s.Certs, func(i, j int) bool { return s.Certs[i].DaysLeft < s.Certs[j].DaysLeft })
	s.Email = accountEmail()
	if ps, err := scan.Ports(); err == nil {
		for _, p := range ps {
			if p.Port == 80 && strings.HasPrefix(p.Proto, "tcp") && len(p.Procs) > 0 {
				s.Port80Listener = p.Procs[0].Name
			}
		}
	}
	return s
}

func accountEmail() string {
	m, _ := filepath.Glob("/etc/letsencrypt/accounts/*/directory/*/regr.json")
	for _, f := range m {
		b, _ := os.ReadFile(f)
		if i := strings.Index(string(b), "mailto:"); i >= 0 {
			e := string(b[i+7:])
			if j := strings.IndexAny(e, `"]`); j > 0 {
				return e[:j]
			}
		}
	}
	return ""
}

// DNSCheck tells whether each domain resolves to this server.
type DNSResult struct {
	Domain   string   `json:"domain"`
	IPs      []string `json:"ips"`
	OK       bool     `json:"ok"`
	Proxied  bool     `json:"proxied"` // looks like Cloudflare
	ServerIP string   `json:"server_ip"`
}

var cfNets = []string{"104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "162.158.0.0/15", "188.114.96.0/20", "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17", "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "131.0.72.0/22"}

func DNSCheck(domains []string) []DNSResult {
	mine := map[string]bool{}
	pub := sysinfo.PublicIP()
	mine[pub] = true
	if as, err := net.InterfaceAddrs(); err == nil {
		for _, a := range as {
			if ipn, ok := a.(*net.IPNet); ok {
				mine[ipn.IP.String()] = true
			}
		}
	}
	var res []DNSResult
	for _, d := range domains {
		r := DNSResult{Domain: d, ServerIP: pub}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		ips, _ := net.DefaultResolver.LookupIPAddr(ctx, strings.TrimPrefix(d, "*."))
		cancel()
		for _, ip := range ips {
			r.IPs = append(r.IPs, ip.IP.String())
			if mine[ip.IP.String()] {
				r.OK = true
			}
			for _, n := range cfNets {
				if _, cidr, _ := net.ParseCIDR(n); cidr.Contains(ip.IP) {
					r.Proxied = true
				}
			}
		}
		res = append(res, r)
	}
	return res
}
