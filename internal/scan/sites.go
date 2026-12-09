package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

type Site struct {
	Server      string   `json:"server"` // nginx, apache, caddy
	ConfigFile  string   `json:"config_file"`
	EnabledLink string   `json:"enabled_link,omitempty"`
	Domains     []string `json:"domains"`
	Listen      []string `json:"listen"`
	Root        string   `json:"root,omitempty"`
	ProxyPass   string   `json:"proxy_pass,omitempty"`
	FastCGI     string   `json:"fastcgi,omitempty"`
	SSL         bool     `json:"ssl"`
	CertFile    string   `json:"cert_file,omitempty"`
	Type        string   `json:"type"` // WordPress, Laravel, PHP, Node.js, Next.js, Static, Reverse proxy, ...
	Version     string   `json:"version,omitempty"`
	Stack       []string `json:"stack"` // PHP 8.2-FPM, MySQL, Node, ...
	Database    string   `json:"database,omitempty"`
	Backend     string   `json:"backend,omitempty"` // process behind proxy_pass
	DiskBytes   int64    `json:"disk_bytes"`
}

var (
	reServerName = regexp.MustCompile(`(?m)^\s*server_name\s+([^;]+);`)
	reListen     = regexp.MustCompile(`(?m)^\s*listen\s+([^;]+);`)
	reRoot       = regexp.MustCompile(`(?m)^\s*root\s+([^;]+);`)
	reProxy      = regexp.MustCompile(`(?m)^\s*proxy_pass\s+([^;]+);`)
	reFcgi       = regexp.MustCompile(`(?m)^\s*fastcgi_pass\s+([^;]+);`)
	reCert       = regexp.MustCompile(`(?m)^\s*ssl_certificate\s+([^;]+);`)
	rePHPVer     = regexp.MustCompile(`php(\d+\.\d+)`)
	reWPVer      = regexp.MustCompile(`\$wp_version\s*=\s*'([^']+)'`)
	reWPDB       = regexp.MustCompile(`define\(\s*['"]DB_NAME['"]\s*,\s*['"]([^'"]+)['"]`)
	reEnvDB      = regexp.MustCompile(`(?m)^DB_DATABASE=(.*)$`)
	rePortInURL  = regexp.MustCompile(`:(\d+)`)
)

// SiteCount counts virtual hosts without fingerprinting them (cheap, for the overview).
func SiteCount() int { return len(nginxSites()) + len(apacheSites()) + len(caddySites()) }

func Sites() []Site {
	var res []Site
	res = append(res, nginxSites()...)
	res = append(res, apacheSites()...)
	res = append(res, caddySites()...)
	ports, _ := Ports()
	for i := range res {
		fingerprint(&res[i], ports)
	}
	return res
}

func enabledLinks(dir string) map[string]string {
	m := map[string]string{}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		p := filepath.Join(dir, e.Name())
		if t, err := filepath.EvalSymlinks(p); err == nil {
			m[t] = p
		}
	}
	return m
}

// splitBlocks returns the bodies of top-level blocks that start with `keyword` (e.g. "server").
func splitBlocks(src, keyword string) []string {
	var out []string
	re := regexp.MustCompile(`(?m)^\s*` + keyword + `\s*\{`)
	for _, loc := range re.FindAllStringIndex(src, -1) {
		depth, start := 0, loc[1]-1
		for i := start; i < len(src); i++ {
			if src[i] == '{' {
				depth++
			} else if src[i] == '}' {
				depth--
				if depth == 0 {
					out = append(out, src[start+1:i])
					break
				}
			}
		}
	}
	return out
}

func stripComments(s string) string {
	var b strings.Builder
	for _, ln := range strings.Split(s, "\n") {
		if i := strings.Index(ln, "#"); i >= 0 {
			ln = ln[:i]
		}
		b.WriteString(ln + "\n")
	}
	return b.String()
}

func first(re *regexp.Regexp, s string) string {
	if m := re.FindStringSubmatch(s); m != nil {
		return strings.Trim(strings.TrimSpace(m[1]), `"'`)
	}
	return ""
}

func nginxSites() []Site {
	var files []string
	for _, g := range []string{"/etc/nginx/sites-available/*", "/etc/nginx/conf.d/*.conf", "/etc/nginx/conf.d/*.conf.disabled", "/etc/nginx/sites-enabled/*"} {
		m, _ := filepath.Glob(g)
		files = append(files, m...)
	}
	enabled := enabledLinks("/etc/nginx/sites-enabled")
	seen := map[string]bool{}
	var res []Site
	for _, f := range files {
		real, err := filepath.EvalSymlinks(f)
		if err != nil || seen[real] {
			continue
		}
		seen[real] = true
		b, err := os.ReadFile(real)
		if err != nil {
			continue
		}
		src := stripComments(string(b))
		link := enabled[real]
		if (strings.HasPrefix(real, "/etc/nginx/sites-available/") && link == "") || strings.HasSuffix(real, ".disabled") {
			link = "(disabled)"
		}
		for _, blk := range splitBlocks(src, "server") {
			s := Site{Server: "nginx", ConfigFile: real, EnabledLink: link}
			if n := first(reServerName, blk); n != "" {
				s.Domains = strings.Fields(n)
			}
			for _, m := range reListen.FindAllStringSubmatch(blk, -1) {
				l := strings.TrimSpace(m[1])
				s.Listen = append(s.Listen, l)
				if strings.Contains(l, "ssl") || strings.Contains(l, "443") {
					s.SSL = true
				}
			}
			s.Root = first(reRoot, blk)
			s.ProxyPass = first(reProxy, blk)
			s.FastCGI = first(reFcgi, blk)
			s.CertFile = first(reCert, blk)
			if s.CertFile != "" {
				s.SSL = true
			}
			res = append(res, s)
		}
	}
	return res
}

var (
	reApServerName = regexp.MustCompile(`(?mi)^\s*ServerName\s+(\S+)`)
	reApAlias      = regexp.MustCompile(`(?mi)^\s*ServerAlias\s+(.+)$`)
	reApRoot       = regexp.MustCompile(`(?mi)^\s*DocumentRoot\s+(\S+)`)
	reApProxy      = regexp.MustCompile(`(?mi)^\s*ProxyPass\s+\S+\s+(\S+)`)
	reApVhost      = regexp.MustCompile(`(?is)<VirtualHost\s+([^>]+)>(.*?)</VirtualHost>`)
	reApCert       = regexp.MustCompile(`(?mi)^\s*SSLCertificateFile\s+(\S+)`)
)

func apacheSites() []Site {
	var files []string
	for _, g := range []string{"/etc/apache2/sites-available/*.conf", "/etc/httpd/conf.d/*.conf"} {
		m, _ := filepath.Glob(g)
		files = append(files, m...)
	}
	enabled := enabledLinks("/etc/apache2/sites-enabled")
	var res []Site
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		src := stripComments(string(b))
		link := enabled[f]
		if strings.HasPrefix(f, "/etc/apache2/") && link == "" {
			link = "(disabled)"
		}
		for _, m := range reApVhost.FindAllStringSubmatch(src, -1) {
			blk := m[2]
			s := Site{Server: "apache", ConfigFile: f, EnabledLink: link, Listen: []string{strings.TrimSpace(m[1])}}
			if n := first(reApServerName, blk); n != "" {
				s.Domains = append(s.Domains, n)
			}
			if a := first(reApAlias, blk); a != "" {
				s.Domains = append(s.Domains, strings.Fields(a)...)
			}
			s.Root = first(reApRoot, blk)
			s.ProxyPass = first(reApProxy, blk)
			s.CertFile = first(reApCert, blk)
			s.SSL = s.CertFile != "" || strings.Contains(m[1], "443")
			res = append(res, s)
		}
	}
	return res
}

func caddySites() []Site {
	b, err := os.ReadFile("/etc/caddy/Caddyfile")
	if err != nil {
		return nil
	}
	src := stripComments(string(b))
	re := regexp.MustCompile(`(?m)^([^\s{}][^{\n]*)\{`)
	var res []Site
	for _, loc := range re.FindAllStringSubmatchIndex(src, -1) {
		head := strings.TrimSpace(src[loc[2]:loc[3]])
		if strings.HasPrefix(head, "(") || head == "" {
			continue // snippet or global options
		}
		depth, start, end := 0, loc[1]-1, len(src)
		for i := start; i < len(src); i++ {
			if src[i] == '{' {
				depth++
			} else if src[i] == '}' {
				depth--
				if depth == 0 {
					end = i
					break
				}
			}
		}
		blk := src[start+1 : end]
		s := Site{Server: "caddy", ConfigFile: "/etc/caddy/Caddyfile", SSL: true}
		for _, d := range strings.FieldsFunc(head, func(r rune) bool { return r == ',' || r == ' ' }) {
			s.Domains = append(s.Domains, d)
		}
		for _, ln := range strings.Split(blk, "\n") {
			f := strings.Fields(ln)
			if len(f) < 2 {
				continue
			}
			switch f[0] {
			case "root":
				s.Root = f[len(f)-1]
			case "reverse_proxy":
				s.ProxyPass = f[len(f)-1]
			case "php_fastcgi":
				s.FastCGI = f[1]
			}
		}
		res = append(res, s)
	}
	return res
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func fingerprint(s *Site, ports []Port) {
	r := s.Root
	add := func(x string) {
		for _, y := range s.Stack {
			if y == x {
				return
			}
		}
		s.Stack = append(s.Stack, x)
	}
	if s.FastCGI != "" {
		if m := rePHPVer.FindStringSubmatch(s.FastCGI); m != nil {
			add("PHP " + m[1] + "-FPM")
		} else {
			add("PHP-FPM")
		}
	}
	switch {
	case r != "" && exists(filepath.Join(r, "wp-config.php")):
		s.Type = "WordPress"
		if b, err := os.ReadFile(filepath.Join(r, "wp-includes/version.php")); err == nil {
			s.Version = first(reWPVer, string(b))
		}
		if b, err := os.ReadFile(filepath.Join(r, "wp-config.php")); err == nil {
			s.Database = first(reWPDB, string(b))
		}
		add("PHP")
		add("MySQL/MariaDB")
	case r != "" && (exists(filepath.Join(r, "artisan")) || exists(filepath.Join(r, "../artisan"))):
		s.Type = "Laravel"
		for _, envp := range []string{filepath.Join(r, ".env"), filepath.Join(r, "../.env")} {
			if b, err := os.ReadFile(envp); err == nil {
				s.Database = first(reEnvDB, string(b))
				break
			}
		}
		add("PHP")
		add("Composer")
	case r != "" && exists(filepath.Join(r, "configuration.php")) && exists(filepath.Join(r, "administrator")):
		s.Type = "Joomla"
		add("PHP")
	case r != "" && exists(filepath.Join(r, "core/lib/Drupal.php")):
		s.Type = "Drupal"
		add("PHP")
	case r != "" && exists(filepath.Join(r, "composer.json")):
		s.Type = "PHP (Composer)"
		add("PHP")
	case r != "" && exists(filepath.Join(r, "index.php")):
		s.Type = "PHP"
		add("PHP")
	case r != "" && (exists(filepath.Join(r, "package.json")) || exists(filepath.Join(r, "../package.json"))):
		s.Type = "Node.js"
		for _, pj := range []string{filepath.Join(r, "package.json"), filepath.Join(r, "../package.json")} {
			if b, err := os.ReadFile(pj); err == nil {
				var p struct{ Dependencies map[string]string }
				json.Unmarshal(b, &p)
				for k, t := range map[string]string{"next": "Next.js", "nuxt": "Nuxt", "react": "React", "vue": "Vue", "express": "Express"} {
					if _, ok := p.Dependencies[k]; ok {
						s.Type = t
						break
					}
				}
				break
			}
		}
		add("Node.js")
	case r != "" && exists(filepath.Join(r, "index.html")):
		s.Type = "Static"
	case s.ProxyPass != "":
		s.Type = "Reverse proxy"
	case r != "":
		s.Type = "Unknown"
	default:
		s.Type = "Redirect / other"
	}
	if s.ProxyPass != "" {
		if m := rePortInURL.FindStringSubmatch(s.ProxyPass); m != nil {
			for _, p := range ports {
				if strings.HasPrefix(p.Proto, "tcp") && itoa(p.Port) == m[1] && len(p.Procs) > 0 {
					pr := p.Procs[0]
					s.Backend = pr.Name
					if pr.Container != "" {
						s.Backend += " (docker: " + pr.Container + ")"
						add("Docker")
					} else if pr.Unit != "" {
						s.Backend += " (" + pr.Unit + ")"
					}
					switch {
					case strings.Contains(pr.Name, "node"):
						add("Node.js")
					case strings.Contains(pr.Name, "python") || strings.Contains(pr.Name, "gunicorn") || strings.Contains(pr.Name, "uvicorn"):
						add("Python")
					case strings.Contains(pr.Name, "java"):
						add("Java")
					}
					break
				}
			}
		}
	}
	if r != "" {
		s.DiskBytes = dirSize(r, 200000)
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

func dirSize(root string, maxFiles int) int64 {
	var total int64
	n := 0
	filepath.WalkDir(root, func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		n++
		if n > maxFiles {
			return filepath.SkipAll
		}
		if !d.IsDir() {
			if fi, err := d.Info(); err == nil {
				total += fi.Size()
			}
		}
		return nil
	})
	return total
}
