package web

import (
	"bufio"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sahand363/vps-man/internal/actions"
	"github.com/sahand363/vps-man/internal/auth"
	"github.com/sahand363/vps-man/internal/config"
	"github.com/sahand363/vps-man/internal/netmon"
	"github.com/sahand363/vps-man/internal/scan"
	"github.com/sahand363/vps-man/internal/security"
	"github.com/sahand363/vps-man/internal/ssl"
	"github.com/sahand363/vps-man/internal/sysinfo"
	"github.com/sahand363/vps-man/internal/version"
)

//go:embed static
var staticFS embed.FS

type Server struct {
	cfg      *config.Config
	sessions *auth.Sessions
	limiter  *auth.Limiter
}

const cookieName = "vpsman_session"

func Run(cfg *config.Config) error {
	s := &Server{cfg: cfg, sessions: auth.NewSessions(), limiter: auth.NewLimiter()}
	base := "/" + strings.Trim(cfg.BasePath, "/")
	netmon.UsagePath = config.Dir + "/usage.json"
	netmon.StartUsage(netmon.UsagePath)
	api := http.NewServeMux()
	api.HandleFunc("POST /api/login", s.login)
	api.HandleFunc("POST /api/logout", s.logout)
	api.HandleFunc("GET /api/me", s.authed(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"username": s.cfg.Username, "version": version.Version})
	}))
	api.HandleFunc("GET /api/overview", s.authed(s.overview))
	api.HandleFunc("GET /api/services", s.authed(jsonOf(func() (any, error) { return scan.Services() })))
	api.HandleFunc("GET /api/packages", s.authed(jsonOf(func() (any, error) { return scan.Packages() })))
	api.HandleFunc("GET /api/ports", s.authed(jsonOf(func() (any, error) { return scan.Ports() })))
	api.HandleFunc("GET /api/sites", s.authed(jsonOf(func() (any, error) { return scan.Sites(), nil })))
	api.HandleFunc("GET /api/docker", s.authed(jsonOf(func() (any, error) {
		c, err := scan.Containers()
		if err != nil {
			return nil, err
		}
		i, _ := scan.Images()
		return map[string]any{"available": scan.DockerAvailable(), "containers": c, "images": i}, nil
	})))
	api.HandleFunc("POST /api/plan", s.authed(s.plan))
	api.HandleFunc("POST /api/execute", s.authed(s.execute))
	api.HandleFunc("POST /api/credentials", s.authed(s.changeCreds))
	api.HandleFunc("GET /api/security", s.authed(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, security.GetStatus(s.cfg.Port)) }))
	api.HandleFunc("POST /api/security/keygen", s.authed(s.keygen))
	api.HandleFunc("GET /api/fw/ports", s.authed(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, security.ListenPorts(security.FirewallStatus(), s.cfg.Port, security.SSHPorts()))
	}))
	api.HandleFunc("GET /api/ssl", s.authed(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, ssl.GetStatus()) }))
	api.HandleFunc("POST /api/ssl/dns", s.authed(func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Domains []string }
		json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&b)
		var ok []string
		for _, d := range b.Domains {
			if ssl.ValidDomain(d) && len(ok) < 20 {
				ok = append(ok, d)
			}
		}
		writeJSON(w, ssl.DNSCheck(ok))
	}))
	api.HandleFunc("GET /api/ssh/summary", s.authed(s.sshSummary))
	api.HandleFunc("GET /api/ssh/stream", s.authed(s.sshStream))
	api.HandleFunc("GET /api/net/stream", s.authed(s.netStream))
	api.HandleFunc("GET /api/net/usage", s.authed(func(w http.ResponseWriter, r *http.Request) {
		from := r.URL.Query().Get("from")
		if _, err := time.Parse("2006-01-02", from); err != nil {
			from = ""
		}
		writeJSON(w, netmon.U.ReportFrom(from))
	}))

	sub, _ := fs.Sub(staticFS, "static")
	files := http.FileServer(http.FS(sub))

	root := http.NewServeMux()
	root.Handle(base+"/api/", http.StripPrefix(base, api))
	root.Handle(base+"/", http.StripPrefix(base, files))
	root.HandleFunc(base, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, base+"/", http.StatusFound) })
	root.HandleFunc("/", http.NotFound) // anything outside the secret path looks like nothing is here

	addr := net.JoinHostPort(cfg.Listen, strconv.Itoa(cfg.Port))
	srv := &http.Server{Addr: addr, Handler: secHeaders(root), ReadHeaderTimeout: 10 * time.Second}
	log.Printf("vps-man %s listening on https://%s%s/", version.Version, addr, base)
	return srv.ListenAndServeTLS(cfg.CertFile, cfg.KeyFile)
}

func secHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:")
		h.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func jsonOf(f func() (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v, err := f()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, v)
	}
}

func clientIP(r *http.Request) string {
	h, _, _ := net.SplitHostPort(r.RemoteAddr)
	return h
}

func (s *Server) authed(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(cookieName)
		if err != nil || !s.sessions.Valid(c.Value) {
			writeErr(w, 401, "unauthorized")
			return
		}
		// CSRF guard: state-changing calls must come from our own JS
		if r.Method != http.MethodGet && r.Header.Get("X-VPSMan") != "1" {
			writeErr(w, 403, "bad request origin")
			return
		}
		h(w, r)
	}
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if s.limiter.Blocked(ip) {
		writeErr(w, 429, "too many attempts, wait 15 minutes")
		return
	}
	var body struct{ Username, Password string }
	json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)
	userOK := subtle.ConstantTimeCompare([]byte(body.Username), []byte(s.cfg.Username)) == 1
	if !auth.CheckPassword(body.Password, s.cfg.PassHash) || !userOK {
		s.limiter.Fail(ip)
		time.Sleep(700 * time.Millisecond)
		writeErr(w, 401, "wrong username or password")
		return
	}
	s.limiter.Reset(ip)
	tok := s.sessions.New(12 * time.Hour)
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: "/" + strings.Trim(s.cfg.BasePath, "/"),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: 12 * 3600})
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		s.sessions.Delete(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/" + strings.Trim(s.cfg.BasePath, "/"), MaxAge: -1})
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	svc, _ := scan.Services()
	ports, _ := scan.Ports()
	sites := scan.SiteCount()
	active := 0
	for _, x := range svc {
		if x.Active == "active" {
			active++
		}
	}
	public := 0
	for _, p := range ports {
		if p.Public {
			public++
		}
	}
	writeJSON(w, map[string]any{"system": sysinfo.Get(), "version": version.Version,
		"services_total": len(svc), "services_active": active, "ports_total": len(ports), "ports_public": public,
		"sites_total": sites, "docker": scan.DockerAvailable()})
}

func (s *Server) plan(w http.ResponseWriter, r *http.Request) {
	var req actions.Request
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	req.Client = clientIP(r)
	steps, err := actions.Plan(req)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, map[string]any{"steps": steps})
}

func (s *Server) execute(w http.ResponseWriter, r *http.Request) {
	var req actions.Request
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	// the plan is rebuilt server-side; the client never sends commands
	req.Client = clientIP(r)
	steps, err := actions.Plan(req)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, map[string]any{"results": actions.Execute(steps)})
}

func (s *Server) changeCreds(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Current     string `json:"current"`
		NewUsername string `json:"new_username"`
		NewPassword string `json:"new_password"`
	}
	json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)
	if !auth.CheckPassword(body.Current, s.cfg.PassHash) {
		writeErr(w, 401, "current password is wrong")
		return
	}
	if body.NewUsername != "" {
		s.cfg.Username = body.NewUsername
	}
	if body.NewPassword != "" {
		if len(body.NewPassword) < 8 {
			writeErr(w, 400, "password must be at least 8 characters")
			return
		}
		h, err := auth.HashPassword(body.NewPassword)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		s.cfg.PassHash = h
	}
	if err := s.cfg.Save(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.sessions.Clear()
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) keygen(w http.ResponseWriter, r *http.Request) {
	var body struct {
		User    string `json:"user"`
		Comment string `json:"comment"`
	}
	json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)
	if body.User == "" {
		body.User = "root"
	}
	c := strings.Map(func(r rune) rune {
		if r > 32 && r < 127 && r != '\'' && r != '"' {
			return r
		}
		return -1
	}, body.Comment)
	if c == "" {
		c = body.User + "@vps-man-" + time.Now().Format("20060102")
	}
	priv, pub, err := security.GenerateKey(body.User, c)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	actions.Log("Generated ed25519 key for "+body.User+" ("+c+")", nil)
	writeJSON(w, map[string]string{"private_key": priv, "public_key": pub, "user": body.User})
}

func (s *Server) sshSummary(w http.ResponseWriter, r *http.Request) {
	acc, fail, top := security.Summary()
	writeJSON(w, map[string]any{"sessions": security.Sessions(), "accepted_24h": acc, "failed_24h": fail,
		"top": top, "fail2ban": security.Fail2banStatus(), "blocked": security.BlockList()})
}

// sshStream follows the SSH log as Server-Sent Events until the browser disconnects.
func (s *Server) sshStream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	cmd := security.LogCommand(true, "")
	pipe, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		fmt.Fprint(w, "event: error\ndata: cannot read the SSH log\n\n")
		return
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	lines := make(chan string)
	go func() {
		sc := bufio.NewScanner(pipe)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			select {
			case lines <- sc.Text():
			case <-r.Context().Done():
				return
			}
		}
		close(lines)
	}()
	tick := time.NewTicker(25 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-tick.C:
			fmt.Fprint(w, ": ping\n\n")
			fl.Flush()
		case ln, ok := <-lines:
			if !ok {
				return
			}
			b, _ := json.Marshal(security.ParseLine(ln))
			fmt.Fprintf(w, "data: %s\n\n", b)
			fl.Flush()
		}
	}
}

// netStream sends one live-speed snapshot per second while the browser watches.
func (s *Server) netStream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	ch, done := netmon.M.Subscribe()
	defer done()
	fmt.Fprint(w, ": start\n\n")
	fl.Flush()
	for {
		select {
		case <-r.Context().Done():
			return
		case b := <-ch:
			fmt.Fprintf(w, "data: %s\n\n", b)
			fl.Flush()
		}
	}
}
