package actions

import (
	"errors"
	"fmt"
	"net/mail"
	"path/filepath"
	"strings"

	"github.com/sahand363/vps-man/internal/config"
	"github.com/sahand363/vps-man/internal/scan"
	"github.com/sahand363/vps-man/internal/ssl"
)

const deployHook = "/etc/letsencrypt/renewal-hooks/deploy/vps-man-panel.sh"

var restartPanelLater = Step{"Restart the panel in 2 seconds with the new certificate (reload the page after)",
	"systemd-run --on-active=2 /bin/systemctl restart " + config.UnitName}

func certbotInstall(nginx, apache bool) Step {
	pk := "certbot"
	if nginx {
		pk += " python3-certbot-nginx"
	}
	if apache {
		pk += " python3-certbot-apache"
	}
	return Step{"Install certbot (Let's Encrypt client)", installCmd(pk)}
}

func webOpen() []Step {
	var st []Step
	st = append(st, fwAllowSteps(80, "tcp")...)
	return append(st, fwAllowSteps(443, "tcp")...)
}

func active(unit string) bool { return out("systemctl is-active "+unit) == "active" }

// authMethod picks how certbot proves domain ownership when no site is given.
func authMethod() (string, error) {
	st := ssl.GetStatus()
	switch {
	case st.Port80Listener == "":
		return "--standalone", nil
	case strings.Contains(st.Port80Listener, "nginx"):
		return "--nginx", nil
	case strings.Contains(st.Port80Listener, "apache") || strings.Contains(st.Port80Listener, "httpd"):
		return "--apache", nil
	}
	return "", fmt.Errorf("port 80 is used by %q; stop it or add the domain to an nginx/Apache site first", st.Port80Listener)
}

func certbotFlags(r Request) (string, error) {
	if len(r.Domains) == 0 {
		return "", errors.New("enter at least one domain")
	}
	f := "--non-interactive --agree-tos --keep-until-expiring --expand"
	if r.Email != "" {
		if _, err := mail.ParseAddress(r.Email); err != nil || strings.ContainsAny(r.Email, " '\"`$;|&<>") {
			return "", errors.New("invalid email")
		}
		f += " -m " + q(r.Email)
	} else {
		f += " --register-unsafely-without-email"
	}
	for _, d := range r.Domains {
		if strings.HasPrefix(d, "*.") {
			return "", errors.New("wildcard certificates need DNS validation; add each subdomain instead")
		}
		if !ssl.ValidDomain(d) {
			return "", fmt.Errorf("invalid domain %q", d)
		}
	}
	f += " --cert-name " + q(r.Domains[0]) + " -d " + strings.Join(r.Domains, " -d ")
	return f, nil
}

func planSSL(r Request) ([]Step, error) {
	st := ssl.GetStatus()
	switch r.Op {
	case "install-certbot":
		return []Step{certbotInstall(active("nginx"), active("apache2") || active("httpd"))}, nil
	case "issue", "panel":
		flags, err := certbotFlags(r)
		if err != nil {
			return nil, err
		}
		var steps []Step
		var plug string
		var site *scan.Site
		if r.Op == "issue" && r.Target != "-" {
			for _, s := range scan.Sites() {
				if s.ConfigFile == r.Target {
					s := s
					site = &s
				}
			}
			if site == nil {
				return nil, errors.New("site not found (rescan and try again)")
			}
			switch site.Server {
			case "caddy":
				return nil, errors.New("Caddy gets and renews certificates by itself; just use the domain in the Caddyfile")
			case "nginx":
				plug = "--nginx"
			default:
				plug = "--apache"
			}
		} else {
			if plug, err = authMethod(); err != nil {
				return nil, err
			}
		}
		needNginx, needApache := plug == "--nginx", plug == "--apache"
		if !st.Certbot || (needNginx && !st.NginxPlugin) || (needApache && !st.ApachePlugin) {
			steps = append(steps, certbotInstall(needNginx, needApache))
		}
		steps = append(steps, webOpen()...)
		names := strings.Join(r.Domains, ", ")
		switch {
		case r.Op == "panel":
			steps = append(steps, Step{"Get a Let's Encrypt certificate for " + names, "certbot certonly " + plug + " " + flags})
			live := filepath.Join(ssl.LiveDir, r.Domains[0])
			steps = append(steps,
				Step{"Use it for the VPS-Man panel", fmt.Sprintf("%s setcert %s %s %s", self, q(live+"/fullchain.pem"), q(live+"/privkey.pem"), q(r.Domains[0]))},
				Step{"Restart the panel automatically after each renewal", "mkdir -p " + filepath.Dir(deployHook) + " && printf '#!/bin/sh\\ncase \"$RENEWED_LINEAGE\" in */" + r.Domains[0] + ") systemctl restart " + config.UnitName + ";; esac\\n' > " + deployHook + " && chmod +x " + deployHook},
				restartPanelLater)
		default:
			redir := " --no-redirect"
			if r.Value == "redirect" {
				redir = " --redirect"
			}
			cmd := "certbot " + plug + " " + flags + redir
			if plug == "--standalone" {
				cmd = "certbot certonly --standalone " + flags
			}
			desc := "Get a Let's Encrypt certificate for " + names
			if site != nil {
				desc += " and install it in the " + site.Server + " site"
				if r.Value == "redirect" {
					desc += " (with HTTP → HTTPS redirect)"
				}
			}
			steps = append(steps, Step{desc, cmd})
		}
		if !st.AutoRenew {
			steps = append(steps, autoRenew())
		}
		return steps, nil
	case "panel-self":
		return []Step{
			{"Go back to the panel's self-signed certificate", fmt.Sprintf("%s setcert %s %s -", self, q(config.Dir+"/cert.pem"), q(config.Dir+"/key.pem"))},
			{"Remove the panel renewal hook", "rm -f " + deployHook},
			restartPanelLater}, nil
	case "renew", "redirect", "delete":
		var c *ssl.Cert
		for _, x := range st.Certs {
			if x.Source == "letsencrypt" && x.Name == r.Target {
				x := x
				c = &x
			}
		}
		if c == nil {
			return nil, errors.New("certificate not found")
		}
		switch r.Op {
		case "renew":
			return []Step{{"Renew " + c.Name + " now (Let's Encrypt allows 5 renewals of the same name per week)", "certbot renew --non-interactive --force-renewal --cert-name " + q(c.Name)}}, nil
		case "redirect":
			plug := "--nginx"
			if active("apache2") || active("httpd") {
				if !active("nginx") {
					plug = "--apache"
				}
			}
			return []Step{{"Force HTTPS: redirect http:// to https:// for " + strings.Join(c.Domains, ", "), "certbot install --non-interactive " + plug + " --redirect --cert-name " + q(c.Name)}}, nil
		default:
			if len(c.UsedBy) > 0 {
				return nil, fmt.Errorf("still used by %s; remove it from there first", strings.Join(c.UsedBy, ", "))
			}
			return []Step{{"Delete certificate " + c.Name, "certbot delete --non-interactive --cert-name " + q(c.Name)}}, nil
		}
	case "renew-all":
		return []Step{{"Renew every certificate that is due (within 30 days)", "certbot renew --non-interactive"}}, nil
	case "renew-test":
		return []Step{{"Test renewal of all certificates (dry run, nothing changes)", "certbot renew --dry-run --non-interactive"}}, nil
	case "auto-renew-on":
		return []Step{autoRenew()}, nil
	}
	return nil, errors.New("unknown SSL action")
}

func autoRenew() Step {
	return Step{"Turn on automatic renewal (twice a day check)",
		"systemctl enable --now certbot.timer 2>/dev/null || systemctl enable --now snap.certbot.renew.timer 2>/dev/null || printf '0 3,15 * * * root certbot renew -q\\n' > /etc/cron.d/vps-man-certbot"}
}
