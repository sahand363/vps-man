# VPS-Man

A single-binary panel that shows **everything running on your VPS** and lets you clean it up from a web UI or an SSH menu.

- **Services**: every systemd service, active or not, with start / stop / restart / enable / disable / uninstall. Uninstall finds the package that owns the unit and purges it; for hand-made units it removes the unit file and its binary.
- **Packages**: apt/dpkg, rpm/dnf, snap, flatpak, split into "installed by you" and dependencies. apt removal is simulated first so you see everything that would go.
- **Docker**: containers and images.
- **Ports**: every listening TCP and bound UDP socket, with the process, user, systemd unit and Docker container behind it. Ports held by more than one program (SO_REUSEPORT, forked workers, different IPs, TCP+UDP) are flagged **shared**.
- **Sites**: nginx, Apache and Caddy virtual hosts with type detection (WordPress + version + DB, Laravel, Joomla, Drupal, PHP, Node / Next.js, static, reverse proxy) and stack (PHP-FPM version, MySQL, the process behind `proxy_pass`). Disable, enable, or remove with an automatic backup in `/var/backups/vps-man`.
- **Security**: a security score with one-click fixes. Change the SSH port safely (the old port stays open until you log in on the new one), turn password and root login off, limit tries per connection, create an ed25519 login key (private key downloads once and is never kept), firewall on/off with allow/block/delete rules (ufw or firewalld; SSH and panel ports are always kept open), brute-force protection with fail2ban (tries, window, ban time, ban/unban IPs), TCP BBR, automatic security updates, and a port check that flags databases, Redis, Docker API and other risky services open to the internet. Lock-out guards refuse changes that would cut you off (e.g. password login off with no key installed).
- **SSL**: free Let's Encrypt certificates for nginx/Apache sites in one click (certbot installed if missing, ports 80/443 opened, optional http→https redirect), DNS check before issuing, expiry countdown for every certificate on the server, renew / test renewal / auto-renew, force HTTPS, delete unused certificates, and a real certificate for the panel itself on your own domain (auto-restarts after renewal).
- **Banned IPs**: IPs you ban (by hand or from the attackers list) are blocked in the firewall permanently and kept in a list with a note and date, so a wrong ban is one click to undo. fail2ban auto-bans are listed separately.
- **SSH live**: who is connected (with disconnect), logins and failed attempts in the last 24 hours, top attacking IPs (with ban), and a live feed of the SSH log.
- **Network → Live speed**: press Start to see the server's real download and upload speed every second (per interface, 60 s graph, peaks and totals), plus every program using the internet with its speed and totals, Docker containers included. Sort by speed now, download or upload speed, most downloaded or most uploaded. Measures only while you watch.
- **Network → Usage**: how much the server downloaded and uploaded each day, shown by week, month, 3 months or year (monthly bars), with today and this month on the Overview. A Programs list shows who used it in that range: host programs from their TCP connections (sampled every 15 s), Docker containers exactly from their own interfaces (UDP included), and an Other row for the rest (UDP of host programs, very short connections), so the list adds up to the server total. Costs about 0.2% of one CPU core with ~1000 open connections and a few MB of RAM; it sends nothing over the network. The panel service reads the kernel's byte counters once a minute and saves every 5 minutes (about 50 KB for three years), so nothing between readings is missed; a reboot can lose at most the last 5 minutes. Days follow the server's time zone (`timedatectl set-timezone ...`).
- **Cleanup**: apt autoremove/clean, journald vacuum, docker prune, old /tmp files.
- **Every action shows its exact commands first** (dry-run) and is logged to `/etc/vps-man/actions.log`. Critical packages and services (ssh, systemd, kernel, apt, network…) are protected.

## Install

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/sahand363/vps-man/main/install.sh)
```

It asks for a username, password, port (random by default) and optional domain, starts the panel as a systemd service, and opens the SSH menu.

## SSH menu

Run `vps-man` as root any time. The top shows the version, status and panel address.

```
 1) Show panel address          8) Security status
 2) Change username/password    9) Change SSH port
 3) Change panel port          10) Firewall on / off
 4) Regenerate secret path     11) Brute-force protection (fail2ban)
 5) Restart panel              12) BBR on / off
 6) View panel logs            13) Live SSH log
 7) Update VPS-Man             14) SSL certificates
                               15) Live network speed
                               16) Uninstall VPS-Man
```

Other commands: `vps-man url`, `vps-man update`, `vps-man uninstall`, `vps-man version`.

## Security

- HTTPS only (self-signed certificate generated at install); the panel lives under a random secret path and everything else returns 404.
- Passwords hashed with PBKDF2-SHA256 (310k iterations); 5 failed logins lock that IP for 15 minutes.
- HttpOnly + Secure + SameSite=Strict session cookie, CSRF header check, strict security headers.
- `vps-man update` verifies the download against the release's SHA256SUMS.
- The browser never sends commands: the server rebuilds the plan from the request and runs only what it generated.

## Develop

```bash
make test
VPSMAN_DIR=/tmp/vm VPSMAN_PASS=devpass123 go run ./cmd/vps-man init --port 28443
VPSMAN_DIR=/tmp/vm sudo -E go run ./cmd/vps-man serve
```

## Release

Push a tag like `v0.1.0`. GitHub Actions builds `vps-man-linux-amd64` and `vps-man-linux-arm64` and attaches them to the release; `vps-man update` uses them.
