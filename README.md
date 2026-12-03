# VPS-Man

A single-binary panel that shows **everything running on your VPS** and lets you clean it up from a web UI or an SSH menu.

- **Services**: every systemd service, active or not, with start / stop / restart / enable / disable / uninstall. Uninstall finds the package that owns the unit and purges it; for hand-made units it removes the unit file and its binary.
- **Packages**: apt/dpkg, rpm/dnf, snap, flatpak, split into "installed by you" and dependencies. apt removal is simulated first so you see everything that would go.
- **Docker**: containers and images.
- **Ports**: every listening TCP and bound UDP socket, with the process, user, systemd unit and Docker container behind it. Ports held by more than one program (SO_REUSEPORT, forked workers, different IPs, TCP+UDP) are flagged **shared**.
- **Sites**: nginx, Apache and Caddy virtual hosts with type detection (WordPress + version + DB, Laravel, Joomla, Drupal, PHP, Node / Next.js, static, reverse proxy) and stack (PHP-FPM version, MySQL, the process behind `proxy_pass`). Disable, enable, or remove with an automatic backup in `/var/backups/vps-man`.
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
1) Show panel address        5) Restart panel
2) Change username/password  6) View panel logs
3) Change panel port         7) Update VPS-Man
4) Regenerate secret path    8) Uninstall VPS-Man
```

Other commands: `vps-man url`, `vps-man update`, `vps-man uninstall`, `vps-man version`.

## Security

- HTTPS only (self-signed certificate generated at install); the panel lives under a random secret path and everything else returns 404.
- Passwords hashed with PBKDF2-SHA256 (310k iterations); 5 failed logins lock that IP for 15 minutes.
- HttpOnly + Secure + SameSite=Strict session cookie, CSRF header check, strict security headers.
- The browser never sends commands: the server rebuilds the plan from the request and runs only what it generated.

## Develop

```bash
make test
VPSMAN_DIR=/tmp/vm VPSMAN_PASS=devpass123 go run ./cmd/vps-man init --port 28443
VPSMAN_DIR=/tmp/vm sudo -E go run ./cmd/vps-man serve
```

## Release

Push a tag like `v0.1.0`. GitHub Actions builds `vps-man-linux-amd64` and `vps-man-linux-arm64` and attaches them to the release; `vps-man update` uses them.
