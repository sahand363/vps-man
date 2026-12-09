package security

import "testing"

func TestParseLine(t *testing.T) {
	cases := map[string][3]string{
		"2026-12-10T04:00:00+0000 host sshd[1]: Accepted publickey for root from 1.2.3.4 port 5000 ssh2":                {"accepted", "root", "1.2.3.4"},
		"2026-12-10T04:00:00+0000 host sshd[1]: Failed password for invalid user bob from 5.6.7.8 port 22 ssh2":         {"failed", "bob", "5.6.7.8"},
		"2026-12-10T04:00:00+0000 host sshd[1]: Failed password for root from 5.6.7.8 port 22 ssh2":                     {"failed", "root", "5.6.7.8"},
		"2026-12-10T04:00:00+0000 host sshd[1]: Invalid user admin from 9.9.9.9 port 4444":                              {"invalid", "admin", "9.9.9.9"},
		"2026-12-10T04:00:00+0000 host sshd[1]: Connection closed by authenticating user root 5.6.7.8 port 1 [preauth]": {"closed", "root", "5.6.7.8"},
	}
	for ln, want := range cases {
		e := ParseLine(ln)
		if e.Kind != want[0] || e.User != want[1] || e.IP != want[2] {
			t.Errorf("%q → %+v", ln, e)
		}
	}
}

func TestFirewallAllowsProto(t *testing.T) {
	fw := Firewall{Tool: "ufw", Active: true, Rules: `Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 22/tcp                     ALLOW IN    Anywhere
[ 2] 443                        ALLOW IN    Anywhere
[ 3] 8000:9000/udp              ALLOW IN    Anywhere
[ 4] 3306/tcp                   DENY IN     Anywhere
[ 5] 22/tcp (v6)                ALLOW IN    Anywhere (v6)`}
	cases := []struct {
		port  int
		proto string
		want  bool
	}{{22, "tcp", true}, {22, "udp", false}, {443, "udp", true}, {8500, "udp", true}, {8500, "tcp", false}, {3306, "tcp", false}, {80, "tcp", false}}
	for _, c := range cases {
		if got := FirewallAllowsProto(fw, c.port, c.proto); got != c.want {
			t.Errorf("%d/%s = %v, want %v", c.port, c.proto, got, c.want)
		}
	}
	fd := Firewall{Tool: "firewalld", Active: true, Rules: "public (active)\n  services: ssh dhcpv6-client https\n  ports: 8443/tcp 51820/udp\n"}
	if !FirewallAllowsProto(fd, 51820, "udp") || FirewallAllowsProto(fd, 51820, "tcp") || !FirewallAllowsProto(fd, 443, "tcp") {
		t.Error("firewalld parse")
	}
}
