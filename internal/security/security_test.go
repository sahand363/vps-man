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
