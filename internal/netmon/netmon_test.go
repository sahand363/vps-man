package netmon

import (
	"net"
	"testing"
)

const ssOut = `ESTAB 0      0      10.0.0.5:22    203.0.113.9:51234 users:(("sshd",pid=1234,fd=4),("sshd",pid=1200,fd=4)) timer:(keepalive,119min,0) ino:23456 sk:1 cgroup:/system.slice/ssh.service <->
	 cubic wscale:7,7 rto:212 rtt:11.1/5.2 mss:1448 cwnd:10 bytes_sent:56789 bytes_acked:56700 bytes_received:4321 segs_out:100 segs_in:90 send 10.4Mbps
ESTAB 0      0      [::ffff:10.0.0.5]:443    [::ffff:198.51.100.7]:40000 users:(("nginx",pid=900,fd=12)) ino:777 sk:2 <->
	 cubic bytes_acked:1000 bytes_received:2000 segs_out:10
ESTAB 0      0      127.0.0.1:41000    127.0.0.1:3306 users:(("php-fpm8.2",pid=50,fd=9)) ino:778 sk:3 <->
	 cubic bytes_sent:999999 bytes_received:999999
TIME-WAIT 0 0 10.0.0.5:443 198.51.100.8:40001 timer:(timewait,50sec,0) ino:0 sk:4
ESTAB 0      0      172.17.0.2:5000    172.17.0.1:39000 users:(("python3",pid=70,fd=3)) ino:779 sk:5 <->
	 cubic bytes_sent:5 bytes_received:5
`

func TestParseSS(t *testing.T) {
	_, bridge, _ := net.ParseCIDR("172.17.0.0/16")
	st := &state{internal: append(internalNets(), bridge)}
	got := parseSS(ssOut, "host", st.isInternal)
	if len(got) != 2 {
		t.Fatalf("want 2 internet sockets, got %d: %+v", len(got), got)
	}
	if got[0].prog != "sshd" || got[0].pid != 1234 || got[0].rx != 4321 || got[0].tx != 56789 {
		t.Errorf("sshd: %+v", got[0])
	}
	if got[1].prog != "nginx" || got[1].rx != 2000 || got[1].tx != 1000 { // falls back to bytes_acked
		t.Errorf("nginx: %+v", got[1])
	}
}

func TestHostOf(t *testing.T) {
	for in, want := range map[string]string{"10.0.0.5:22": "10.0.0.5", "[::ffff:1.2.3.4]:443": "1.2.3.4", "[fe80::1%eth0]:22": "fe80::1", "*:*": ""} {
		ip := hostOf(in)
		if (ip == nil && want != "") || (ip != nil && ip.String() != want) {
			t.Errorf("%s → %v", in, ip)
		}
	}
}
