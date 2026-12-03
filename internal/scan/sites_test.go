package scan

import (
	"os"
	"path/filepath"
	"testing"
)

const nginxConf = `
server {
    listen 80;
    server_name blog.example.com www.blog.example.com; # comment
    return 301 https://$host$request_uri;
}
server {
    listen 443 ssl http2;
    server_name blog.example.com;
    root %ROOT%;
    ssl_certificate /etc/letsencrypt/live/blog/fullchain.pem;
    location ~ \.php$ {
        fastcgi_pass unix:/run/php/php8.2-fpm.sock;
    }
}
`

func TestNginxBlocksAndWordPress(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "wp-config.php"), []byte(`<?php define( 'DB_NAME', 'wpdb' );`), 0o644)
	os.MkdirAll(filepath.Join(root, "wp-includes"), 0o755)
	os.WriteFile(filepath.Join(root, "wp-includes/version.php"), []byte(`<?php $wp_version = '6.7.1';`), 0o644)
	src := stripComments(replace(nginxConf, "%ROOT%", root))
	blocks := splitBlocks(src, "server")
	if len(blocks) != 2 {
		t.Fatalf("want 2 blocks, got %d", len(blocks))
	}
	s := Site{Server: "nginx", Root: first(reRoot, blocks[1]), FastCGI: first(reFcgi, blocks[1])}
	fingerprint(&s, nil)
	if s.Type != "WordPress" || s.Version != "6.7.1" || s.Database != "wpdb" {
		t.Fatalf("bad fingerprint: %+v", s)
	}
	if s.Stack[0] != "PHP 8.2-FPM" {
		t.Fatalf("stack: %v", s.Stack)
	}
}

func TestParseHexAddr(t *testing.T) {
	ip, port := parseHexAddr("0100007F:1F90")
	if ip != "127.0.0.1" || port != 8080 {
		t.Fatal(ip, port)
	}
}

func replace(s, a, b string) string {
	for i := 0; i+len(a) <= len(s); i++ {
		if s[i:i+len(a)] == a {
			return s[:i] + b + s[i+len(a):]
		}
	}
	return s
}
