package config

import (
	"crypto/rand"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
)

// Dir can be overridden with VPSMAN_DIR (handy for local development).
var (
	Dir  = envOr("VPSMAN_DIR", "/etc/vps-man")
	File = Dir + "/config.json"
)

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

const (
	BackupDir  = "/var/backups/vps-man"
	BinaryPath = "/usr/local/bin/vps-man"
	UnitPath   = "/etc/systemd/system/vps-man.service"
	UnitName   = "vps-man.service"
)

type Config struct {
	Username string `json:"username"`
	PassHash string `json:"pass_hash"` // pbkdf2-sha256$iter$salt$hash
	Port     int    `json:"port"`
	BasePath string `json:"base_path"` // secret path, e.g. "k3Jd9sLq2mXa"
	Listen   string `json:"listen"`    // bind address, default 0.0.0.0
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
	Domain   string `json:"domain,omitempty"`
}

func Load() (*Config, error) {
	b, err := os.ReadFile(File)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	if c.Listen == "" {
		c.Listen = "0.0.0.0"
	}
	return &c, nil
}

func (c *Config) Save() error {
	if err := os.MkdirAll(Dir, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	tmp := filepath.Join(Dir, ".config.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, File)
}

func RandomString(n int) string {
	const a = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	out := make([]byte, n)
	for i := range out {
		x, _ := rand.Int(rand.Reader, big.NewInt(int64(len(a))))
		out[i] = a[x.Int64()]
	}
	return string(out)
}

func RandomPort() int {
	x, _ := rand.Int(rand.Reader, big.NewInt(40000))
	return 20000 + int(x.Int64())
}
