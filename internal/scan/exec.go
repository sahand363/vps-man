package scan

import (
	"context"
	"os/exec"
	"time"
)

func have(bin string) bool { _, err := exec.LookPath(bin); return err == nil }

func run(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	return string(out), err
}
