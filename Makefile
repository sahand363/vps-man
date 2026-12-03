VERSION ?= $(shell git describe --tags --always 2>/dev/null || echo v0.1.0-dev)
LDFLAGS = -s -w -X github.com/sahand363/vps-man/internal/version.Version=$(VERSION)

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/vps-man ./cmd/vps-man

release:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/vps-man-linux-amd64 ./cmd/vps-man
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/vps-man-linux-arm64 ./cmd/vps-man

test:
	go vet ./... && go test ./...

.PHONY: build release test
