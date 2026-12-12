APP := hout-vless
VERSION := 0.1.0
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test test-race build-linux-amd64 build-linux-arm64 clean

build:
	go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(APP) ./cmd/hout-vless

build-linux-amd64:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(APP)-linux-amd64 ./cmd/hout-vless

build-linux-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(APP)-linux-arm64 ./cmd/hout-vless

test:
	go test -v ./...

test-race:
	go test -v -race ./...

clean:
	rm -rf dist
