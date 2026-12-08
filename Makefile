# Build, test and run the platform. Every target uses the local Go
# toolchain (GOTOOLCHAIN=local): the build never downloads another one.
export GOTOOLCHAIN := local

GO      ?= go
BIN     ?= bin
PKG     := github.com/Praximations/cloudflare
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X $(PKG)/internal/connector.Version=$(VERSION)
# Parallel test binaries of the race run (the race detector is memory hungry).
RACE_P  ?= 2

.PHONY: all build test race vet fmt archtest e2e replay cover dev clean

all: fmt vet archtest test build

## build: static binary in $(BIN)/platform with the version and commit stamped in
build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(BIN)/platform ./cmd/platform

## test: every test
test:
	$(GO) test -count=1 ./...

## race: every test under the race detector
race:
	$(GO) test -race -p $(RACE_P) -count=1 ./...

## vet: go vet
vet:
	$(GO) vet ./...

## fmt: fail when a file needs gofmt
fmt:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

## archtest: the import rules and the no-panic rule of the data plane
archtest:
	$(GO) test -count=1 ./internal/archtest

## e2e: the end-to-end tests (in-process platform on loopback ports)
e2e:
	$(GO) test -race -count=1 ./internal/e2e/...

## replay: the incident replays (internal/replay); report in $(BIN)/replay-report.md
replay:
	@mkdir -p $(BIN)
	REPLAY_REPORT=$(abspath $(BIN))/replay-report.md $(GO) test -race -count=1 -v -run TestReplay ./internal/replay/...
	@echo "report: $(BIN)/replay-report.md"

## cover: coverage profile in $(BIN)/cover.out and the total
cover:
	@mkdir -p $(BIN)
	$(GO) test -count=1 -coverprofile=$(BIN)/cover.out ./...
	$(GO) tool cover -func=$(BIN)/cover.out | tail -n 1

## dev: run the control plane and one edge locally (state in .platform-dev)
dev:
	$(GO) run ./cmd/platform dev

## clean: remove build outputs (not the dev state in .platform-dev)
clean:
	rm -rf $(BIN)
