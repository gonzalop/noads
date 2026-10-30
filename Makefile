VERSION ?= $(shell git describe --tags --always --dirty --match=v* 2>/dev/null || cat .version 2>/dev/null || echo dev)
LDFLAGS := -X main.version=$(VERSION)

DIST := dist
DIST_PKG := $(DIST)/noads-builder-$(VERSION)

COVEROUT = cover.out
GOFMTCHECK = test -z `gofmt -l -s -w . | tee /dev/stderr`
GOTEST = go test -v
COVER = $(GOTEST) -coverprofile=$(COVEROUT) -covermode=atomic -race ./...

all: fmt builder test

.PHONY: fmt
fmt:
	@echo "Checking format..."
	@$(GOFMTCHECK)

.PHONY: test
test:
	@echo "Running tests..."
	@$(COVER)

# Web UI tests in headless Chrome or Chromium (NOADS_CHROME=/path if it is
# not on PATH; skipped without one).
.PHONY: test-browser
test-browser:
	@echo "Running browser tests..."
	@go test -tags browser -run Browser -count=1 -v .

builder:
	@(cd cmd/builder && go build -ldflags "$(LDFLAGS)")

COREDNS_VERSION ?= $(shell go list -m -f '{{.Version}}' github.com/coredns/coredns 2>/dev/null || awk '/github.com\/coredns\/coredns/ {print $$2; exit}' go.mod)
COREDNS_PLUGIN_CFG ?= contrib/docker/plugin.cfg

.PHONY: coredns
coredns:
	@echo "Building CoreDNS $(COREDNS_VERSION) with noads..."
	@TMPDIR=$$(mktemp -d) && \
	trap 'rm -rf "$$TMPDIR"' EXIT && \
	git clone --depth 1 --branch $(COREDNS_VERSION) https://github.com/coredns/coredns.git "$$TMPDIR/coredns" && \
	cd "$$TMPDIR/coredns" && \
	go mod edit -replace github.com/gonzalop/noads="$(CURDIR)" && \
	cp "$(CURDIR)/$(COREDNS_PLUGIN_CFG)" plugin.cfg && \
	go generate coredns.go && \
	go get github.com/gonzalop/noads && \
	CGO_ENABLED=0 go build -ldflags="-s -w -X github.com/gonzalop/noads.Version=$(VERSION)" -o "$(CURDIR)/coredns" && \
	echo "CoreDNS built at $(CURDIR)/coredns"

CONTAINER_CMD ?= $(shell command -v podman 2>/dev/null || command -v docker 2>/dev/null || echo podman)
CONTAINER_IMAGE ?= noads
CONTAINER_TAG ?= $(CONTAINER_IMAGE):$(VERSION)
CONTAINER_OPTS ?=

.PHONY: container
container:
	@echo "Building container $(CONTAINER_TAG) using $(CONTAINER_CMD)..."
	$(CONTAINER_CMD) build $(CONTAINER_OPTS) --build-arg VERSION=$(VERSION) -t $(CONTAINER_TAG) -t $(CONTAINER_IMAGE):latest .

# Tarball with CoreDNS, builder binary, systemd units and install.sh.
.PHONY: dist
dist: coredns
	@echo "Packaging $(DIST)/noads-builder-$(VERSION).tar.gz..."
	@rm -rf $(DIST)
	@mkdir -p $(DIST_PKG)/bin $(DIST_PKG)/systemd
	@go build -ldflags "$(LDFLAGS)" -o $(DIST_PKG)/bin/noads-builder ./cmd/builder
	@cp ./coredns $(DIST_PKG)/bin/coredns
	@cp contrib/systemd/noads-builder.service contrib/systemd/noads-builder.timer contrib/systemd/noads-builder.path contrib/systemd/noads-container.service contrib/systemd/coredns.service $(DIST_PKG)/systemd/
	@cp contrib/Corefile.example $(DIST_PKG)/
	@cp contrib/docker/hosts $(DIST_PKG)/hosts.example
	@cp contrib/noads.env.example $(DIST_PKG)/
	@install -m 0755 contrib/install.sh $(DIST_PKG)/install.sh
	@tar -C $(DIST) -czf $(DIST)/noads-builder-$(VERSION).tar.gz noads-builder-$(VERSION)
	@rm -rf $(DIST_PKG)
	@echo "Created $(DIST)/noads-builder-$(VERSION).tar.gz"

.PHONY: clean
clean:
	@rm -vf cmd/builder/builder cover.out coredns
	@rm -rf $(DIST)

.PHONY: benchmark
benchmark:
	@echo go test -bench=. -benchmem -run=^$ -v ./...
	@go test -bench=. -benchmem -run=^$ -v ./...
