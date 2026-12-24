.PHONY: all full help fmt fix lint vuln build builder test test-js test-browser \
	coverage coverage-html benchmark bench coredns container dist \
	install-tools version clean

GO       ?= go
GOOS     ?= $(shell $(GO) env GOOS)
GOARCH   ?= $(shell $(GO) env GOARCH)
BINARY   := cmd/builder/builder
CMD      := ./cmd/builder
PKGS     := ./...
COVERPKG := ./...
FMT_DIRS := .
DATE     ?= $(shell date +%FT%T%z)
VERSION  ?= $(shell git describe --tags --always --dirty --match=v* 2>/dev/null || cat .version 2>/dev/null || echo dev)
LDFLAGS  := -X main.version=$(VERSION)

DIST     := dist
DIST_NAME := noads-$(VERSION)-$(GOOS)-$(GOARCH)
DIST_PKG := $(DIST)/$(DIST_NAME)
BENCH    ?= .

COREDNS_VERSION    ?= $(shell $(GO) list -m -f '{{.Version}}' github.com/coredns/coredns 2>/dev/null || awk '/github.com\/coredns\/coredns/ {print $$2; exit}' go.mod)
COREDNS_PLUGIN_CFG ?= contrib/docker/plugin.cfg

CONTAINER_CMD   ?= $(shell command -v podman 2>/dev/null || command -v docker 2>/dev/null || echo podman)
CONTAINER_IMAGE ?= noads
CONTAINER_TAG   ?= $(CONTAINER_IMAGE):$(VERSION)
CONTAINER_OPTS  ?=

# Verbosity:
#   V=0 (default): one status line per operation; command output shown only on error.
#   V=1:           status lines + standard tool output (e.g. package test summaries).
#   V=2:           echoed commands + verbose flags (-v).
VERBOSE  ?= 0
V        ?= $(VERBOSE)
ifeq ($(V),0)
Q        := @
RUN      := @quiet() { out=$$("$$@" 2>&1) || { printf '%s\n' "$$out" >&2; exit 1; }; }; quiet
TEST_V   :=
VULN_V   :=
else ifeq ($(V),1)
Q        := @
RUN      := @
TEST_V   :=
VULN_V   :=
else
Q        :=
RUN      :=
TEST_V   := -v
VULN_V   := -show verbose
endif

# Tool discovery (PATH -> GOPATH/bin -> ~/go/bin)
GOBIN       := $(shell $(GO) env GOPATH)/bin
find_tool    = $(or $(shell command -v $(1) 2>/dev/null),$(wildcard $(GOBIN)/$(1)),$(wildcard $(HOME)/go/bin/$(1)))
REVIVE      := $(call find_tool,revive)
STATICCHECK := $(call find_tool,staticcheck)
GOVULNCHECK := $(call find_tool,govulncheck)

define require_tool
	@if [ -z "$(1)" ] || [ ! -x "$(1)" ]; then \
		echo "Error: $(2) not found (run 'make install-tools')" >&2; \
		exit 1; \
	fi
endef

all: fix fmt lint build test ## Run fix, fmt, lint, build, and test

full: clean fix fmt lint vuln build test test-js coverage benchmark ## Clean and run all checks including vuln, JS tests, coverage, and benchmarks

help: ## Show available targets
	@echo "Usage: make [target] [V=0|1|2]"
	@grep -hE '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  %-18s %s\n", $$1, $$2}'

fmt: ## Format source files with gofmt
	@echo "Formatting..."
	$(RUN) gofmt -w $(FMT_DIRS)

fix: ## Modernize Go code with go fix
	@echo "Fixing..."
	$(RUN) $(GO) fix $(PKGS)

lint: ## Run go vet, revive, and staticcheck
	$(call require_tool,$(REVIVE),revive)
	$(call require_tool,$(STATICCHECK),staticcheck)
	@echo "Linting..."
	$(RUN) $(GO) vet $(PKGS)
	$(RUN) "$(REVIVE)" -set_exit_status $(PKGS)
	$(RUN) "$(STATICCHECK)" $(PKGS)

vuln: ## Check for vulnerabilities with govulncheck
	$(call require_tool,$(GOVULNCHECK),govulncheck)
	@echo "Checking vulnerabilities..."
	$(RUN) "$(GOVULNCHECK)" $(VULN_V) $(PKGS)

build: builder ## Build the project

builder: ## Build the blocklist builder (cmd/builder/builder)
	@echo "Building..."
	$(RUN) $(GO) build -ldflags "$(LDFLAGS)" -o $(BINARY) $(CMD)

test: ## Run unit tests with race detector
	@echo "Running tests..."
	$(RUN) $(GO) test -race $(TEST_V) $(PKGS)

# Web UI tests in headless Chrome or Chromium (NOADS_CHROME=/path if it is
# not on PATH; skipped without one).
test-js: ## Run web UI tests in headless Chrome/Chromium
	@echo "Running JS tests..."
	$(RUN) $(GO) test -tags browser -run Browser -count=1 $(TEST_V) .

test-browser: test-js

coverage: ## Run tests with coverage summary (coverage.out)
	@echo "Generating coverage..."
	$(RUN) $(GO) test -coverprofile=coverage.out -covermode=atomic -coverpkg=$(COVERPKG) $(PKGS)
	@$(GO) tool cover -func=coverage.out | $(if $(filter 0,$(V)),tail -n 1,cat)

coverage-html: coverage ## Generate HTML coverage report (coverage.html)
	@echo "Generating coverage HTML..."
	@$(GO) tool cover -html=coverage.out -o coverage.html

benchmark: ## Run benchmarks
	@echo "Running benchmarks..."
	$(Q) $(GO) test -bench=$(BENCH) -benchmem -run='^$$' $(TEST_V) $(PKGS)

bench: benchmark

coredns: ## Build CoreDNS with noads
	@echo "Building CoreDNS $(COREDNS_VERSION) with noads..."
	@TMPDIR=$$(mktemp -d) && \
	trap 'rm -rf "$$TMPDIR"' EXIT && \
	git clone --depth 1 --branch $(COREDNS_VERSION) https://github.com/coredns/coredns.git "$$TMPDIR/coredns" && \
	cd "$$TMPDIR/coredns" && \
	$(GO) mod edit -replace github.com/gonzalop/noads="$(CURDIR)" && \
	cp "$(CURDIR)/$(COREDNS_PLUGIN_CFG)" plugin.cfg && \
	$(GO) generate coredns.go && \
	$(GO) get github.com/gonzalop/noads && \
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) $(GO) build -ldflags="-s -w -X github.com/gonzalop/noads.Version=$(VERSION)" -o "$(CURDIR)/coredns" && \
	echo "CoreDNS built at $(CURDIR)/coredns"

container: ## Build container image
	@echo "Building container $(CONTAINER_TAG) using $(CONTAINER_CMD)..."
	$Q $(CONTAINER_CMD) build $(CONTAINER_OPTS) --build-arg VERSION=$(VERSION) -t $(CONTAINER_TAG) -t $(CONTAINER_IMAGE):latest .

# Tarball with CoreDNS, builder binary, systemd units and install.sh.
dist: coredns ## Package release tarball into dist/
	@echo "Packaging $(DIST)/$(DIST_NAME).tar.gz..."
	$Q rm -rf $(DIST)
	$Q mkdir -p $(DIST_PKG)/bin $(DIST_PKG)/systemd
	$(RUN) env CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) $(GO) build -ldflags "-s -w $(LDFLAGS)" -o $(DIST_PKG)/bin/noads-builder ./cmd/builder
	$Q cp ./coredns $(DIST_PKG)/bin/coredns
	$Q cp contrib/systemd/noads-builder.service contrib/systemd/noads-builder.timer contrib/systemd/noads-builder.path contrib/systemd/noads-container.service contrib/systemd/coredns.service $(DIST_PKG)/systemd/
	$Q cp contrib/Corefile.example $(DIST_PKG)/
	$Q cp contrib/docker/hosts $(DIST_PKG)/hosts.example
	$Q cp contrib/noads.env.example $(DIST_PKG)/
	$Q cp LICENSE LICENSE-COREDNS $(DIST_PKG)/
	$Q install -m 0755 contrib/install.sh $(DIST_PKG)/install.sh
	$Q tar -C $(DIST) -czf $(DIST)/$(DIST_NAME).tar.gz $(DIST_NAME)
	$Q rm -rf $(DIST_PKG)
	@echo "Created $(DIST)/$(DIST_NAME).tar.gz"

install-tools: ## Install revive, staticcheck, and govulncheck
	@echo "Installing tools..."
	$(RUN) $(GO) install github.com/mgechev/revive@latest
	$(RUN) $(GO) install honnef.co/go/tools/cmd/staticcheck@latest
	$(RUN) $(GO) install golang.org/x/vuln/cmd/govulncheck@latest

version: ## Show current version
	@echo "$(VERSION)"

clean: ## Remove build and test artifacts
	@echo "Cleaning..."
	$Q rm -rf $(BINARY) cover.out coverage.out coverage.html coverage.txt coredns $(DIST) *.test
