VERSION:=0.1.0
TAG:=v$(VERSION)

COVEROUT = cover.out
GOFMTCHECK = test -z `gofmt -l -s -w *.go | tee /dev/stderr`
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

builder:
	@(cd cmd/builder && go build)

count:
	@(cd cmd/count && go build)

.PHONY: clean
clean:
	@rm -vf cmd/builder/builder cmd/count/count cover.out

.PHONY: benchmark
benchmark:
	@echo go test -bench=. -benchmem -run=^$ -v ./...
	@go test -bench=. -benchmem -run=^$ -v ./...
