# Makefile for ghcompliance

BINARY_NAME := ghcompliance
MODULE := github.com/chainguard-sandbox/ghcompliance
BINDIR := bin

# Version from git
GIT_VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
GIT_HASH := $(shell git rev-parse HEAD 2>/dev/null || echo "unknown")
BUILD_DATE := $(shell date -u "+%Y-%m-%dT%H:%M:%SZ")

VERSION_PKG := $(MODULE)/internal/version
LDFLAGS := -X $(VERSION_PKG).Version=$(GIT_VERSION) \
           -X $(VERSION_PKG).GitCommit=$(GIT_HASH) \
           -X $(VERSION_PKG).BuildDate=$(BUILD_DATE)

.PHONY: help
help:  ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'

##
## Build
##

.PHONY: build
build: $(BINDIR)/$(BINARY_NAME)  ## Build binary

$(BINDIR)/$(BINARY_NAME): $(shell find . -name '*.go' 2>/dev/null)
	@mkdir -p $(BINDIR)
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $@ ./cmd/ghcompliance

.PHONY: install
install: build  ## Install binary to $$GOPATH/bin
	cp $(BINDIR)/$(BINARY_NAME) $(shell go env GOPATH)/bin/

##
## Testing
##

.PHONY: test
test:  ## Run tests with race detection
	go test -race -cover ./...

.PHONY: test-read
test-read:  ## Run live read tests (requires GH_TOKEN)
	@test -n "$(GH_TOKEN)" || (echo "Error: GH_TOKEN not set" && exit 1)
	go test -tags=read -race -cover -v ./...

.PHONY: test-coverage
test-coverage:  ## Generate coverage report
	go test -race -coverprofile=coverage.out -covermode=atomic ./...
	@echo "Coverage report: coverage.out"
	@go tool cover -func=coverage.out | tail -1

.PHONY: test-verbose
test-verbose:  ## Run tests with verbose output
	go test -race -cover -v ./...

##
## Code Quality
##

.PHONY: fmt
fmt:  ## Format code
	gofmt -w $$(find . -name '*.go' -not -path "./vendor/*")
	goimports -w -local $(MODULE) $$(find . -name '*.go' -not -path "./vendor/*")

.PHONY: checkfmt
checkfmt:  ## Check code formatting
	@test -z "$$(gofmt -l $$(find . -name '*.go' -not -path "./vendor/*"))" || \
		(echo "Error: code not formatted. Run 'make fmt'" && \
		 gofmt -l $$(find . -name '*.go' -not -path "./vendor/*") && exit 1)

.PHONY: lint
lint:  ## Run linters
	golangci-lint run

.PHONY: vet
vet:  ## Run go vet
	go vet ./...

.PHONY: vulncheck
vulncheck:  ## Check for vulnerabilities
	govulncheck ./...

.PHONY: nilaway
nilaway:  ## Check for nil pointer issues
	nilaway ./...

.PHONY: trivy
trivy:  ## Scan with trivy
	trivy fs --severity HIGH,CRITICAL .

.PHONY: check
check: checkfmt vet lint test nilaway  ## Run all checks (fast)

.PHONY: check-full
check-full: check vulncheck  ## Run all checks including vulncheck

##
## Dependencies
##

.PHONY: tidy
tidy:  ## Tidy go.mod
	go mod tidy

.PHONY: verify
verify:  ## Verify dependencies
	go mod verify

.PHONY: download
download:  ## Download dependencies
	go mod download

##
## Development
##

.PHONY: run
run:  ## Run application (use ARGS="...")
	go run ./cmd/ghcompliance $(ARGS)

.PHONY: scan
scan:  ## Run compliance scan (requires GH_TOKEN, ORG)
	@test -n "$(GH_TOKEN)" || (echo "Error: GH_TOKEN not set" && exit 1)
	@test -n "$(ORG)" || (echo "Error: ORG not set. Use: make scan ORG=myorg" && exit 1)
	go run ./cmd/ghcompliance scan --org $(ORG) --policy examples/policies/org-defaults.yaml

##
## Setup
##

.PHONY: setup-golangci-lint
setup-golangci-lint:  ## Install golangci-lint
	go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.12.2

.PHONY: setup-goimports
setup-goimports:  ## Install goimports
	go install golang.org/x/tools/cmd/goimports@latest

.PHONY: setup-nilaway
setup-nilaway:  ## Install nilaway
	go install go.uber.org/nilaway/cmd/nilaway@latest

.PHONY: setup-govulncheck
setup-govulncheck:  ## Install govulncheck
	go install golang.org/x/vuln/cmd/govulncheck@latest

.PHONY: setup
setup: setup-golangci-lint setup-goimports setup-nilaway setup-govulncheck  ## Install all dev tools

.PHONY: dev
dev: setup download  ## Complete dev setup

##
## Cleanup
##

.PHONY: clean
clean:  ## Clean build artifacts
	rm -rf $(BINDIR) coverage.out

##
## Information
##

.PHONY: version
version:  ## Show version info
	@echo "Version:    $(GIT_VERSION)"
	@echo "Commit:     $(GIT_HASH)"
	@echo "Build Date: $(BUILD_DATE)"

.DEFAULT_GOAL := help
