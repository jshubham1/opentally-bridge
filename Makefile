VERSION ?= 1.0.2
DIST_DIR ?= dist
GO ?= go

VERSION_PKG := github.com/opentally/opentally-bridge/internal/config.AgentVersion
LDFLAGS_COMMON := -s -w -X $(VERSION_PKG)=$(VERSION)
# Keep standard Go symbol/PCLNTAB metadata on Windows (no -s -w) to minimize ML AV false positives.
LDFLAGS_WINDOWS := -H=windowsgui -X $(VERSION_PKG)=$(VERSION)
WINRES_SYSO := cmd/opentally-bridge/rsrc_windows_amd64.syso

MOCK_ADDR ?= 127.0.0.1:9000
MOCK_MODE ?= prime
MOCK_COMPANY ?= Demo Hardware Pvt Ltd
MOCK_DATA_DIR ?= .mocktally-data

.PHONY: help vet test test-race winres build-local build-windows verify-windows mock-tally checksums clean

help:
	@echo "OpenTally Bridge Makefile targets:"
	@echo "  make vet            Run go vet across all packages"
	@echo "  make test           Run pure-Go unit & E2E tests (CGO_ENABLED=0)"
	@echo "  make test-race      Run tests with the Go race detector"
	@echo "  make winres         Generate embedded Windows PE resources ($(WINRES_SYSO))"
	@echo "  make build-local    Build opentally-bridge & mocktally-server for current OS"
	@echo "  make build-windows  Cross-compile hardened Windows amd64 dist/opentally-bridge.exe"
	@echo "  make verify-windows Verify PE resources & vendor-neutrality of dist/opentally-bridge.exe"
	@echo "  make mock-tally     Launch local Mock Tally Server (MOCK_ADDR, MOCK_MODE, MOCK_COMPANY, MOCK_DATA_DIR)"
	@echo "  make checksums      Generate dist/SHA256SUMS.txt for release binaries in dist/"
	@echo "  make clean          Remove dist/ and .mocktally-data/"

vet:
	$(GO) vet ./...

test:
	CGO_ENABLED=0 $(GO) test -count=1 ./...

test-race:
	$(GO) test -race -count=1 ./...

winres:
	CGO_ENABLED=0 $(GO) run ./cmd/genwinres -version "$(VERSION)" -out "$(WINRES_SYSO)"

build-local:
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS_COMMON)" -o $(DIST_DIR)/opentally-bridge ./cmd/opentally-bridge
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS_COMMON)" -o $(DIST_DIR)/mocktally-server ./cmd/mocktally-server

build-windows: winres
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -trimpath -ldflags="$(LDFLAGS_WINDOWS)" -o $(DIST_DIR)/opentally-bridge.exe ./cmd/opentally-bridge
	CGO_ENABLED=0 $(GO) run ./cmd/genwinres -verify $(DIST_DIR)/opentally-bridge.exe

verify-windows:
	CGO_ENABLED=0 $(GO) run ./cmd/genwinres -verify $(DIST_DIR)/opentally-bridge.exe

mock-tally:
	$(GO) run ./cmd/mocktally-server --addr "$(MOCK_ADDR)" --mode "$(MOCK_MODE)" --company "$(MOCK_COMPANY)" --data-dir "$(MOCK_DATA_DIR)"

checksums:
	@mkdir -p $(DIST_DIR)
	@cd $(DIST_DIR) && { \
		files=$$(ls -1 *.exe 2>/dev/null || true); \
		if [ -z "$$files" ]; then \
			echo "error: no .exe artifacts found in $(DIST_DIR)/; run 'make build-windows' first" >&2; \
			exit 1; \
		fi; \
		if command -v sha256sum >/dev/null 2>&1; then \
			sha256sum $$files > SHA256SUMS.txt; \
		else \
			shasum -a 256 $$files > SHA256SUMS.txt; \
		fi; \
	}
	@cat $(DIST_DIR)/SHA256SUMS.txt

clean:
	rm -rf $(DIST_DIR) .mocktally-data
