# Airlock developer tasks. `make check` runs everything CI runs (CODE-TOOL-5).

SHELL      := /bin/bash
GO         ?= go
BIN        := $(CURDIR)/bin
MODULE     := github.com/michaelwinser/airlock
BINARIES   := airlock-cp airlock-edge airlockctl airlock-clamav
VERSION    ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT     ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS    := -s -w -X $(MODULE)/internal/shared/buildinfo.Version=$(VERSION) \
              -X $(MODULE)/internal/shared/buildinfo.Commit=$(COMMIT)

# Pinned tool versions. Bump deliberately, in their own commit.
GOLANGCI_LINT_VERSION := v2.16.0
GOVULNCHECK_VERSION   := v1.11.0
GO_LICENSES_VERSION   := v2.0.1
OAPI_CODEGEN_VERSION  := v2.9.0
SQLC_VERSION          := v1.32.0

# Engine pin: ENGINE_VERSION and ENGINE_IMAGE (ARCH-ENG-4).
include third_party/engine/VERSION
export ENGINE_IMAGE

# The PostgreSQL image for the dev stack and integration tests.
POSTGRES_IMAGE := postgres:17-alpine
export POSTGRES_IMAGE

# Stack upstream mode: fixtures (test/fixtureregistry; CI default) or public.
UPSTREAM ?= fixtures
COMPOSE  := docker compose -f deploy/compose/compose.yaml \
            $(if $(filter fixtures,$(UPSTREAM)),-f deploy/compose/compose.fixtures.yaml) \
            $(if $(CLAMAV),-f deploy/compose/compose.clamav.yaml)
# Stopping always names every file, so switching UPSTREAM leaves no orphans.
COMPOSE_ALL := docker compose -f deploy/compose/compose.yaml -f deploy/compose/compose.fixtures.yaml -f deploy/compose/compose.clamav.yaml

# CODE-DEP-3: licences Airlock may depend on.
ALLOWED_LICENSES := MIT,BSD-2-Clause,BSD-3-Clause,Apache-2.0,ISC,MPL-2.0
# Modules whose licence go-licenses cannot classify, each reviewed by hand
# and recorded in docs/licence-reviews.md. Add one only with an entry there.
LICENSE_REVIEWED := github.com/oapi-codegen/nullable

export CGO_ENABLED := 0

# Put the toolchain go.mod selects (GOTOOLCHAIN=auto may switch to it) first
# on PATH, so tools that run `go` themselves (govulncheck, go-licenses,
# golangci-lint) see the same version as the build.
GOROOT_BIN := $(shell $(GO) env GOROOT)/bin
export PATH := $(GOROOT_BIN):$(PATH)

.PHONY: all build test test-integration lint fmt fmt-check vet archtest webhooks \
        generate generate-check vuln licenses check tools clean help \
        up certs ctl-linux down reset ps logs requests logs-dump e2e compat bench demo demo-lint

all: check build

help: ## Show targets
	@grep -hE '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*## "}{printf "  %-18s %s\n",$$1,$$2}'

build: ## Build all binaries into bin/
	@for b in $(BINARIES); do \
		$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/$$b ./cmd/$$b || exit 1; \
	done

test: ## Unit tests with the race detector (-race needs cgo)
	CGO_ENABLED=1 $(GO) test -race -count=1 ./...

# A throwaway PostgreSQL for integration tests (ARCH-TEST-4); each test
# creates and drops its own database on it (internal/cp/postgres/pgtest).
TEST_PG      := airlock-test-postgres
TEST_PG_PORT ?= 55432
TEST_PG_URL  := postgres://airlock:airlock@127.0.0.1:$(TEST_PG_PORT)/postgres?sslmode=disable

test-integration: ## Tests tagged `integration`, against a throwaway PostgreSQL (needs Docker)
	@docker rm -f $(TEST_PG) >/dev/null 2>&1 || true
	@docker run -d --rm --name $(TEST_PG) -p 127.0.0.1:$(TEST_PG_PORT):5432 \
		-e POSTGRES_USER=airlock -e POSTGRES_PASSWORD=airlock $(POSTGRES_IMAGE) >/dev/null
	@for i in $$(seq 60); do docker exec $(TEST_PG) pg_isready -q -h 127.0.0.1 -U airlock && break; sleep 1; done
	AIRLOCK_TEST_DATABASE_URL='$(TEST_PG_URL)' CGO_ENABLED=1 $(GO) test -race -count=1 -tags integration ./...; \
		status=$$?; docker rm -f $(TEST_PG) >/dev/null; exit $$status

archtest: ## Import-rule architecture test (ARCH-LAYOUT-5)
	$(GO) test -count=1 ./internal/archtest/

vet: ## go vet
	$(GO) vet ./...

lint: tools ## golangci-lint
	$(BIN)/golangci-lint run ./...

fmt: tools ## Format code (gofumpt + goimports)
	$(BIN)/golangci-lint fmt ./...

fmt-check: tools ## Fail if code is not formatted
	@out="$$($(BIN)/golangci-lint fmt --diff ./...)"; \
	if [ -n "$$out" ]; then echo "$$out"; echo "run 'make fmt'"; exit 1; fi

generate: tools ## Regenerate code (api/, sqlc)
	PATH="$(BIN):$$PATH" $(GO) generate ./...

# Compares the tree before and after generating, so uncommitted work in
# progress does not trip the check; only changes made by `go generate` do.
generate-check: tools ## Fail if generated code is stale (ARCH-API-2)
	@before="$$(git status --porcelain=v1 -uall; git diff)"; \
	PATH="$(BIN):$$PATH" $(GO) generate ./... || exit 1; \
	after="$$(git status --porcelain=v1 -uall; git diff)"; \
	if [ "$$before" != "$$after" ]; then git status --short; echo "generated code is stale: run 'make generate' and commit"; exit 1; fi

vuln: tools ## govulncheck
	$(BIN)/govulncheck ./...

licenses: tools ## Dependency licence allowlist (CODE-DEP-3)
	$(BIN)/go-licenses check ./... --allowed_licenses=$(ALLOWED_LICENSES) $(addprefix --ignore=,$(LICENSE_REVIEWED))

check: fmt-check lint vet archtest test generate-check vuln licenses ## Everything CI runs

tools: $(BIN)/golangci-lint $(BIN)/govulncheck $(BIN)/go-licenses $(BIN)/oapi-codegen $(BIN)/sqlc ## Install pinned tools into bin/

$(BIN)/golangci-lint:
	GOBIN=$(BIN) $(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)

$(BIN)/govulncheck:
	GOBIN=$(BIN) $(GO) install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)

$(BIN)/go-licenses:
	GOBIN=$(BIN) $(GO) install github.com/google/go-licenses/v2@$(GO_LICENSES_VERSION)

$(BIN)/oapi-codegen:
	GOBIN=$(BIN) $(GO) install github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@$(OAPI_CODEGEN_VERSION)

# sqlc builds without cgo (CODE-TOOL-2), parsing SQL with its WebAssembly
# build of the PostgreSQL parser.
$(BIN)/sqlc:
	GOBIN=$(BIN) $(GO) install github.com/sqlc-dev/sqlc/cmd/sqlc@$(SQLC_VERSION)

up: certs ctl-linux ## Start the dev stack (UPSTREAM=fixtures|public; CLAMAV=1 adds ClamAV as the scanner) and wait until healthy
	$(COMPOSE) up -d --build --wait

certs: ## Create the dev stack's TLS CA and certificate if missing or near expiry
	$(GO) run ./test/devcert/cmd/devcert -dir deploy/compose/.certs

# The client containers configure themselves with airlockctl, as a CI job
# would, so they need a Linux build for the Docker host's architecture.
CTL_ARCH = $(shell docker version --format '{{.Server.Arch}}' 2>/dev/null || echo amd64)
ctl-linux: ## Build airlockctl for the dev stack's client containers
	GOOS=linux GOARCH=$(CTL_ARCH) $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o deploy/compose/.bin/airlockctl ./cmd/airlockctl

down: ## Stop the dev stack, keeping its volumes
	$(COMPOSE_ALL) down --remove-orphans

reset: ## Stop the dev stack and delete its volumes (engine cache, database)
	$(COMPOSE_ALL) down --volumes --remove-orphans

ps: ## Show stack containers
	$(COMPOSE) ps

logs: ## Follow stack logs
	$(COMPOSE) logs -f

requests: ## Follow the edge's request log (who fetched what)
	$(COMPOSE) exec edge tail -n 20 -f /var/log/airlock/requests.jsonl

webhooks: ## Print what the fixtures stack's webhook receiver got (docs/webhooks.md)
	@$(COMPOSE_ALL) exec -T fixtureregistry wget -q -O - http://127.0.0.1:8081/webhooks/

logs-dump: ## Print stack logs and exit (CI)
	$(COMPOSE) logs --no-color --timestamps

e2e: ## End-to-end scenarios against a running stack (make up first)
	E2E_UPSTREAM=$(UPSTREAM) $(GO) test -tags e2e -count=1 -timeout 30m -v ./test/e2e/

compat: ## The previous milestone's e2e suite with either plane upgraded (ARCH-TEST-5; test/compat/compat.sh)
	./test/compat/compat.sh

bench: ## Cache-hit latency the edge adds (M1 exit criterion; make up first)
	E2E_UPSTREAM=$(UPSTREAM) $(GO) test -tags e2e -count=1 -v -run TestCacheHitAddedLatency ./test/e2e/

M ?= 0
demo: ## Milestone acceptance demo, e.g. make demo M=0 (see demo/README.md)
	./demo/m$(M).sh

SHELLCHECK_IMAGE := koalaman/shellcheck:v0.11.0
demo-lint: ## shellcheck the demo and e2e client scripts (needs Docker)
	docker run --rm -v "$(CURDIR)":/mnt -w /mnt $(SHELLCHECK_IMAGE) -x demo/lib.sh demo/stack.sh demo/m[0-9]*.sh demo/mf[0-9]*.sh demo/m5/*.sh deploy/selfhost/airlock.sh deploy/selfhost/setup/*.sh test/e2e/clients/*.sh test/compat/compat.sh

clean: ## Remove build output and installed tools
	rm -rf ./bin
