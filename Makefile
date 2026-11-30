.PHONY: build test clean docker dist unittest lint fuzz-smoke

# change the following boolean flag to enable or disable the Full RELRO (RELocation Read Only) for linux ELF (Executable and Linkable Format) binaries
ENABLE_FULL_RELRO=true
# change the following boolean flag to enable or disable PIE for linux binaries which is needed for ASLR (Address Space Layout Randomization) on Linux, the ASLR support on Windows is enabled by default
ENABLE_PIE=true

ARCH=$(shell uname -m)

MICROSERVICES=cmd/device-melsec/device-melsec
.PHONY: $(MICROSERVICES)

VERSION=$(shell cat ./VERSION 2>/dev/null || echo 0.0.0)
# SDKVERSION: the EdgeX Device SDK this service is built on; VERSION is the service release
SDKVERSION=4.1.0-dev
DOCKER_TAG=$(VERSION)-dev

ifeq ($(ENABLE_FULL_RELRO), true)
	ENABLE_FULL_RELRO_GOFLAGS = -bindnow
endif

GOFLAGS=-ldflags "-X github.com/edgexfoundry/device-sdk-go/v4.Version=$(VERSION) \
                  -X github.com/edgexfoundry/device-sdk-go/v4/internal/common.SDKVersion=$(SDKVERSION) \
                  $(ENABLE_FULL_RELRO_GOFLAGS)" -trimpath -mod=readonly

GOTESTFLAGS?=-race
GOLANGCI_LINT_VERSION=v2.14.0

GIT_SHA=$(shell git rev-parse HEAD 2>/dev/null || echo none)

ifeq ($(ENABLE_PIE), true)
	GOFLAGS += -buildmode=pie
endif

build: $(MICROSERVICES)

tidy:
	go mod tidy

# CGO is enabled by default and cause docker builds to fail due to no gcc,
# but is required for test with -race, so must disable it for the builds only
cmd/device-melsec/device-melsec:
	CGO_ENABLED=0  go build -tags include_nats_messaging $(GOFLAGS) -o $@ ./cmd/device-melsec

docker:
	docker build -f cmd/device-melsec/Dockerfile --label "git_sha=$(GIT_SHA)" \
		-t device-melsec:$(VERSION) -t device-melsec:latest .

# Release packages in dist/: binary + config tarball, source tarball, saved Docker image, SHA256SUMS.
dist: cmd/device-melsec/device-melsec docker
	rm -rf dist && mkdir -p dist/device-melsec-$(VERSION)
	cp -r cmd/device-melsec/device-melsec cmd/device-melsec/res cmd/device-melsec/samples \
		cmd/device-melsec/Attribution.txt LICENSE dist/device-melsec-$(VERSION)/
	cp -r README.md CHANGELOG.md docs dist/device-melsec-$(VERSION)/
	tar -C dist -czf dist/device-melsec-$(VERSION)-linux-$(ARCH).tar.gz device-melsec-$(VERSION)
	rm -rf dist/device-melsec-$(VERSION)
	tar --exclude=./dist --exclude=./.git --exclude=./.manuals --exclude=./coverage.out --exclude=./cmd/device-melsec/device-melsec \
		--transform 's|^\./|device-melsec-$(VERSION)/|' -czf dist/device-melsec-$(VERSION)-src.tar.gz .
	docker save device-melsec:$(VERSION) | gzip > dist/device-melsec-$(VERSION)-docker.tar.gz
	cd dist && sha256sum *.tar.gz > SHA256SUMS


unittest:
	go test $(GOTESTFLAGS) -coverprofile=coverage.out ./...

lint:
	@which golangci-lint >/dev/null || echo "WARNING: go linter not installed. To install, run make install-lint"
	@if [ "z${ARCH}" = "zx86_64" ] && which golangci-lint >/dev/null ; then golangci-lint run --config .golangci.yml ; else echo "WARNING: Linting skipped (not on x86_64 or linter not installed)"; fi

install-lint:
	curl -sSfL https://raw.githubusercontent.com/golangci/golangci-lint/$(GOLANGCI_LINT_VERSION)/install.sh | sh -s -- -b $$(go env GOPATH)/bin $(GOLANGCI_LINT_VERSION)

test: unittest lint
	GO111MODULE=on go vet ./...
	gofmt -l $$(find . -type f -name '*.go'| grep -v "/vendor/")
	[ "`gofmt -l $$(find . -type f -name '*.go'| grep -v "/vendor/")`" = "" ]
	./bin/test-attribution-txt.sh

FUZZTIME?=10s
FUZZ_SLMP=FuzzDecodeRequest FuzzDecodeResponse FuzzMessageLen FuzzParseDevice FuzzParseBody
FUZZ_MC1E=FuzzDecodeRequest FuzzDecodeResponse FuzzRequestLen FuzzParseAddress

# Short run of every MELSEC fuzz target; part of the release gate (docs/testing.md).
fuzz-smoke:
	set -e; for t in $(FUZZ_SLMP); do go test ./melsec/slmp/ -run '^$$' -fuzz "^$$t$$" -fuzztime $(FUZZTIME); done
	set -e; for t in $(FUZZ_MC1E); do go test ./melsec/mc1e/ -run '^$$' -fuzz "^$$t$$" -fuzztime $(FUZZTIME); done
	go test ./melsec/internal/blackbox/ -run '^$$' -fuzz '^FuzzSimHandle$$' -fuzztime $(FUZZTIME)
	go test ./melsec/internal/blackbox/ -run '^$$' -fuzz '^FuzzSimHandle1E$$' -fuzztime $(FUZZTIME)

clean:
	rm -f $(MICROSERVICES)

vendor:
	go mod vendor
