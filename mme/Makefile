# MME releases may use component tags such as mme/v1.3.0.
VERSION ?= $(shell tag=$$(git describe --tags --match 'mme/v[0-9]*' --exact-match 2>/dev/null) && echo "$${tag#mme/v}" || cat VERSION)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null)
GO      ?= go
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT)
ARCHES  ?= amd64 arm64

.PHONY: all build test e2e load pool lab dist docker clean

all: test build

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/hyperion-mme ./cmd/hyperion-mme
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w" -o bin/hyperion-sim ./cmd/hyperion-sim

test:
	$(GO) vet ./...
	$(GO) test -race ./...

# End-to-end lab: real MME + built-in HSS + simulated eNodeBs/UEs + SGW stub.
e2e: build
	scripts/lab.sh e2e

load: build
	scripts/lab.sh load

# Two-MME pool (S10) plus an AMF stub (N26), with and without SGW relocation.
pool: build
	scripts/lab.sh pool
	scripts/lab.sh pool-sgw

# Every lab scenario.
lab: build
	scripts/lab.sh e2e
	scripts/lab.sh pool
	scripts/lab.sh pool-sgw
	scripts/lab.sh ext
	scripts/lab.sh ha
	scripts/lab.sh load

# Release tarballs: binary, simulator, installer, systemd unit and docs.
dist:
	mkdir -p dist/stage
	set -e; for arch in $(ARCHES); do \
	  name=hyperion-mme-$(VERSION)-linux-$$arch; mkdir -p dist/stage/$$name; \
	  CGO_ENABLED=0 GOOS=linux GOARCH=$$arch $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/stage/$$name/hyperion-mme ./cmd/hyperion-mme; \
	  CGO_ENABLED=0 GOOS=linux GOARCH=$$arch $(GO) build -trimpath -ldflags "-s -w" -o dist/stage/$$name/hyperion-sim ./cmd/hyperion-sim; \
	  cp deploy/install.sh deploy/uninstall.sh deploy/hyperion-mme.service README.md COMPARISON.md LICENSE dist/stage/$$name/; \
	  cp -r docs third_party dist/stage/$$name/; \
	  tar -C dist/stage -czf dist/$$name.tar.gz $$name; \
	done
	rm -r dist/stage
	cd dist && sha256sum *.tar.gz > SHA256SUMS && cat SHA256SUMS

docker:
	docker build -t hyperion-mme:$(VERSION) --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) .

clean:
	rm -r bin dist
