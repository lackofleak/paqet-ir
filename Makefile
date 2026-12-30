VERSION    ?= v2.0.0
GIT_TAG    ?= $(shell git describe --tags --exact-match 2>/dev/null || echo $(VERSION))
GIT_COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_TIME ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
GO_VERSION ?= 1.27.5
ARCH       ?= amd64

LDFLAGS := -s -w \
	-X main.Version=$(VERSION) \
	-X main.GitTag=$(GIT_TAG) \
	-X main.GitCommit=$(GIT_COMMIT) \
	-X main.BuildTime=$(BUILD_TIME)

PURE_PKGS  = $(shell CGO_ENABLED=0 go list -f '{{.ImportPath}} {{join .Deps " "}}' ./... | awk '!/gopacket\/pcap/ {print $$1}')

.PHONY: test vet build-local release clean

vet:
	CGO_ENABLED=0 go vet $(PURE_PKGS)

test:
	go test -race -count=1 $(PURE_PKGS)

build-local:
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) go build -trimpath -ldflags="$(LDFLAGS)" -o dist/paqet-ir-linux-$(ARCH) ./cmd/paqet-ir
	cd dist && sha256sum paqet-ir-linux-$(ARCH) > paqet-ir-linux-$(ARCH).sha256
	@cat dist/paqet-ir-linux-$(ARCH).sha256

release:
	@mkdir -p dist
	DOCKER_BUILDKIT=1 docker build \
		--file build/Dockerfile.ubuntu24 \
		--target artifacts \
		--output type=local,dest=dist \
		--build-arg GO_VERSION=$(GO_VERSION) \
		--build-arg TARGETARCH=$(ARCH) \
		--build-arg VERSION=$(VERSION) \
		--build-arg GIT_TAG=$(GIT_TAG) \
		--build-arg GIT_COMMIT=$(GIT_COMMIT) \
		--build-arg BUILD_TIME=$(BUILD_TIME) \
		.
	@chmod 0755 dist/paqet-ir-linux-$(ARCH)
	@cat dist/paqet-ir-linux-$(ARCH).sha256

clean:
	rm -rf dist/
