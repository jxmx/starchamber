BINARY    := starchamber
PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64 freebsd/amd64
# Releases are v1, v2, v3... (see .github/workflows/release.yml). Local builds
# describe themselves from git, e.g. v1-3-g4a255c7-dirty.
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS   := -s -w -X main.version=$(VERSION)

# Static binaries: no cgo, no dependency on the host's TLS or SSH libraries.
export CGO_ENABLED := 0

.PHONY: build test dist release collect clean

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) .

test:
	go vet ./...
	go test ./...

dist:
	@mkdir -p dist
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; ext=; [ $$os = windows ] && ext=.exe; \
		out=dist/$(BINARY)-$(VERSION)-$$os-$$arch$$ext; echo "$$out"; \
		GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o $$out . || exit 1; \
	done

# Tag the next version (or VERSION=vN), push the tag, wait for the release
# workflow and download its builds into dist/vN.
release:
	scripts/release.sh $(if $(filter command line,$(origin VERSION)),$(VERSION))

# Download an existing release's builds into dist/vN: make collect VERSION=v2
collect:
	scripts/release.sh collect $(if $(filter command line,$(origin VERSION)),$(VERSION))

clean:
	rm -rf dist $(BINARY) $(BINARY).exe
