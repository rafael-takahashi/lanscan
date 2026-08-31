BINARY  := lanscan
PREFIX  ?= $(HOME)/.local
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: all build test vet fmt caps install uninstall service snapshot clean

all: build

build:
	go build -ldflags "-X main.version=$(VERSION)" -o $(BINARY) .

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -l -w .

# lanscan needs CAP_NET_RAW to open an ARP socket. This must be re-applied
# after every rebuild, because the capability is attached to the file.
caps: build
	sudo setcap cap_net_raw+ep $(CURDIR)/$(BINARY)

install: build
	install -Dm755 $(BINARY) $(PREFIX)/bin/$(BINARY)
	sudo setcap cap_net_raw+ep $(PREFIX)/bin/$(BINARY)

uninstall:
	rm -f $(PREFIX)/bin/$(BINARY)

# Install the headless monitor as a user service, so notifications reach the
# desktop session without the DISPLAY/XDG_RUNTIME_DIR juggling a system-wide
# unit would need.
service: install
	install -Dm644 systemd/lanscan.service $(HOME)/.config/systemd/user/lanscan.service
	systemctl --user daemon-reload
	systemctl --user enable --now lanscan.service
	@echo "Follow it with: journalctl --user -u lanscan -f"

# Dry-run the release pipeline locally: same builds and archives the tag
# workflow produces, without publishing anything.
snapshot:
	goreleaser release --snapshot --clean

clean:
	rm -f $(BINARY)
	rm -rf dist
