APP_NAME     ?= keynix
APP_ID       ?= org.keynix.desktop
# Version comes from the latest git tag (v2.3.0 -> 2.3.0); override with `make VERSION=x.y.z`.
VERSION      ?= $(shell git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//' || true)
ifeq ($(strip $(VERSION)),)
VERSION      := $(shell tr -d '[:space:]' < internal/version/VERSION 2>/dev/null || echo 0.0.0-dev)
endif
COMMIT       ?= $(shell git rev-parse --short HEAD 2>/dev/null)
ARCH         ?= $(shell dpkg --print-architecture 2>/dev/null || echo amd64)
PKG_CMD      := ./cmd/keynix
ICON_SRC     := internal/fyneui/assets/icon.png
DESKTOP_SRC  := packaging/linux/org.keynix.desktop.desktop
UDEV_SRC     := packaging/linux/70-keynix-fido.rules
VERSION_PKG  := github.com/keynix-app/keynix/internal/version
LDFLAGS      := -s -w -X $(VERSION_PKG).Version=$(VERSION) -X $(VERSION_PKG).Commit=$(COMMIT)
LINUX_TAGS   ?= -tags wayland

BIN_DIR      := bin
DIST_DIR     := dist
DEB_STAGE    := $(DIST_DIR)/deb-stage
DEB_FILE     := $(DIST_DIR)/$(APP_NAME)_$(VERSION)_$(ARCH).deb

.PHONY: all help test vet build linux linux-x11 deb install-desktop windows darwin-amd64 darwin-arm64 fyne-cross-all clean

all: build

help:
	@echo "Keynix — Secure Key & Encryption Manager Build Targets:"
	@echo "  make test              Run go vet and unit tests"
	@echo "  make build             Build Linux native binary (bin/$(APP_NAME), tags=$(LINUX_TAGS))"
	@echo "  make linux-x11         Build Linux X11 binary (requires libxxf86vm-dev)"
	@echo "  make deb               Build Debian package (.deb) with icon, .desktop & FIDO2 udev rules"
	@echo "  make install-desktop   Install desktop icon & .desktop into ~/.local/share for taskbar icon"
	@echo "  make windows           Cross-compile Windows amd64 .exe (requires mingw-w64 or fyne-cross)"
	@echo "  make darwin-amd64      Build macOS Intel binary (on macOS or via osxcross/fyne-cross)"
	@echo "  make darwin-arm64      Build macOS Apple Silicon binary (on macOS or via osxcross/fyne-cross)"
	@echo "  make fyne-cross-all    Cross-compile Linux, Windows & macOS via Docker fyne-cross"
	@echo "  make clean             Remove bin/ and dist/ artifacts"

vet:
	go vet $(LINUX_TAGS) ./...

test: vet
	go test $(LINUX_TAGS) -count=1 ./...

build: linux

linux:
	@mkdir -p $(BIN_DIR)
	go build $(LINUX_TAGS) -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/$(APP_NAME) $(PKG_CMD)
	@echo "Built Linux binary: $(BIN_DIR)/$(APP_NAME)"

linux-x11:
	@mkdir -p $(BIN_DIR)
	go build -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/$(APP_NAME) $(PKG_CMD)
	@echo "Built Linux X11 binary: $(BIN_DIR)/$(APP_NAME)"

# Installs .desktop + hicolor PNG into ~/.local/share so Wayland/X11 taskbar shows Keynix icon immediately
install-desktop: linux
	@mkdir -p "$(HOME)/.local/share/applications" "$(HOME)/.local/share/icons/hicolor/512x512/apps"
	@cp "$(ICON_SRC)" "$(HOME)/.local/share/icons/hicolor/512x512/apps/$(APP_NAME).png"
	@sed 's|^Exec=.*|Exec=$(CURDIR)/$(BIN_DIR)/$(APP_NAME) %U|; s|^Icon=.*|Icon=$(HOME)/.local/share/icons/hicolor/512x512/apps/$(APP_NAME).png|' "$(DESKTOP_SRC)" > "$(HOME)/.local/share/applications/$(APP_ID).desktop"
	@chmod 644 "$(HOME)/.local/share/applications/$(APP_ID).desktop"
	@if command -v update-desktop-database >/dev/null 2>&1; then update-desktop-database "$(HOME)/.local/share/applications" || true; fi
	@if command -v gtk-update-icon-cache >/dev/null 2>&1; then gtk-update-icon-cache -q -t -f "$(HOME)/.local/share/icons/hicolor" || true; fi
	@echo "Installed local desktop entry & icon for Keynix."

deb: linux
	@rm -rf "$(DEB_STAGE)"
	@mkdir -p "$(DEB_STAGE)/DEBIAN" \
		"$(DEB_STAGE)/usr/bin" \
		"$(DEB_STAGE)/usr/share/applications" \
		"$(DEB_STAGE)/usr/share/icons/hicolor/512x512/apps" \
		"$(DEB_STAGE)/lib/udev/rules.d" \
		"$(DIST_DIR)"
	@install -m 0755 "$(BIN_DIR)/$(APP_NAME)" "$(DEB_STAGE)/usr/bin/$(APP_NAME)"
	@install -m 0644 "$(ICON_SRC)" "$(DEB_STAGE)/usr/share/icons/hicolor/512x512/apps/$(APP_NAME).png"
	@install -m 0644 "$(UDEV_SRC)" "$(DEB_STAGE)/lib/udev/rules.d/70-keynix-fido.rules"
	@sed 's|^Exec=.*|Exec=/usr/bin/$(APP_NAME) %U|; s|^Icon=.*|Icon=$(APP_NAME)|' "$(DESKTOP_SRC)" > "$(DEB_STAGE)/usr/share/applications/$(APP_ID).desktop"
	@chmod 0644 "$(DEB_STAGE)/usr/share/applications/$(APP_ID).desktop"
	@if command -v desktop-file-validate >/dev/null 2>&1; then desktop-file-validate "$(DEB_STAGE)/usr/share/applications/$(APP_ID).desktop"; fi
	@SIZE_KB=$$(du -sk "$(DEB_STAGE)/usr" | cut -f1); \
	{ \
		echo "Package: $(APP_NAME)"; \
		echo "Version: $(VERSION)"; \
		echo "Section: utils"; \
		echo "Priority: optional"; \
		echo "Architecture: $(ARCH)"; \
		echo "Installed-Size: $$SIZE_KB"; \
		echo "Maintainer: Keynix <dev@keynix.org>"; \
		echo "Depends: libc6, libwayland-client0, libgl1, libxkbcommon0"; \
		echo "Description: Keynix — Secure Key & Encryption Manager"; \
		echo " Pure-Go desktop OpenPGP & encrypted vault suite built with Fyne v2,"; \
		echo " ProtonMail/go-crypto, Argon2id + AES-256-GCM, FIDO2 hmac-secret 2FA, and Cloud Sync."; \
	} > "$(DEB_STAGE)/DEBIAN/control"
	@printf '#!/bin/sh\nset -e\nif command -v udevadm >/dev/null 2>&1; then udevadm control --reload-rules || true; udevadm trigger || true; fi\nif command -v update-desktop-database >/dev/null 2>&1; then update-desktop-database -q /usr/share/applications || true; fi\nif command -v gtk-update-icon-cache >/dev/null 2>&1; then gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true; fi\n' > "$(DEB_STAGE)/DEBIAN/postinst"
	@chmod 0755 "$(DEB_STAGE)/DEBIAN/postinst"
	dpkg-deb --build --root-owner-group "$(DEB_STAGE)" "$(DEB_FILE)"
	@rm -rf "$(DEB_STAGE)"
	@dpkg-deb --info "$(DEB_FILE)"
	@echo "Built Debian package: $(DEB_FILE)"

windows:
	@mkdir -p $(DIST_DIR)
	@if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then \
		CGO_ENABLED=1 GOOS=windows GOARCH=amd64 CC=x86_64-w64-mingw32-gcc \
			go build -ldflags="$(LDFLAGS) -H windowsgui" -o "$(DIST_DIR)/$(APP_NAME)-$(VERSION)-windows-amd64.exe" $(PKG_CMD); \
		echo "Built Windows binary: $(DIST_DIR)/$(APP_NAME)-$(VERSION)-windows-amd64.exe"; \
	elif command -v fyne-cross >/dev/null 2>&1; then \
		fyne-cross windows -arch=amd64 -app-id=$(APP_ID) -icon=$(ICON_SRC) -output=$(APP_NAME).exe $(PKG_CMD); \
	else \
		echo "Windows cross-compile requires mingw-w64 (x86_64-w64-mingw32-gcc) or 'go install github.com/fyne-io/fyne-cross@latest' with Docker."; \
		exit 1; \
	fi

darwin-amd64:
	@mkdir -p $(DIST_DIR)
	@if [ "$$(uname -s)" = "Darwin" ]; then \
		CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o "$(DIST_DIR)/$(APP_NAME)-$(VERSION)-darwin-amd64" $(PKG_CMD); \
	elif command -v o64-clang >/dev/null 2>&1; then \
		CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 CC=o64-clang go build -ldflags="$(LDFLAGS)" -o "$(DIST_DIR)/$(APP_NAME)-$(VERSION)-darwin-amd64" $(PKG_CMD); \
	elif command -v fyne-cross >/dev/null 2>&1; then \
		fyne-cross darwin -arch=amd64 -app-id=$(APP_ID) -icon=$(ICON_SRC) $(PKG_CMD); \
	else \
		echo "macOS cross-compile from Linux requires osxcross (o64-clang) or 'fyne-cross darwin' with Docker."; \
		exit 1; \
	fi

darwin-arm64:
	@mkdir -p $(DIST_DIR)
	@if [ "$$(uname -s)" = "Darwin" ]; then \
		CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o "$(DIST_DIR)/$(APP_NAME)-$(VERSION)-darwin-arm64" $(PKG_CMD); \
	elif command -v oa64-clang >/dev/null 2>&1; then \
		CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 CC=oa64-clang go build -ldflags="$(LDFLAGS)" -o "$(DIST_DIR)/$(APP_NAME)-$(VERSION)-darwin-arm64" $(PKG_CMD); \
	elif command -v fyne-cross >/dev/null 2>&1; then \
		fyne-cross darwin -arch=arm64 -app-id=$(APP_ID) -icon=$(ICON_SRC) $(PKG_CMD); \
	else \
		echo "macOS Apple Silicon cross-compile requires Xcode (on macOS), osxcross (oa64-clang), or fyne-cross."; \
		exit 1; \
	fi

fyne-cross-all:
	@if ! command -v fyne-cross >/dev/null 2>&1; then \
		echo "Install fyne-cross first: go install github.com/fyne-io/fyne-cross@latest"; \
		exit 1; \
	fi
	fyne-cross linux -arch=amd64,arm64 -app-id=$(APP_ID) -icon=$(ICON_SRC) $(PKG_CMD)
	fyne-cross windows -arch=amd64 -app-id=$(APP_ID) -icon=$(ICON_SRC) $(PKG_CMD)
	fyne-cross darwin -arch=amd64,arm64 -app-id=$(APP_ID) -icon=$(ICON_SRC) $(PKG_CMD)

clean:
	rm -rf "$(BIN_DIR)" "$(DIST_DIR)" fyne-cross
