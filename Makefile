BUILD_DIR := build
PKG_DIR   := packaging
JOBS      := $(shell nproc 2>/dev/null || echo 4)

.PHONY: all build test pkg install uninstall clean help

all: build

build:
	cmake -B $(BUILD_DIR) -DCMAKE_BUILD_TYPE=Release
	cmake --build $(BUILD_DIR) -j$(JOBS)

test: build
	ctest --test-dir $(BUILD_DIR) --output-on-failure

pkg:
	rm -f $(PKG_DIR)/filehunter-*.pkg.tar.*
	cd $(PKG_DIR) && MAKEFLAGS= makepkg -Cf

install: pkg
	sudo pacman -U $(PKG_DIR)/filehunter-*.pkg.tar.*

uninstall:
	sudo pacman -R filehunter

clean:
	rm -rf $(BUILD_DIR) $(PKG_DIR)/src $(PKG_DIR)/pkg $(PKG_DIR)/*.pkg.tar.*

help:
	@echo "FileHunter Makefile targets:"
	@echo "  make / make build   Configure and build FileHunter in Release mode"
	@echo "  make test           Build and run the CTest unit/integration test suite"
	@echo "  make pkg            Build an Arch Linux package (.pkg.tar.*) via makepkg"
	@echo "  make install        Build the Arch package and install it system-wide via pacman"
	@echo "  make uninstall      Remove the installed filehunter package via pacman"
	@echo "  make clean          Remove build and packaging artifacts"
