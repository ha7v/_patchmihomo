# SPDX-License-Identifier: GPL-2.0-only
VER ?= android15-6.6
ARCH ?= arm64
LLVM ?= 1

# Prefer the DDK's KDIR. Do not guess when multiple prepared trees exist.
trees := $(patsubst %/Module.symvers,%,$(wildcard /kernel-*/Module.symvers /kernel/Module.symvers))
KDIR ?= $(or $(filter /kernel-$(VER),$(trees)),$(if $(word 2,$(trees)),,$(firstword $(trees))))

ifneq ($(words $(VER)),1)
$(error VER must be a single non-empty directory name)
endif
ifneq ($(findstring /,$(VER))$(filter . ..,$(VER)),)
$(error VER must not be a path)
endif

ROOT := $(realpath $(dir $(lastword $(MAKEFILE_LIST))))
OUT := $(ROOT)/out/$(VER)
MODULES := snd-aloop v4l2loopback mirage_gpu_stats mirage_vdrm
KBUILD_ARGS := M="$(ROOT)" ARCH="$(ARCH)" LLVM="$(LLVM)"

.PHONY: all check-kdir check-kmi clean
all: check-kdir
	$(MAKE) -C "$(KDIR)" $(KBUILD_ARGS) modules
	@mkdir -p "$(OUT)"
	@cp $(foreach mod,$(MODULES),"$(ROOT)/$(mod).ko") "$(OUT)/"

check-kdir:
	@test -n "$(KDIR)" && test -f "$(KDIR)/Makefile" && test -s "$(KDIR)/Module.symvers" || \
		{ echo 'Set KDIR to a prepared Android 15 / 6.6 kernel tree with Module.symvers' >&2; exit 1; }

check-kmi: check-kdir
	python3 scripts/check_kmi.py --allowlist tests/baselines/op13-gki66-kmi.txt \
		--symvers "$(KDIR)/Module.symvers" $(foreach mod,$(MODULES),"$(OUT)/$(mod).ko")

clean: check-kdir
	$(MAKE) -C "$(KDIR)" $(KBUILD_ARGS) clean
	@rm -rf "$(OUT)"
