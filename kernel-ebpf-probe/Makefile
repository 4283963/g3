OBJ_DIR := ./build
BPF_OBJ := $(OBJ_DIR)/tc_probe_bpfel.o
GO_SRC := $(shell find . -name '*.go')

CLANG ?= clang
LLVM_STRIP ?= llvm-strip
BPFTOOL ?= bpftool

CFLAGS := -O2 -g -Wall -Werror
BPF_CFLAGS := $(CFLAGS) -target bpf -D__TARGET_ARCH_x86_64

.PHONY: all build clean generate

all: build

build: generate
	go build -o $(OBJ_DIR)/g3-probe ./cmd/probe

generate: $(BPF_OBJ)

$(BPF_OBJ): bpf/tc_probe.c
	@mkdir -p $(OBJ_DIR)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@
	$(LLVM_STRIP) -g $@

vmlinux:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h

clean:
	rm -rf $(OBJ_DIR)
	go clean
