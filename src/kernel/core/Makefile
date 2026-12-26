# AEGIS — libbpf CO-RE eBPF Agent Makefile (Linux x86_64 / arm64)
CLANG    ?= clang
GCC      ?= gcc
BPFTOOL  ?= bpftool
ARCH     := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/' | sed 's/armv7l/arm/')

VMLINUX  := vmlinux.h
BPF_OBJ  := aegis.bpf.o
SKEL_H   := aegis.skel.h
APP      := aegis-agent

BPF_CFLAGS := -g -O2 -Wall -target bpf -D__TARGET_ARCH_$(ARCH) -I.
APP_CFLAGS := -g -O2 -Wall -Wextra -I.
APP_LIBS   := -lbpf -lelf -lz

.PHONY: all vmlinux bpf skel aegis-agent clean distclean

all: $(APP)

vmlinux: $(VMLINUX)

$(VMLINUX):
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $(VMLINUX)

bpf: $(BPF_OBJ)

$(BPF_OBJ): aegis.bpf.c aegis_common.h $(VMLINUX)
	$(CLANG) $(BPF_CFLAGS) -c aegis.bpf.c -o $(BPF_OBJ)

skel: $(SKEL_H)

$(SKEL_H): $(BPF_OBJ)
	$(BPFTOOL) gen skeleton $(BPF_OBJ) > $(SKEL_H)

aegis-agent: $(APP)

$(APP): aegis_agent.c aegis_common.h $(SKEL_H)
	$(GCC) $(APP_CFLAGS) aegis_agent.c -o $(APP) $(APP_LIBS)

clean:
	rm -f $(BPF_OBJ) $(SKEL_H) $(APP)

distclean: clean
	rm -f $(VMLINUX)
