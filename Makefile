BLOOD ?= $(HOME)/.local/blood/blood
ifeq ($(origin CC),default)
CC := clang
endif
NPROC := $(shell nproc 2>/dev/null || echo 4)
ifeq ($(filter -j%,$(MAKEFLAGS)),)
MAKEFLAGS += -j$(NPROC)
endif

CCACHE := $(shell command -v ccache 2>/dev/null)
CC_WRAP := $(if $(CCACHE),$(CCACHE) ,)$(CC)
HOST_CPU = $(shell $(CC) -march=native -E -x c - -### </dev/null 2>&1 | grep -oE '"-target-cpu" "[^"]+"' | head -n1 | cut -d'"' -f4)
BLOOD_CPU ?= $(or $(HOST_CPU),native)
BLOOD_JOBS ?= $(NPROC)
BLOOD_FLAGS ?= --offline
LD_GOLD = $(shell command -v ld.gold 2>/dev/null)
LDFLAGS_GOLD = $(if $(LD_GOLD),-fuse-ld=gold,)

CFLAGS_C11 := -std=c11 -O3 -pipe -march=native -Wall -Wextra -Werror -pthread
LDFLAGS_NATIVE := -pthread -lsqlite3 -lz
NATIVE_SRCS := native/bd_arena.c native/bd_x86_64.c native/bd_aarch64.c native/bd_riscv64.c native/bd_sleigh_isa.c native/bd_ext.c native/bd_ssa.c native/bd_struct.c native/bd_emit.c native/bd_api.c native/bd_cache.c native/bd_http.c native/bd_study.c native/bd_formats.c
BLOOD_SRCS := $(wildcard *.blood)
OBJ_DIR := build/obj
NATIVE_OBJS := $(patsubst native/%.c,$(OBJ_DIR)/%.o,$(NATIVE_SRCS))
TEST_OBJ := $(OBJ_DIR)/test_native.o
ALL_DEPS := $(NATIVE_OBJS:.o=.d) $(TEST_OBJ:.o=.d)
SLEIGH_HDRS := native/bd_sleigh_mips32.h native/bd_sleigh_ppc32.h native/bd_sleigh_arm32.h
NATIVE_LIB := native/libbd_native.a
CORPUS_BINS := build/suite_O0 build/suite_O2 build/suite_O3 build/suite_dbg build/suite_dbg_v5 build/suite_O2_stripped

.PHONY: all build dev check test test-c sleigh corpus mcp-verify agent-verify roundtrip bench clean

all: build

$(OBJ_DIR):
	@mkdir -p $(OBJ_DIR)

native/bd_sleigh_%.h: tools/specs/%_mini.slaspec tools/sleigh_compile.py
	python3 tools/sleigh_compile.py $< $* $@

sleigh: $(SLEIGH_HDRS)

$(OBJ_DIR)/bd_sleigh_isa.o: $(SLEIGH_HDRS)

$(OBJ_DIR)/bd_formats.o $(OBJ_DIR)/bd_study.o $(OBJ_DIR)/bd_cache.o $(OBJ_DIR)/bd_http.o: CFLAGS_C11 := -std=c11 -Os -pipe -march=native -ffunction-sections -fdata-sections -Wall -Wextra -Werror -pthread

$(OBJ_DIR)/%.o: native/%.c | $(OBJ_DIR)
	$(CC_WRAP) $(CFLAGS_C11) -Inative -MMD -MP -c $< -o $@

$(NATIVE_LIB): $(NATIVE_OBJS)
	rm -f $@
	ar rcs $@ $^

build/test_native: $(NATIVE_OBJS) $(TEST_OBJ)
	$(CC) $(CFLAGS_C11) $(LDFLAGS_GOLD) $(NATIVE_OBJS) $(TEST_OBJ) $(LDFLAGS_NATIVE) -o $@

build/blooddec: $(NATIVE_LIB) $(BLOOD_SRCS)
	@mkdir -p build
	BLOOD_JOBS=$(BLOOD_JOBS) BLOOD_CPU=$(BLOOD_CPU) $(BLOOD) build $(BLOOD_FLAGS) --opt z -o $@
	@touch $@

build: build/blooddec

dev: $(NATIVE_LIB)
	@mkdir -p build
	BLOOD_JOBS=$(BLOOD_JOBS) BLOOD_CPU=$(BLOOD_CPU) $(BLOOD) build $(BLOOD_FLAGS) --dev -o build/blooddec-dev

check:
	BLOOD_JOBS=$(BLOOD_JOBS) $(BLOOD) check $(BLOOD_FLAGS) --all-errors

test: test-c
	BLOOD_JOBS=$(BLOOD_JOBS) $(BLOOD) test $(BLOOD_FLAGS)

test-c: build/test_native
	./build/test_native

GCC_WRAP := $(if $(CCACHE),$(CCACHE) ,)gcc

build/suite_O0: bench/corpus/suite.c
	@mkdir -p build
	$(GCC_WRAP) -O0 -pipe -o $@ $<

build/suite_O2: bench/corpus/suite.c
	@mkdir -p build
	$(GCC_WRAP) -O2 -pipe -o $@ $<

build/suite_O3: bench/corpus/suite.c
	@mkdir -p build
	$(GCC_WRAP) -O3 -pipe -o $@ $<

build/suite_dbg: bench/corpus/suite.c
	@mkdir -p build
	$(GCC_WRAP) -O2 -gdwarf-4 -pipe -o $@ $<

build/suite_dbg_v5: bench/corpus/suite.c
	@mkdir -p build
	$(GCC_WRAP) -O2 -g -pipe -o $@ $<

build/suite_O2_stripped: bench/corpus/suite.c
	@mkdir -p build
	$(GCC_WRAP) -O2 -s -pipe -o $@ $<

corpus: $(CORPUS_BINS)

mcp-verify: build corpus
	python3 bench/verify_mcp.py build/blooddec build/suite_O2

agent-verify: build corpus
	python3 bench/verify_agent_dx.py build/blooddec

roundtrip: build corpus
	python3 bench/verify_roundtrip.py build/blooddec build/suite_O0 build/suite_O2

bench: build corpus
	python3 bench/bench.py

clean:
	rm -rf build $(NATIVE_LIB)

-include $(ALL_DEPS)
