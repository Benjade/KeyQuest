###############################################################################
# KeyQuest V1.5 – "portableperf" Makefile
#
# Quick Options
# CPU = tuning target (native|generic|znver1|skylake-avx512…)
# e.g., make CPU=generic
# PROF = (empty) → release build
# dev → debug build (-g -O0)
# pgo → build + PGO (2 passes) [pgo target]
# LTO = 1 (default) | 0 to disable -flto
###############################################################################

### ───────────────────── User config
CPU   ?= native
PROF  ?=
LTO   ?= 1

ifeq ($(CPU),generic)
  CPU_TUNE = generic
else
  CPU_TUNE = $(CPU)
endif

CXX  ?= g++

SRC  = KeyQuest.cpp SECP256K1.cpp Int.cpp IntGroup.cpp IntMod.cpp Point.cpp \
       ripemd160_avx2.cpp p2pkh_decoder.cpp sha256_avx2.cpp
OBJ  = $(SRC:.cpp=.o)
OBJ += sha256_shani_mb.o avx512_sha.o avx512_ripemd.o
BIN  = KeyQuest

### ───────────── common options (always active)
BASEFLAGS = -std=c++17 -Ofast -pipe                     \
            -funroll-loops -fstrict-aliasing            \
            -ffunction-sections -fdata-sections         \
            -fno-semantic-interposition                 \
            -fassociative-math -fno-trapping-math       \
            -fopenmp -Wno-write-strings                 \
            -fomit-frame-pointer                        \
            -march=x86-64 -mtune=$(CPU_TUNE)

# Explicit ISA (AVX2, BMI2, ADX and FMA) in both native and generic builds.
CPU_ISA := -mavx2 -mbmi2 -madx -mfma
AVX512_ISA := -mavx512f -mavx512bw -mavx512dq -mavx512vl \
              -mbmi2 -madx -mfma

# LTO
ifeq ($(LTO),1)
  BASEFLAGS += -flto=auto
  LDOPT     += -flto=auto
endif

### ───────────── Automatic linker selection
# order: mold › lld › gold › bfd ; otherwise nothing
# we test for the presence of the corresponding binary
ifneq (,$(shell command -v mold 2>/dev/null))
  LD_IMPL = mold
else ifneq (,$(shell command -v ld.lld 2>/dev/null))
  LD_IMPL = lld
else ifneq (,$(shell command -v ld.gold 2>/dev/null))
  LD_IMPL = gold
else ifneq (,$(shell command -v ld.bfd 2>/dev/null))
  LD_IMPL = bfd
else
  LD_IMPL =
endif

ifneq ($(LD_IMPL),)
  LDOPT += -fuse-ld=$(LD_IMPL)
endif

LDOPT += -Wl,--gc-sections

### ───────────── Compilation profiles
ifeq ($(PROF),dev)                 # debug
  CXXFLAGS = -g -O0 $(BASEFLAGS) $(CPU_ISA)
else ifeq ($(PROF),pgo-gen)        # passe 1 PGO
  CXXFLAGS = -fprofile-generate $(BASEFLAGS) $(CPU_ISA)
else ifeq ($(PROF),pgo-use)        # passe 2 PGO
  CXXFLAGS = -fprofile-use -fprofile-correction $(BASEFLAGS) $(CPU_ISA)
else                               # release
  CXXFLAGS = $(BASEFLAGS) $(CPU_ISA)
endif

LDFLAGS = $(LDOPT)

###############################################################################
#  Targets
###############################################################################
.PHONY: all clean dev pgo pgo-gen pgo-run pgo-use

all: $(BIN)

dev:  PROF=dev
dev:  all

# ----------  PGO (2 passes)  ----------
pgo: pgo-gen pgo-run
	@$(MAKE) PROF=pgo-use

pgo-gen: PROF=pgo-gen
pgo-gen: clean all

# short run to collect profiles (adapt duration if needed)
pgo-run:
	@echo ">>  PGO phase – 60s execution ..."
	@./$(BIN) -b 4096 & PID=$$! ; sleep 60 ; kill $$PID 2>/dev/null || true

# ----------  Build / rules ------------
$(BIN): $(OBJ)
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $@ $^
	@rm -f $(OBJ)
	@chmod +x $@

%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

sha256_shani_mb.o: sha256_shani_mb.S
	$(CXX) -c $< -o $@

# Keep AVX512 code in separate non-LTO objects so it cannot enter the AVX2
# baseline before the runtime CPU and OS feature check.
avx512_sha.o: sha256_avx512.cpp sha256_avx512.h
	$(CXX) $(BASEFLAGS) $(AVX512_ISA) -fno-lto -c $< -o $@

avx512_ripemd.o: ripemd160_avx512.cpp ripemd160_avx512.h
	$(CXX) $(BASEFLAGS) $(AVX512_ISA) -fno-lto -c $< -o $@

clean:
	@echo "Cleaning..."
	@rm -f $(OBJ) $(BIN) *.gcda *.gcno *.profraw *.profdata
