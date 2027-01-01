# wolfssl kernel module name and main source, and wolfssl root dir.
KMOD        = libwolfssl
SRCS        = wolfkmod.c
WOLFSSL_DIR = ../

CFLAGS += -I${WOLFSSL_DIR}
CFLAGS += -DWOLFSSL_IGNORE_FILE_WARN -DHAVE_CONFIG_H -DNO_MAIN_DRIVER
#
# debug options
#   verbose printing:
#   CFLAGS += -DWOLFSSL_BSDKM_VERBOSE_DEBUG
#
#   print memory mallocs / frees:
#   CFLAGS += -DWOLFSSL_BSDKM_MEMORY_DEBUG
#
#   print fpu_kern_enter / leave:
#   CFLAGS += WOLFSSL_BSDKM_FPU_DEBUG
#
CFLAGS += $(AM_CPPFLAGS) $(CPPFLAGS) $(AM_CFLAGS)

.if defined(ENABLED_BSDKM_REGISTER)
  # These device header files are generated during build.
  SRCS += bus_if.h cryptodev_if.h device_if.h
.endif

# FreeBSD make does not support GNU make's patsubst and related. Filter
# through sed instead.
WOLFSSL_OBJS != echo ${src_libwolfssl_la_OBJECTS} | \
  sed 's|src_libwolfssl_la-||g' | sed 's|\.lo|.o|g' | \
  sed 's|wolfcrypt/src/|${WOLFSSL_DIR}/wolfcrypt/src/|g'

# wolfcrypt test
.if ${ENABLED_CRYPT_TESTS} == "yes"
    WOLFSSL_OBJS += ${WOLFSSL_DIR}/wolfcrypt/test/test.o
.else
    CFLAGS += -DNO_CRYPT_TEST
.endif

# wolfcrypt benchmark
.if ${ENABLED_KERNEL_BENCHMARKS} == "yes"
    WOLFSSL_OBJS += ${WOLFSSL_DIR}/wolfcrypt/benchmark/benchmark.o
    CFLAGS.benchmark.c += -DWOLFSSL_NO_FLOAT_FMT -DMAIN_NO_ARGS
.endif

OBJS += ${WOLFSSL_OBJS}

# FIPS v7 and later on amd64: the in-core integrity check hashes module code
# and read-only data that the kernel linker patches with load addresses.
# fips_test.c passes both through WOLFSSL_SEGMENT_CANONICALIZER(), which
# wolfkmod_fips_canon_seg() implements with a table of the relocations in the
# two hashed ranges (see wolfkmod_fips.c). fips_reloc_tool generates the
# table from a first link of the module. Compiler flags and the module linker
# script are unchanged.
WOLFKMOD_FIPS_MAJOR = \
    ${AM_CFLAGS:M-DHAVE_FIPS_VERSION_MAJOR=*:S/-DHAVE_FIPS_VERSION_MAJOR=//}
.if !empty(AM_CFLAGS:M-DHAVE_FIPS) && !empty(WOLFKMOD_FIPS_MAJOR)
.if ${WOLFKMOD_FIPS_MAJOR} >= 7
.if ${MACHINE} == "amd64"
WOLFKMOD_FIPS_HOOK != grep -q WOLFSSL_SEGMENT_CANONICALIZER \
    ${WOLFSSL_DIR}/wolfcrypt/src/fips_test.c && echo yes || echo no
.if ${WOLFKMOD_FIPS_HOOK} != "yes"
.error "bsdkm FIPS: fips_test.c has no WOLFSSL_SEGMENT_CANONICALIZER hook."
.endif
  WOLFKMOD_FIPS_RELOC = yes
  CFLAGS += -DWOLFKMOD_FIPS_RELOC_TAB
  OBJS += wolfkmod_fips_reloc_tab.o
  CLEANFILES += fips_reloc_tool wolfkmod_fips_reloc_tab.c \
                wolfkmod_fips_pass1.o
.else
.warning "bsdkm FIPS: the integrity hash depends on the load address on ${MACHINE}."
.endif
.endif
.endif

# Export no public symbols by default.
.if !defined(BSDKM_EXPORT_SYMS)
    EXPORT_SYMS = NO
.else
    EXPORT_SYMS = ${BSDKM_EXPORT_SYMS}
.endif

# Default to live kernel src tree makefile at
# /usr/src/sys/conf/kmod.mk
.if !defined(KERNEL_ROOT)
    SYSDIR?= /usr/src/sys
.else
    SYSDIR?= ${KERNEL_ROOT}
.endif
.include "${SYSDIR}/conf/kmod.mk"

.if defined(WOLFKMOD_FIPS_RELOC)
# Build host tool, so the host compiler and not the kernel flags.
fips_reloc_tool: fips_reloc_tool.c
	cc -O2 -Wall -o ${.TARGET} ${.ALLSRC}

# The table object is linked after the FIPS module objects, so leaving it out
# of this first link does not move anything in the hashed ranges. The link
# command is the one kmod.mk uses for the module.
wolfkmod_fips_reloc_tab.c: fips_reloc_tool ${OBJS:Nwolfkmod_fips_reloc_tab.o}
	${LD} -m ${LD_EMULATION} ${_LDFLAGS} ${LDSCRIPT_FLAGS} -r \
	    -o wolfkmod_fips_pass1.o ${OBJS:Nwolfkmod_fips_reloc_tab.o}
	./fips_reloc_tool table wolfkmod_fips_pass1.o > ${.TARGET}.tmp
	mv ${.TARGET}.tmp ${.TARGET}

# Check that the table matches the final module.
all: wolfkmod_fips_reloc_check
.PHONY: wolfkmod_fips_reloc_check
wolfkmod_fips_reloc_check: ${FULLPROG} fips_reloc_tool
	./fips_reloc_tool table ${FULLPROG} | cmp -s - wolfkmod_fips_reloc_tab.c \
	    || { echo "error: FIPS relocation table does not match ${FULLPROG}" \
	         >&2; exit 1; }
.endif

#
# To use aesni and friends in FreeBSD kernel we need to adjust build flags.
# See these kernel makefiles for reference:
#   - /usr/src/sys/modules/aesni/Makefile
#   - /usr/src/sys/conf/kern.mk
#
WOLFKMOD_SIMD_BASE = -msse -msse2 -msse4.1
WOLFKMOD_SIMD_AES  = -maes -mpclmul
WOLFKMOD_SIMD_AVX  = -mavx -mavx2

.if ${ENABLED_AESNI} == "yes"
  CFLAGS.aes.c += ${WOLFKMOD_SIMD_BASE}
  CFLAGS.aes.c += ${WOLFKMOD_SIMD_AES}
.if ${ENABLED_AESNI_WITH_AVX} == "yes"
  CFLAGS.aes.c += ${WOLFKMOD_SIMD_AVX}
.endif # ENABLED_AESNI_WITH_AVX #
  CFLAGS.aes.c := ${CFLAGS.aes.c:N-nostdinc}
  CFLAGS.aes.c += -I${SYSDIR}/../contrib/llvm-project/clang/lib/Headers
.PATH: ${SYSDIR}/../contrib/llvm-project/clang/lib/Headers
.endif # ENABLED_AESNI

# The x86 SIMD flags below are for amd64 only. Other architectures use the
# kernel's own flags (arm64: -mgeneral-regs-only, no FP/SIMD registers).
.if ${ENABLED_ASM} == "yes" && ${MACHINE_CPUARCH} == "amd64"
.for f in chacha dilithium poly1305 sha sha256 sha3 sha512 random
  CFLAGS.${f}.c += ${WOLFKMOD_SIMD_BASE}
  CFLAGS.${f}.c += ${WOLFKMOD_SIMD_AVX}
  CFLAGS.${f}.c := ${CFLAGS.${f}.c:N-nostdinc}
  CFLAGS.${f}.c += -I${SYSDIR}/../contrib/llvm-project/clang/lib/Headers
.endfor

.PATH: ${SYSDIR}/../contrib/llvm-project/clang/lib/Headers
.endif # ENABLED_ASM == "yes" && amd64

# wolfcrypt benchmark always needs simd for the floating point timings.
.if ${ENABLED_KERNEL_BENCHMARKS} == "yes"
  CFLAGS.benchmark.c += ${WOLFKMOD_SIMD_BASE}
  CFLAGS.benchmark.c := ${CFLAGS.benchmark.c:N-nostdinc}
  CFLAGS.benchmark.c += -I${SYSDIR}/../contrib/llvm-project/clang/lib/Headers
  .PATH: ${SYSDIR}/../contrib/llvm-project/clang/lib/Headers
.endif

# Smooth out a few inconsistencies between FreeBSD default compiler flags
# in /usr/src/sys/conf/kern.mk, vs wolfssl harden flags in
# m4/ax_harden_compiler_flags.m4. E.g. some FreeBSD header files shorten
# 64 to 32 bit, and some wolfcrypt functions cast away const.
CFLAGS += -Wno-unused-function
CFLAGS += -Wno-cast-qual
CFLAGS += -Wno-error=cast-qual
CFLAGS += -Wno-shorten-64-to-32
CFLAGS += -DLIBWOLFSSL_GLOBAL_EXTRA_CFLAGS="\" $(KERNEL_EXTRA_CFLAGS)\""
