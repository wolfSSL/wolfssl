#!/bin/sh
#
# Check the WC_AES_BLOCK_CT and WC_AES_GHASH_CT that aes.h derives for each
# configuration, and the defaults and port code they rely on.
#
# Usage: .github/scripts/aes-ct-flags.sh   (CC overrides the compiler;
#        RISCV_CC lists RISC-V cross compilers to check, see below)

set -u
# check_engine reads the compiler's missing-header messages.
LC_ALL=C
export LC_ALL

root="$(cd "$(dirname "$0")/../.." && pwd)"
cc="${CC:-cc}"
fails=0

# An empty user_settings.h keeps the host's options.h out of the build, and
# empty platform headers let the offload cases preprocess on any host.
cfg="$(mktemp -d)" || exit 1
trap 'rm -rf "${cfg}"' EXIT
# glibc wants gnu/stubs-32.h once the host's __x86_64__ is undefined.
mkdir -p "${cfg}/linux" "${cfg}/gnu" "${cfg}/crypto" "${cfg}/calib"
for h in user_settings.h linux/if_alg.h linux/socket.h kcapi.h \
         crypto/cryptodev.h fsl_mmcau.h fsl_dcp.h cryptoauthlib.h \
         wmmintrin.h emmintrin.h smmintrin.h \
         calib/calib_command.h calib/calib_aes_gcm.h gnu/stubs-32.h \
         gnu/stubs-x32.h; do
    : > "${cfg}/${h}"
done

# The host architecture is undefined so each case states its own.
host="-U__x86_64__ -U__i386__ -U__aarch64__ -U__arm__ -U__riscv"
host="${host} -U__powerpc64__ -U__powerpc__ -U__ARM_ARCH -U__ARM_ARCH_PROFILE"
host="${host} -U__riscv_zkt -U__riscv_zvkt -U__riscv_mul -U__riscv_zmmul"
host="${host} -U__ARM_FEATURE_DSP"
host="${host} -U__ARM_ARCH_4__ -U__ARM_ARCH_4T__ -U__ARM_ARCH_5__"
host="${host} -U__ARM_ARCH_5T__ -U__ARM_ARCH_5E__ -U__ARM_ARCH_5TE__"
host="${host} -U__ARM_ARCH_5TEJ__ -U__ARM_ARCH_6M__ -U__ARM_ARCH_7M__"
host="${host} -U__ARM_ARCH_8M_BASE__ -U__ARM_ARCH_7EM__ -U__mips -U__mips__"

# pp <probe> [-DFLAG ...]: preprocess aes.h followed by the probe lines
pp() {
    probe="$1"
    shift
    # shellcheck disable=SC2086
    printf '%s\n%s\n' '#include <wolfssl/wolfcrypt/aes.h>' "${probe}" | \
        "${cc}" -E -P -x c -I"${cfg}" -I"${root}" \
            -DWOLFSSL_USER_SETTINGS ${host} "$@" - 2>&1
}

# check <block yes|no> <ghash yes|no> [-DFLAG ...]
check() {
    want_block="$1"
    want_ghash="$2"
    shift 2
    out="$(pp "$(printf '%s\n' '#ifdef WC_AES_BLOCK_CT' 'block=yes' '#endif' \
            '#ifdef WC_AES_GHASH_CT' 'ghash=yes' '#endif')" "$@")"
    rc=$?
    case "${out}" in *block=yes*) block=yes ;; *) block=no ;; esac
    case "${out}" in *ghash=yes*) ghash=yes ;; *) ghash=no ;; esac
    # aes.c's guards reject a flag set over code that is not constant time;
    # a second pass adds the other AES modes where settings.h allows them.
    passes="base modes"
    extra_gcm=""
    for arg in "$@"; do
        case "${arg}" in
            -DNO_AES|-DWOLF_CRYPTO_CB_ONLY_AES) passes="base" ;;
            -DHAVE_AESGCM) extra_gcm="${gcm_modes}" ;;
        esac
    done
    for pass in ${passes}; do
        extra=""
        [ "${pass}" = modes ] && extra="${modes} ${extra_gcm}"
        # shellcheck disable=SC2086
        src="$("${cc}" -E -P -x c -I"${cfg}" -I"${root}" \
                -DWOLFSSL_USER_SETTINGS ${host} "$@" ${extra} \
                "${root}/wolfcrypt/src/aes.c" 2>&1 >/dev/null)" || {
            rc=2
            out="${src}"
        }
    done
    if [ "${rc}" -eq 0 ] && [ "${block}" = "${want_block}" ] && \
       [ "${ghash}" = "${want_ghash}" ]; then
        echo "ok    block=${block} ghash=${ghash}  $*"
    else
        echo "FAIL  block=${block} ghash=${ghash} (want ${want_block}" \
             "${want_ghash}, rc ${rc})  $*"
        [ "${rc}" -ne 0 ] && echo "${out}" | grep -m3 -E 'error:|aes.h set'
        fails=$((fails + 1))
    fi
}

# check_engine [-DFLAG ...]: an AES engine whose headers come from a vendor
# SDK; each missing header is stubbed and aes.h must leave both flags unset.
check_engine() {
    sdk="${cfg}/sdk"
    rm -rf "${sdk}"
    mkdir -p "${sdk}"
    tries=0
    while :; do
        out="$(pp "$(printf '%s\n' \
                '#if defined(WC_AES_BLOCK_CT) || defined(WC_AES_GHASH_CT)' \
                'claimed' '#endif')" "-I${sdk}" "$@")"
        rc=$?
        hdr="$(printf '%s\n' "${out}" | sed -n \
            -e "s/.*fatal error: '\([^']*\)' file not found.*/\1/p" \
            -e 's/.*fatal error: \([^:]*\): No such file or directory.*/\1/p' |
            head -1)"
        [ "${rc}" -ne 0 ] && [ -n "${hdr}" ] && [ "${tries}" -lt 30 ] || break
        mkdir -p "$(dirname "${sdk}/${hdr}")"
        : > "${sdk}/${hdr}"
        tries=$((tries + 1))
    done
    case "${out}" in
        *claimed*) echo "FAIL  claimed  $*"; fails=$((fails + 1)) ;;
        *) if [ "${rc}" -eq 0 ]; then
               echo "ok    unknown  $*"
           else
               echo "FAIL  rc ${rc}  $*"
               printf '%s\n' "${out}" | grep -m3 -E 'error:|not found'
               fails=$((fails + 1))
           fi ;;
    esac
}

# check_def <macro> <yes|no> [-DFLAG ...]: is the macro defined after aes.h
check_def() {
    name="$1"
    want="$2"
    shift 2
    out="$(pp "$(printf '%s\n' "#ifdef ${name}" 'def=yes' '#endif')" "$@")"
    rc=$?
    case "${out}" in *def=yes*) got=yes ;; *) got=no ;; esac
    if [ "${rc}" -eq 0 ] && [ "${got}" = "${want}" ]; then
        echo "ok    ${name}=${got}  $*"
    else
        echo "FAIL  ${name}=${got} (want ${want}, rc ${rc})  $*"
        printf '%s\n' "${out}" | grep -m3 -E 'error:|not found'
        fails=$((fails + 1))
    fi
}

# check_error <fragment of the expected #error> [-DFLAG ...]
check_error() {
    want="$1"
    shift
    out="$(pp "" "$@")"
    rc=$?
    case "${rc}:${out}" in
        0:*) echo "FAIL  not refused  $*"; fails=$((fails + 1)) ;;
        *"${want}"*) echo "ok    refused  $*" ;;
        *) echo "FAIL  wrong error  $*"
           printf '%s\n' "${out}" | grep -m3 -E 'error:|not found'
           fails=$((fails + 1)) ;;
    esac
}

# check_stride <bytes> [-DFLAG ...]: the touch-lines stride aes.c settles on
check_stride() {
    want="$1"
    shift
    # shellcheck disable=SC2086
    out="$(printf '%s\n' '#include "wolfcrypt/src/aes.c"' \
            'stride=WC_CACHE_LINE_SZ' | \
        "${cc}" -E -P -x c -I"${cfg}" -I"${root}" -DWOLFSSL_USER_SETTINGS \
            ${host} "$@" - 2>&1)"
    rc=$?
    got="$(printf '%s\n' "${out}" | sed -n 's/^stride=//p')"
    if [ "${rc}" -eq 0 ] && [ "${got}" = "${want}" ]; then
        echo "ok    stride=${got}  $*"
    else
        echo "FAIL  stride=${got} (want ${want}, rc ${rc})  $*"
        printf '%s\n' "${out}" | grep -m3 -E 'error:|not found'
        fails=$((fails + 1))
    fi
}

# check_port <file> <scalar|vector> [-DFLAG ...]: the instructions a RISC-V
# port file builds, from the mnemonic comment before each .word.
check_port() {
    file="${root}/wolfcrypt/src/port/riscv64/$1"
    want="$2"
    shift 2
    case "${file}" in
        *.S) lang=assembler-with-cpp ;;
        *) lang=c ;;
    esac
    # shellcheck disable=SC2086
    out="$("${cc}" -E -P -C -x "${lang}" -I"${cfg}" -I"${root}" \
            -DWOLFSSL_USER_SETTINGS ${host} "$@" "${file}" 2>"${cfg}/err")"
    rc=$?
    ops="$(printf '%s\n' "${out}" | awk '
        /^[ \t]*"?[ \t]*\.word/ { print (m == "" ? "?" : m); m = ""; next }
        /^[ \t]*(#|\/\*)/ { sub(/^[ \t]*(#|\/\*)[ \t]*/, ""); m = $1; next }
        { m = "" }')"
    if [ "${want}" = scalar ]; then
        good="$(printf '%s\n' "${ops}" | grep -c '^aes64')"
        ghash="$(printf '%s\n' "${ops}" | grep -c '^clmul')"
        bad="$(printf '%s\n' "${ops}" | grep -c -v -E '^(aes64|clmul)')"
    else
        good="$(printf '%s\n' "${ops}" | grep -c -E '^vaes(em|ef|dm|df)\.')"
        ghash="$(printf '%s\n' "${ops}" | grep -c -E '^v(ghsh|gmul)\.')"
        bad="$(printf '%s\n' "${ops}" | grep -c '^[^v]')"
    fi
    if [ "${rc}" -eq 0 ] && [ "${good}" -gt 0 ] && [ "${ghash}" -gt 0 ] && \
       [ "${bad}" -eq 0 ]; then
        echo "ok    ${want} (${good} AES, ${ghash} GHASH)  ${file##*/} $*"
    else
        echo "FAIL  ${want} (${good} AES, ${ghash} GHASH, ${bad} other," \
             "rc ${rc})  ${file##*/} $*"
        grep -m3 -E 'error:|not found' "${cfg}/err"
        fails=$((fails + 1))
    fi
}

modes="-DWOLFSSL_AES_DIRECT -DWOLFSSL_AES_COUNTER -DHAVE_AES_ECB -DHAVE_AESCCM"
modes="${modes} -DWOLFSSL_AES_XTS -DWOLFSSL_CMAC -DWOLFSSL_AES_CFB"
modes="${modes} -DWOLFSSL_AES_OFB -DWOLFSSL_AES_CTS"
gcm_modes="-DWOLFSSL_AESGCM_STREAM -DWOLFSSL_AESGCM_SIV"

x64="-D__x86_64__"
a64="-D__aarch64__"
a32="-D__arm__"
rv="-D__riscv -D__riscv_xlen=64"
gcm="-DHAVE_AESGCM"

echo "== C core"
check no  yes ${x64} ${gcm}
check yes yes ${x64} ${gcm} -DWOLFSSL_AES_TOUCH_LINES
# types.h sets WC_NO_XALIGNED where it cannot align the tables.
check no  yes ${x64} ${gcm} -DWOLFSSL_AES_TOUCH_LINES -DWC_NO_XALIGNED
if [ "$(uname -s)" = Linux ]; then
    # glibc preprocesses as an unknown compiler; macOS SDK headers refuse.
    check no  yes ${x64} ${gcm} -DWOLFSSL_AES_TOUCH_LINES -U__GNUC__ \
        -U__clang__ -U__llvm__
fi
check yes yes ${x64} ${gcm} -DWC_AES_BITSLICED -DHAVE_AES_ECB
check no  no  ${x64}
check no  no  ${x64} ${gcm} -DGCM_TABLE
check no  no  ${x64} ${gcm} -DGCM_TABLE_4BIT
check no  yes ${x64} ${gcm} -DGCM_SMALL
check no  yes ${x64} ${gcm} -DGCM_WORD32
check no  yes ${x64} ${gcm} -DGCM_WORD32 -DAES_GCM_GMULT_NCT
check no  yes ${x64} ${gcm} -DGCM_WORD64
check no  no  ${x64} ${gcm} -DGCM_WORD64 -DAES_GCM_GMULT_NCT
check no  yes ${x64} ${gcm} -DGCM_INT_MUL
check no  no  ${x64} -DNO_AES -DWOLFSSL_AES_TOUCH_LINES
check yes no  ${x64} ${gcm} -DWOLFSSL_AES_TOUCH_LINES -DWC_NO_CACHE_RESISTANT
check_stride 64 ${x64} -DWOLFSSL_AES_TOUCH_LINES
check_stride 32 ${a64} -DWOLFSSL_AES_TOUCH_LINES

echo "== AES-NI (C core when the CPU lacks it)"
check no  yes ${x64} ${gcm} -DWOLFSSL_AESNI
check yes yes ${x64} ${gcm} -DWOLFSSL_AESNI -DWOLFSSL_AES_TOUCH_LINES

echo "== AArch64 assembly"
check no  yes ${a64} ${gcm} -DWOLFSSL_ARMASM
check yes yes ${a64} ${gcm} -DWOLFSSL_ARMASM \
    -DWOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP
check no  no  ${a64} ${gcm} -DWOLFSSL_ARMASM \
    -DWOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP -DWOLFSSL_ARMASM_NO_NEON
check yes yes ${a64} ${gcm} -DWOLFSSL_ARMASM \
    -DWOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP -DGCM_TABLE
check yes yes ${a64} ${gcm} -DWOLFSSL_ARMASM \
    -DWOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP -DGCM_SMALL
check no  yes ${a64} ${gcm} -DWOLFSSL_ARMASM -DWOLFSSL_AES_TOUCH_LINES \
    -DWOLFSSL_ARMASM_NO_BASE_IMPL

echo "== AArch64 and Cortex-A55/A53 (64-bit multiply time depends on operands)"
check_def GCM_IM_64 yes ${a64} ${gcm}
check no  no  ${a64} ${gcm}
check no  yes ${a64} ${gcm} -DGCM_IM_32W
check_def GCM_IM_32W yes ${a64} ${gcm} -DWOLFSSL_CORTEX_A55
check no  no  -D_M_ARM64 ${gcm} -DGCM_IM_64
# ARM64EC defines _M_X64 too: x64 Gcm layout, Arm touch-lines stride.
check_def GCM_IM_64 yes -D_M_X64 -D_M_ARM64EC ${gcm}
check no  no  -D_M_X64 -D_M_ARM64EC ${gcm}
check_stride 32 -D_M_X64 -D_M_ARM64EC -DWOLFSSL_AES_TOUCH_LINES

echo "== 32-bit Arm C core"
check no  yes ${a32} ${gcm} -D__ARM_ARCH=5
check no  no  ${a32} ${gcm} -D__ARM_ARCH=5 -DGCM_INT_MUL
check no  yes ${a32} ${gcm} -D__ARM_ARCH=7 -DGCM_INT_MUL
# Cortex-M3 UMULL is not constant time; the default variant avoids it.
check no  yes ${a32} ${gcm} -D__ARM_ARCH_7M__ -DGCM_INT_MUL
check no  no  ${a32} ${gcm} -D__ARM_ARCH_7M__ -DGCM_INT_MUL -DGCM_IM_32W
check_stride 32 ${a32} -D__ARM_ARCH=7 -D__ARM_ARCH_PROFILE=65 \
    -DWOLFSSL_AES_TOUCH_LINES -D__ILP32__

echo "== Cores with an unknown line or read width"
check no  yes -D__mips__ ${gcm} -DWOLFSSL_AES_TOUCH_LINES
check no  yes -D__i386__ ${gcm} -DWOLFSSL_AES_TOUCH_LINES
check no  yes ${a32} ${gcm} -DWOLFSSL_AES_TOUCH_LINES -D__ARM_ARCH_PROFILE=82
check yes yes -D__mips__ ${gcm} -DWOLFSSL_AES_TOUCH_LINES -DWC_CACHE_LINE_SZ=16

echo "== CPUs whose multiply timing is unknown"
check no  no  ${gcm} -D__nios2__
# 32-bit MSVC multiplies 64x64 in a library routine.
check no  no  ${gcm} -D_M_IX86 -DGCM_IM_64
check no  yes ${gcm} -D__powerpc64__

echo "== Software 32-bit multiply"
check no  yes ${gcm} -DWC_16BIT_CPU -DWOLFSSL_SP_ALLOW_16BIT_CPU
check no  no  ${gcm} -DWC_16BIT_CPU -DWOLFSSL_SP_ALLOW_16BIT_CPU \
    -DGCM_INT_MUL
check no  no  ${gcm} -D__MICROBLAZE__ -DGCM_INT_MUL
check no  yes ${gcm} -D__MICROBLAZE__ -D__HAVE_HW_MUL__ -DGCM_INT_MUL
check_def GCM_IM_32 yes ${gcm} -D__MICROBLAZE__ -D__HAVE_HW_MUL__ \
    -DGCM_INT_MUL
check no  no  ${gcm} -D__MICROBLAZE__ -D__HAVE_HW_MUL__ -DGCM_INT_MUL \
    -DGCM_IM_32W
check_def GCM_IM_32W yes ${gcm} -D__MICROBLAZE__ -D__HAVE_HW_MUL__ \
    -D__HAVE_HW_MUL_HIGH__ -DGCM_INT_MUL
check no  no  ${gcm} -D__arc__ -DGCM_INT_MUL
check no  yes ${gcm} -D__arc__ -D__ARC_MPY__ -DGCM_INT_MUL

echo "== 32-bit Arm assembly"
check no  no  ${a32} ${gcm} -DWOLFSSL_ARMASM -DWOLFSSL_ARMASM_THUMB2 \
    -DWOLFSSL_ARMASM_NO_HW_CRYPTO
check yes no  ${a32} ${gcm} -DWOLFSSL_ARMASM -DWOLFSSL_ARMASM_THUMB2 \
    -DWOLFSSL_ARMASM_NO_HW_CRYPTO -DWOLFSSL_AES_TOUCH_LINES \
    -D__ARM_ARCH_7EM__ -D__ARM_ARCH_PROFILE=77
# Cortex-M without the settings.h stride cap (armcc names) needs a stride.
check no  no  ${a32} ${gcm} -DWOLFSSL_ARMASM -DWOLFSSL_ARMASM_THUMB2 \
    -DWOLFSSL_ARMASM_NO_HW_CRYPTO -DWOLFSSL_AES_TOUCH_LINES
check yes no  ${a32} ${gcm} -DWOLFSSL_ARMASM -DWOLFSSL_ARMASM_THUMB2 \
    -DWOLFSSL_ARMASM_NO_HW_CRYPTO -DWOLFSSL_AES_TOUCH_LINES \
    -DWC_CACHE_LINE_SZ=8
check yes no  ${a32} ${gcm} -DWOLFSSL_ARMASM -DWOLFSSL_ARMASM_NO_HW_CRYPTO \
    -DWOLFSSL_AES_TOUCH_LINES -D__ARM_ARCH_PROFILE=65
check no  no  ${a32} ${gcm} -DWOLFSSL_ARMASM
check yes no  ${a32} ${gcm} -DWOLFSSL_ARMASM -DWOLFSSL_ARMASM_NO_BASE_IMPL
check no  no  ${a32} ${gcm} -DWOLFSSL_ARMASM -DWOLFSSL_ARMASM_NO_HW_CRYPTO \
    -DWOLFSSL_ARMASM_NO_BASE_IMPL
check no  no  ${a32} ${gcm} -DWOLFSSL_ARMASM -DWOLFSSL_ARMASM_THUMB2 \
    -DWOLFSSL_ARMASM_NO_HW_CRYPTO -DGCM_SMALL
t2="${a32} -DWOLFSSL_ARMASM -DWOLFSSL_ARMASM_THUMB2"
t2="${t2} -DWOLFSSL_ARMASM_NO_HW_CRYPTO -DWOLFSSL_AES_TOUCH_LINES"
check_def WC_AES_TOUCH_LINES_C_CORE yes ${t2}
check_def WC_AES_TOUCH_LINES_C_CORE no  ${t2} -DNO_AES

echo "== RISC-V"
check no  yes ${rv} ${gcm}
check yes yes ${rv} ${gcm} -DWC_CACHE_LINE_SZ=32
check no  yes ${rv} ${gcm} -DWOLFSSL_AES_NO_TOUCH_LINES -DWC_CACHE_LINE_SZ=32
check no  no  ${rv} ${gcm} -DWC_NO_CACHE_RESISTANT
check yes yes ${rv} ${gcm} -DWC_AES_BITSLICED -DHAVE_AES_ECB
check no  no  ${rv} ${gcm} -DGCM_INT_MUL
check no  yes ${rv} ${gcm} -DGCM_INT_MUL -D__riscv_zkt -D__riscv_mul
check no  yes ${rv} ${gcm} -DGCM_INT_MUL -D__riscv_zkt -D__riscv_zmmul
# Without M or Zmmul the multiplies are a library loop.
check no  no  ${rv} ${gcm} -DGCM_INT_MUL -D__riscv_zkt
check_def GCM_SMALL   yes ${rv} ${gcm} -D__riscv_zkt
check_def GCM_INT_MUL yes ${rv} ${gcm} -D__riscv_zkt -D__riscv_mul
check no  no  ${rv} ${gcm} -DWOLFSSL_RISCV_ASM
check no  no  ${rv} ${gcm} -DWOLFSSL_RISCV_ASM \
    -DWOLFSSL_RISCV_SCALAR_CRYPTO_ASM
check yes yes ${rv} ${gcm} -DWOLFSSL_RISCV_ASM \
    -DWOLFSSL_RISCV_SCALAR_CRYPTO_ASM -D__riscv_zkt
check no  no  ${rv} ${gcm} -DWOLFSSL_RISCV_ASM \
    -DWOLFSSL_RISCV_VECTOR_CRYPTO_ASM
check yes yes ${rv} ${gcm} -DWOLFSSL_RISCV_ASM \
    -DWOLFSSL_RISCV_VECTOR_CRYPTO_ASM -D__riscv_zvkt
check yes yes ${rv} ${gcm} -DWOLFSSL_RISCV_ASM \
    -DWOLFSSL_RISCV_VECTOR_CRYPTO_ASM -DWOLFSSL_RISCV_SCALAR_CRYPTO_ASM \
    -D__riscv_zvkt
check no  no  ${rv} ${gcm} -DWOLFSSL_RISCV_ASM \
    -DWOLFSSL_RISCV_VECTOR_CRYPTO_ASM -DWOLFSSL_RISCV_SCALAR_CRYPTO_ASM \
    -D__riscv_zkt
check_def WOLFSSL_AES_TOUCH_LINES no ${rv} -DWOLFSSL_RISCV_ASM
# The flags above assume vector crypto replaces scalar in the port files.
sc="-DWOLFSSL_RISCV_SCALAR_CRYPTO_ASM"
vc="-DWOLFSSL_RISCV_VECTOR_CRYPTO_ASM"
rasm="${rv} ${gcm} ${modes} ${gcm_modes} -DWOLFSSL_RISCV_ASM"
inl="-DWOLFSSL_RISCV_ASM_INLINE"
check_port riscv-64-aes-asm.S   scalar ${rasm} ${sc}
check_port riscv-64-aes-asm.S   vector ${rasm} ${sc} ${vc}
check_port riscv-64-aes-asm_c.c scalar ${rasm} ${inl} ${sc}
check_port riscv-64-aes-asm_c.c vector ${rasm} ${inl} ${sc} ${vc}
check_def WOLFSSL_AES_TOUCH_LINES no ${rv} -DNO_AES

echo "== PowerPC assembly"
check no  no  -D__powerpc64__ ${gcm} -DWOLFSSL_PPC64_ASM \
    -DWOLFSSL_AES_TOUCH_LINES -DWC_CACHE_LINE_SZ=32
check no  no  -D__powerpc64__ ${gcm} -DWOLFSSL_PPC64_ASM -DGCM_SMALL

echo "== Hardware and offload backends"
# The Arm baseline sets both flags, so a missing exclusion shows in either.
eng="${a32} ${gcm} -DWOLFSSL_AES_TOUCH_LINES -DWC_CACHE_LINE_SZ=32"
check yes yes ${eng}
check yes yes ${a64} ${gcm} -DWOLFSSL_AES_TOUCH_LINES -DWOLF_CRYPTO_CB \
    -DGCM_IM_32W
check no  no  ${eng} -DFREESCALE_MMCAU
for engine in -DFREESCALE_LTC -DWOLFSSL_PIC32MZ_CRYPT -DWOLFSSL_ESP32_CRYPT \
              -DWOLFSSL_SILABS_SE_ACCEL -DWOLFSSL_PSOC6_CRYPTO -DWOLFSSL_SCE \
              -DHAVE_COLDFIRE_SEC -DSTM32_CRYPTO -DWOLFSSL_IMX6_CAAM \
              -DWOLFSSL_SECO_CAAM -DWOLFSSL_NXP_HASHCRYPT_AES \
              -DWOLFSSL_MAXQ10XX_CRYPTO -DWOLFSSL_MAX3266X \
              -DWOLFSSL_MAX3266X_OLD -DWOLFSSL_TI_AM64X_R5 -DWOLFSSL_TI_CRYPT \
              -DWOLFSSL_XILINX_CRYPT -DWOLFSSL_RENESAS_FSPSM_CRYPTONLY \
              -DWOLFSSL_HAVE_PSA -DWOLFSSL_RENESAS_FSPSM_TLS \
              -DWOLFSSL_RENESAS_SCEPROTECT -DWOLFSSL_RENESAS_RSIP \
              -DWOLFSSL_RENESAS_TSIP_TLS -DWOLFSSL_RENESAS_TSIP_CRYPTONLY; do
    check_engine ${eng} "${engine}"
done
check_engine ${eng} -DWOLFSSL_SE050 -DWOLFSSL_SE050_CRYPT
# QNX, ARIA and the sniffer's QAT and Octeon sync pick the AES device
# themselves.
for engine in -DHAVE_INTEL_QA_SYNC -DHAVE_CAVIUM_OCTEON_SYNC -DHAVE_ARIA; do
    check_engine ${x64} ${gcm} -DWOLFSSL_AES_TOUCH_LINES -DWOLF_CRYPTO_CB \
        "${engine}"
done
check_engine ${a64} ${gcm} -DWOLFSSL_AES_TOUCH_LINES -DWOLFSSL_CAAM \
    -DWOLFSSL_QNX_CAAM -DWOLF_CRYPTO_CB -DGCM_IM_32W
check no  no  ${x64} ${gcm} -DWOLFSSL_AFALG -DWOLFSSL_AES_TOUCH_LINES
check no  no  ${x64} ${gcm} -DWOLFSSL_KCAPI_AES -DWOLFSSL_AES_TOUCH_LINES
check no  no  ${x64} ${gcm} -DWOLFSSL_DEVCRYPTO -DWOLFSSL_DEVCRYPTO_AES \
    -DWOLFSSL_AES_TOUCH_LINES
check no  no  ${x64} ${gcm} -DWOLF_CRYPTO_CB -DWOLF_CRYPTO_CB_ONLY_AES
check no  no  ${x64} ${gcm} -DWOLFSSL_ASYNC_CRYPT -DWOLFSSL_ASYNC_CRYPT_SW \
    -DWOLFSSL_AES_TOUCH_LINES
check no  no  ${x64} ${gcm} -DWOLFSSL_DEVCRYPTO -DWOLFSSL_DEVCRYPTO_CBC \
    -DWOLFSSL_AES_TOUCH_LINES
check no  no  ${a64} ${gcm} -DWOLFSSL_AFALG_XILINX -DWOLFSSL_AFALG_XILINX_AES \
    -DWOLFSSL_AES_TOUCH_LINES
check no  no  ${eng} -DWOLFSSL_IMXRT_DCP
# The ESP32-C2 has no AES engine.
check yes yes ${eng} -DWOLFSSL_ESP32_CRYPT -DNO_WOLFSSL_ESP32_CRYPT_AES
check no  no  ${x64} ${gcm} -DHAVE_CUDA -DWOLFSSL_AES_TOUCH_LINES
check no  no  ${x64} ${gcm} -DWOLFSSL_MICROCHIP_TA100 \
    -DWOLFSSL_MICROCHIP_AESGCM -DWOLFSSL_AES_TOUCH_LINES
check no  no  ${x64} ${gcm} -DWOLF_CRYPTO_CB -DWOLF_CRYPTO_CB_FIND \
    -DWOLFSSL_AES_TOUCH_LINES
# Per-object crypto callbacks are outside what the flags describe.
check yes yes ${x64} ${gcm} -DWOLF_CRYPTO_CB -DWOLFSSL_AES_TOUCH_LINES

# RISCV_CC lists RISC-V cross compilers (riscv64-linux-gnu-gcc, clang) that
# repeat these cases with their own -march; one must accept vector crypto.
if [ -n "${RISCV_CC:-}" ]; then
    : > "${cfg}/gnu/stubs-lp64.h"
    saved_host="${host}"
    host=""
    vec_ran=0
    for cc in ${RISCV_CC}; do
        echo "== RISC-V with ${cc}"
        rv_cc="-mabi=lp64"
        case "${cc}" in
            *clang*) rv_cc="${rv_cc} --target=riscv64-linux-gnu" ;;
        esac
        for m in rv64gc rv64i_zkt; do
            check_def GCM_SMALL yes ${gcm} ${rv_cc} -march=${m}
            check no  no  ${gcm} ${rv_cc} -march=${m} -DGCM_INT_MUL
        done
        for m in rv64imac_zkt rv64i_zkt_zmmul; do
            check_def GCM_INT_MUL yes ${gcm} ${rv_cc} -march=${m}
            check no  yes ${gcm} ${rv_cc} -march=${m} -DGCM_INT_MUL
        done
        asm="${gcm} ${rv_cc} -DWOLFSSL_RISCV_ASM"
        check yes yes ${asm} ${sc} -march=rv64gc_zkne_zknd_zbkc_zkt
        check no  no  ${asm} ${sc} -march=rv64gc_zkne_zknd_zbkc
        vm="rv64gcv_zvkb_zvkg_zvkned"
        # shellcheck disable=SC2086
        if msg="$("${cc}" ${rv_cc} -march=${vm}_zvkt -E -x c /dev/null \
                2>&1 >/dev/null)"; then
            check yes yes ${asm} ${vc} ${sc} -march=${vm}_zvkt
            check no  no  ${asm} ${vc} -march=${vm}
            vec_ran=$((vec_ran + 1))
        else
            echo "skip  no vector crypto in ${cc}: $(echo "${msg}" | head -1)"
        fi
    done
    if [ "${vec_ran}" -eq 0 ]; then
        echo "FAIL  no compiler in RISCV_CC ran the vector cases"
        fails=$((fails + 1))
    fi
    cc="${CC:-cc}"
    host="${saved_host}"
fi

echo "== Derived only"
check_error "are derived" ${x64} -DWC_AES_BLOCK_CT
check_error "are derived" ${x64} -DWC_AES_GHASH_CT

if [ "${fails}" -ne 0 ]; then
    echo "${fails} case(s) failed"
    exit 1
fi
echo "all cases passed"
