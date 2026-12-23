#!/bin/sh
#
# Check that the C GHASH variants and bitsliced AES do not branch or index on
# secrets: run them under valgrind with the secrets marked as undefined.
# Also check the bitsliced output against the FIPS 197 AES-256 vector.
#
# Usage: .github/scripts/aes-secret-branches.sh "<cc> [flags]" ...

[ $# -gt 0 ] || { echo "usage: $0 \"<cc> [flags]\" ..."; exit 2; }

set -u
LC_ALL=C
export LC_ALL

root="$(cd "$(dirname "$0")/../.." && pwd)"
src="${root}/wolfcrypt/src"
fails=0

command -v valgrind > /dev/null 2>&1 || { echo "valgrind not found"; exit 1; }
tmp="$(mktemp -d)" || exit 1
trap 'rm -rf "${tmp}"' EXIT
cat > "${tmp}/user_settings.h" <<'EOF'
#define HAVE_AESGCM
#define HAVE_AES_ECB
#define HAVE_AES_DECRYPT
#define WOLFSSL_AES_DIRECT
#define WOLFCRYPT_ONLY
#define SINGLE_THREADED
#define NO_FILESYSTEM
#define NO_ASN
#define NO_RSA
#define NO_DH
#define NO_DSA
#define WC_NO_RNG
EOF
cat > "${tmp}/probe.c" <<'EOF'
#include "wolfcrypt/src/aes.c"
#include <valgrind/memcheck.h>

#ifdef WC_AES_BITSLICED
int main(void)
{
    static Aes aes;
    /* FIPS 197, C.3 */
    static const byte cipher[WC_AES_BLOCK_SIZE] = {
        0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf,
        0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89
    };
    byte key[AES_256_KEY_SIZE];
    byte plain[WC_AES_BLOCK_SIZE];
    byte block[WC_AES_BLOCK_SIZE];
    byte out[WC_AES_BLOCK_SIZE];
    int i;

    for (i = 0; i < AES_256_KEY_SIZE; i++)
        key[i] = (byte)i;
    for (i = 0; i < WC_AES_BLOCK_SIZE; i++)
        plain[i] = (byte)(i * 0x11);
    XMEMCPY(block, plain, sizeof(block));
    (void)VALGRIND_MAKE_MEM_UNDEFINED(key, sizeof(key));
    (void)VALGRIND_MAKE_MEM_UNDEFINED(block, sizeof(block));
    if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0 ||
        wc_AesSetKey(&aes, key, sizeof(key), NULL, AES_ENCRYPTION) != 0 ||
        wc_AesEncryptDirect(&aes, block, block) != 0) {
        return 1;
    }
    XMEMCPY(out, block, sizeof(out));
    (void)VALGRIND_MAKE_MEM_DEFINED(out, sizeof(out));
    if (XMEMCMP(out, cipher, sizeof(out)) != 0 ||
        wc_AesSetKey(&aes, key, sizeof(key), NULL, AES_DECRYPTION) != 0 ||
        wc_AesDecryptDirect(&aes, block, block) != 0) {
        return 1;
    }
    (void)VALGRIND_MAKE_MEM_DEFINED(block, sizeof(block));
    return XMEMCMP(block, plain, sizeof(block)) != 0;
}
#else
int main(void)
{
    static Gcm gcm;
    byte data[40];
    byte tag[WC_AES_BLOCK_SIZE];

    XMEMSET(data, 0x5a, sizeof(data));
    XMEMSET(gcm.H, 0xa5, sizeof(gcm.H));
    (void)VALGRIND_MAKE_MEM_UNDEFINED(gcm.H, sizeof(gcm.H));
#if defined(GCM_INT_MUL) || defined(GCM_TABLE_4BIT)
    GenerateM0(&gcm);
#endif
    GHASH(&gcm, data, 20, data, sizeof(data), tag, sizeof(tag));
    return 0;
}
#endif
EOF

# check <0|9> <compiler> [-DFLAG ...]: 9 is valgrind's exit code on a report
check() {
    want="$1"
    compiler="$2"
    shift 2
    for opt in -Os -O2 -O3; do
        # shellcheck disable=SC2086
        if ! ${compiler} ${opt} -g "$@" -I"${tmp}" -I"${root}" \
                -DWOLFSSL_USER_SETTINGS "${tmp}/probe.c" "${src}/memory.c" \
                "${src}/wc_port.c" "${src}/logging.c" "${src}/error.c" \
                -o "${tmp}/probe" 2> "${tmp}/err"; then
            echo "FAIL  ${compiler} ${opt} $*: does not build"
            head -5 "${tmp}/err"
            fails=$((fails + 1))
            continue
        fi
        valgrind -q --error-exitcode=9 "${tmp}/probe" > "${tmp}/out" 2>&1
        got=$?
        if [ "${got}" -eq "${want}" ]; then
            echo "ok    ${compiler} ${opt} $*"
        else
            echo "FAIL  ${compiler} ${opt} $*: exit ${got}, want ${want}"
            head -8 "${tmp}/out"
            fails=$((fails + 1))
        fi
    done
}

for compiler in "$@"; do
    # The table lookups show that a dependence on a secret is reported.
    check 9 "${compiler}" -DGCM_TABLE_4BIT
    check 0 "${compiler}" -DGCM_SMALL
    check 0 "${compiler}" -DGCM_WORD32
    check 0 "${compiler}" -DGCM_WORD64
    check 0 "${compiler}" -DGCM_INT_MUL -DGCM_IM_64
    check 0 "${compiler}" -DGCM_INT_MUL -DGCM_IM_32W
    check 0 "${compiler}" -DGCM_INT_MUL -DGCM_IM_32
    for size in 64 32 16 8; do
        check 0 "${compiler}" -DWC_AES_BITSLICED "-DWC_AES_BS_WORD_SIZE=${size}"
        check 0 "${compiler}" -DWC_AES_BITSLICED \
            "-DWC_AES_BS_WORD_SIZE=${size}" -DWOLFSSL_AES_NO_UNROLL
    done
done

[ "${fails}" -eq 0 ] || { echo "${fails} failed"; exit 1; }
