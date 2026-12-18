#!/bin/sh
#
# Check that aes.c's touch-lines lookups compile without conditional
# branches or loads: either would read only the cache line a secret byte
# selects.
#
# Usage: .github/scripts/aes-touch-lines-branches.sh "<cc> [flags]" ...
#        (OBJDUMP overrides the disassembler, by default llvm-objdump)

set -u
LC_ALL=C
export LC_ALL

root="$(cd "$(dirname "$0")/../.." && pwd)"
objdump="${OBJDUMP:-}"
if [ -z "${objdump}" ]; then
    for o in llvm-objdump llvm-objdump-20 llvm-objdump-19 llvm-objdump-18; do
        command -v "${o}" > /dev/null 2>&1 && { objdump="${o}"; break; }
    done
fi
[ -n "${objdump}" ] || { echo "llvm-objdump not found"; exit 1; }
fails=0

tmp="$(mktemp -d)" || exit 1
trap 'rm -rf "${tmp}"' EXIT
# Soft-float Arm builds with glibc headers want gnu/stubs-soft.h.
mkdir -p "${tmp}/gnu"
: > "${tmp}/gnu/stubs-soft.h"
cat > "${tmp}/user_settings.h" <<'EOF'
#define WOLFSSL_AES_TOUCH_LINES
#define WOLFSSL_AES_DIRECT
#define HAVE_AES_DECRYPT
#define WOLFCRYPT_ONLY
#define SINGLE_THREADED
#define WOLFSSL_NO_ATOMICS
#define NO_FILESYSTEM
#define NO_ASN
#define NO_RSA
#define NO_DH
#define NO_DSA
EOF

# Each wrapper holds one inlined helper, so its only branch is the loop.
cat > "${tmp}/probe.c" <<'EOF'
#include "wolfcrypt/src/aes.c"
#ifndef WOLFSSL_AES_SMALL_TABLES
word32 tl_get(const word32* t, byte o)
{
    return GetTable(t, o);
}
void tl_get_multi(const word32* t, word32* r, const byte* o)
{
    GetTable_Multi(t, &r[0], o[0], &r[1], o[1], &r[2], o[2], &r[3], o[3]);
}
void tl_xor_multi(const word32* t, word32* r, const byte* o)
{
    XorTable_Multi(t, &r[0], o[0], &r[1], o[1], &r[2], o[2], &r[3], o[3]);
}
word32 tl_get8_4(const byte* t, const byte* o)
{
    return GetTable8_4(t, o[0], o[1], o[2], o[3]);
}
#else
byte tl_get8(const byte* t, byte o)
{
    return GetTable8(t, o);
}
#endif
EOF

# Conditional branches (x86, Arm, AArch64, RISC-V, PowerPC) and Arm
# conditional loads.
cond='[[:space:]](j(a|ae|b|be|e|g|ge|l|le|ne|no|np|ns|o|p|s)|'
cond="${cond}b\\.[a-z]+|cbn?z|tbn?z|b(eq|ne|cs|cc|hs|lo|mi|pl|vs|vc|hi|ls|"
cond="${cond}ge|lt|gt|le|ltu|geu|eqz|nez|lez|gez|ltz|gtz|gtu|leu|dnz|dz)"
cond="${cond}(\\.n|\\.w|[+-])?|ldr(b|h|sb|sh|d)?(eq|ne|cs|cc|hs|lo|mi|pl|hi|"
cond="${cond}ls|ge|lt|gt|le)(\\.n|\\.w)?)[[:space:]]"

for compiler in "$@"; do
    for tables in "" "-DWOLFSSL_AES_SMALL_TABLES"; do
        for line in 32 64; do
            flags="${tables} -DWC_CACHE_LINE_SZ=${line}"
            # shellcheck disable=SC2086
            if ! ${compiler} -O2 -c -I"${tmp}" -I"${root}" \
                    -DWOLFSSL_USER_SETTINGS ${flags} "${tmp}/probe.c" \
                    -o "${tmp}/probe.o" 2> "${tmp}/err"; then
                echo "FAIL  ${compiler} ${flags}: does not compile"
                head -5 "${tmp}/err"
                fails=$((fails + 1))
                continue
            fi
            "${objdump}" -d "${tmp}/probe.o" > "${tmp}/probe.s" || exit 1
            for fn in tl_get tl_get_multi tl_xor_multi tl_get8 tl_get8_4; do
                body="$(awk -v fn="${fn}" '
                    $0 ~ "<_?" fn ">:$" { p = 1; next }
                    p && /^$/ { exit }
                    p' "${tmp}/probe.s")"
                [ -n "${body}" ] || continue
                n="$(printf '%s\n' "${body}" | grep -cE "${cond}")"
                if [ "${n}" -gt 1 ]; then
                    echo "FAIL  ${compiler} ${flags} ${fn}: ${n} conditional"
                    fails=$((fails + 1))
                else
                    echo "ok    ${compiler} ${flags} ${fn}: ${n}"
                fi
            done
        done
    done
done

[ "${fails}" -eq 0 ] || { echo "${fails} failed"; exit 1; }
