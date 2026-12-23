#!/bin/sh
#
# Check that aes.c's touch-lines lookups compile without a conditional branch
# or load on the secret index.
#
# Usage: .github/scripts/aes-touch-lines-branches.sh "<cc> [flags]" ...
#        (OBJDUMP overrides the disassembler, by default llvm-objdump)

[ $# -gt 0 ] || { echo "usage: $0 \"<cc> [flags]\" ..."; exit 2; }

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

# Each wrapper inlines or calls one helper, whose only branch is the loop.
cat > "${tmp}/probe.c" <<'EOF'
#include "wolfcrypt/src/aes.c"
/* Must be reported: loads only the entry the index selects. */
word32 planted(const volatile word32* t, byte o)
{
    word32 r = 0;
    int i;
    for (i = 0; i < 256; i += 8) {
        if (i == (o & 0xf8))
            r = t[i];
    }
    return r;
}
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

# Conditional branches (x86, Arm, AArch64, RISC-V, PowerPC), then Arm
# conditional loads and jump tables, which no lookup may have.
arm='(eq|ne|cs|cc|hs|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)'
branch='[ \t](j(a|ae|b|be|e|g|ge|l|le|ne|no|np|ns|o|p|s)|cbn?z|tbn?z|'
branch="${branch}b[.]${arm}|b(ltu|geu|eqz|nez|lez|gez|ltz|gtz|gtu|leu|dnz|dz)|"
branch="${branch}b${arm}([.][nw]|[+-])?)[ \t]"
load="[ \t](ldr(b|h|sb|sh|d)?${arm}([.][nw])?[ \t]|tb[bh][ \t]|"
load="${load}jmpq?[ \t]+[*]|br[ \t]+x|jr[ \t]+a)"

# scan <stride> <wrappers>: check the wrappers and the helpers left out of
# line. The mask and the lookups unrolled for a 64-byte stride have no loop.
scan() {
    awk -v line="$1" -v want="$2" -v branch="${branch}" -v other="${load}" '
        # Labels inside a function, which RISC-V objects keep.
        /^[0-9a-f]+ <[.]L/ { next }
        /^[0-9a-f]+ <.*>:$/ {
            fn = $2
            gsub(/^<_?|>:$/, "", fn)
            if (fn !~ /^(tl_|GetTable|XorTable|TouchLineMask|planted$)/) fn = ""
            else { b[fn] = 0; l[fn] = 0; if (fn ~ /^tl_/) want-- }
            next
        }
        fn != "" && $0 ~ branch { b[fn]++ }
        fn != "" && $0 ~ other { l[fn]++ }
        END {
            for (fn in b) {
                max = 1
                if (line == 64 && fn ~ /^(tl_get|GetTable)8?([.]|$)/) max = 0
                if (fn ~ /^TouchLineMask/) max = 0
                bad = b[fn] > max || l[fn] > 0
                if (fn == "planted") bad = !bad
                print bad ? "FAIL" : "ok", fn ":",
                    b[fn], "branches", l[fn], "conditional loads or jump tables"
            }
            if (!("planted" in b)) print "FAIL planted branch not found"
            if (want != 0) print "FAIL", want, "lookup(s) not found"
        }' "${tmp}/probe.s"
}

for compiler in "$@"; do
    # settings.h lowers the Cortex-M stride to 8.
    case "${compiler}" in
        *cortex-m*) lines="8 32 64" ;;
        *) lines="32 64" ;;
    esac
    for tables in "" "-DWOLFSSL_AES_SMALL_TABLES"; do
        case "${tables}" in "") want=4 ;; *) want=1 ;; esac
        for line in ${lines}; do
            for opt in -Os -O2 -O3; do
                flags="${opt} ${tables} -DWC_CACHE_LINE_SZ=${line}"
                # shellcheck disable=SC2086
                if ! ${compiler} ${flags} -c -I"${tmp}" -I"${root}" \
                        -DWOLFSSL_USER_SETTINGS "${tmp}/probe.c" \
                        -o "${tmp}/probe.o" 2> "${tmp}/err"; then
                    echo "FAIL  ${compiler} ${flags}: does not compile"
                    head -5 "${tmp}/err"
                    fails=$((fails + 1))
                    continue
                fi
                "${objdump}" -d "${tmp}/probe.o" > "${tmp}/probe.s" || exit 1
                echo "== ${compiler} ${flags}"
                out="$(scan "${line}" "${want}")" || exit 1
                echo "${out}"
                bad="$(echo "${out}" | grep -c '^FAIL')"
                fails=$((fails + bad))
            done
        done
    done
done

[ "${fails}" -eq 0 ] || { echo "${fails} failed"; exit 1; }
