#!/bin/bash
# End-to-end test of the build configuration checks, wolfCrypt
# (wc_CheckBuildConfig) and TLS layer (wolfSSL_CheckBuildConfig): an
# application built against one wolfSSL must detect, at run time, that the
# shared library it actually loaded was configured differently.
#
# Builds and installs two libraries from this tree into separate prefixes:
#   A: default configuration
#   B: a different configuration (OpenSSL compat on, SHA-3 off, AES-XTS on),
#      chosen so that feature bits, struct sizes and the options.h hash all
#      differ from A
# then builds a small application against each library's headers and runs
# it with each library loaded. The application runs both checks and prints
# one line per layer. Expected:
#   app(A) + lib A  ->  both 0, empty descriptions
#   app(B) + lib B  ->  both 0, empty descriptions
#   app(A) + lib B  ->  both BUILD_CONFIG_MISMATCH_E, the expected items named
#                       (wolfCrypt: features and sizes; TLS: those and the
#                       options.h hash, which only the TLS check compares)
#   app(B) + lib A  ->  the same, reversed
#   app(A) built with an options.h whose hash define was removed, all else
#     equal + lib A -> both 0 (the hash is only compared when both sides
#     have one)
#   app(A) built with an options.h edited after configure (here: only its
#     hash changed) + lib A -> wolfCrypt 0, TLS options hash only
#   app(A) built with a TLS-only option added (-DWOLFSSL_DTLS) + lib A ->
#     wolfCrypt 0 (it does not depend on the TLS configuration), TLS names
#     WOLFSSL_DTLS
#   app(A) built with WC_ASN_NAME_MAX one more than library A's + lib A ->
#     wolfCrypt names WC_ASN_NAME_MAX, whether or not sizeof(DecodedCert)
#     changed
# The application also calls wolfCrypt_Init() and wolfSSL_Init(), which the
# headers map to checked variants: they must succeed exactly when their
# checks match (wolfSSL_Init() checks both layers) and otherwise return
# BUILD_CONFIG_MISMATCH_E.
#
# Usage: build-config-mismatch.sh [WORK_DIR]
# Run from the top of a git checkout that has been through ./autogen.sh.
# WORK_DIR (default: a fresh mktemp directory) receives the installs and
# the test application. The source tree is reconfigured; its previous
# configuration is not restored.

set -euo pipefail

work=${1:-$(mktemp -d)}
mkdir -p "$work"
work=$(cd "$work" && pwd)
jobs=$(nproc 2>/dev/null || echo 4)

conf_common=(--disable-examples --disable-crypttests --enable-shared
             --disable-static --enable-wc-build-config-check
             --enable-tls-build-config-check)
conf_a=()
conf_b=(--enable-opensslextra --disable-sha3 --enable-aesxts)

failures=0
fail() {
    echo "::error ::build-config mismatch test: $*"
    failures=$((failures + 1))
}

build() { # name, configure args...
    local name=$1
    shift
    echo "=== Building library $name: $*"
    if [ -f Makefile ]; then
        make distclean >/dev/null 2>&1 || true
    fi
    ./configure --prefix="$work/$name" "${conf_common[@]}" "$@" \
        > "$work/configure-$name.log" 2>&1 ||
        { tail -30 "$work/configure-$name.log"; exit 1; }
    make -j"$jobs" > "$work/make-$name.log" 2>&1 ||
        { tail -30 "$work/make-$name.log"; exit 1; }
    make install > "$work/install-$name.log" 2>&1 ||
        { tail -30 "$work/install-$name.log"; exit 1; }
    for m in WC_BUILD_CONFIG_CHECK WOLFSSL_BUILD_CONFIG_CHECK; do
        grep -q "#define $m" "$work/$name/include/wolfssl/options.h" ||
            { echo "$m missing from library $name"; exit 1; }
    done
}

cat > "$work/app.c" <<'EOF'
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/build_check.h>
#include <wolfssl/build_check.h>
#include <stdio.h>

int main(void)
{
    char why[4096];
    word32 mismatch = 0;
    int ret = wc_CheckBuildConfigEx(&mismatch, why, sizeof(why));
    int tlsRet;

    printf("wc ret=%d mismatch=0x%x\n", ret, (unsigned)mismatch);
    printf("wc: %s\n", why);
    mismatch = 0;
    tlsRet = wolfSSL_CheckBuildConfigEx(&mismatch, why, sizeof(why));
    printf("tls ret=%d mismatch=0x%x\n", tlsRet, (unsigned)mismatch);
    printf("tls: %s\n", why);

    /* Including the build_check.h headers maps the init functions to
     * checked variants that refuse a differently configured library. */
    {
        int wcInit = wolfCrypt_Init();
        int tlsInit = wolfSSL_Init();

        printf("init wc=%d tls=%d\n", wcInit, tlsInit);
        if (tlsInit == WOLFSSL_SUCCESS)
            (void)wolfSSL_Cleanup();
        if (wcInit == 0)
            (void)wolfCrypt_Cleanup();
    }
    return ((ret == 0) && (tlsRet == 0)) ? 0 : 1;
}
EOF

app() { # name, headers prefix, extra cflags...
    local name=$1 prefix=$2
    shift 2
    ${CC:-cc} -Wall -Werror "$@" -I"$prefix/include" "$work/app.c" \
        -L"$prefix/lib" -lwolfssl -o "$work/$name"
}

run() { # app, library prefix -> sets out, rc
    set +e
    out=$(LD_LIBRARY_PATH="$2/lib" "$work/$1" 2>&1)
    rc=$?
    set -e
    echo "--- $1 with $(basename "$2"): exit $rc"
    echo "$out" | sed 's/; /\n    /g'
}

# The mapped init functions' results: wolfCrypt_Init() (0 on success) and
# wolfSSL_Init() (1 on success, and it checks wolfCrypt too).
expect_init() { # app, library prefix, expected "wc=.. tls=.."
    echo "$out" | grep -qx "init $3" ||
        fail "$1 with $(basename "$2"): expected init $3, got:" \
             "$(echo "$out" | grep '^init ')"
}

# A layer's result line, e.g. "wc ret=0 mismatch=0x0".
layer_line() { # layer
    echo "$out" | grep "^$1 ret="
}

expect_match() { # app, library prefix
    run "$1" "$2"
    [ "$rc" -eq 0 ] || fail "$1 with $(basename "$2"): expected a match"
    for layer in wc tls; do
        layer_line $layer | grep -q 'ret=0 mismatch=0x0$' ||
            fail "$1 with $(basename "$2"): expected $layer ret=0 mismatch=0x0"
    done
    expect_init "$1" "$2" 'wc=0 tls=1'
}

expect_layer() { # app, library prefix, layer, expected mismatch mask or 0
    local line
    line=$(layer_line "$3")
    if [ "$4" = 0 ]; then
        echo "$line" | grep -q 'ret=0 mismatch=0x0$' ||
            fail "$1 with $(basename "$2"): expected $3 to match, got: $line"
    else
        echo "$line" | grep -q "ret=-1045 mismatch=$4\$" ||
            fail "$1 with $(basename "$2"): expected $3 BUILD_CONFIG_MISMATCH_E" \
                 "with mismatch=$4, got: $line"
    fi
}

expect_named() { # app, library prefix, layer, expected substrings...
    local a=$1 p=$2 layer=$3
    shift 3
    local want
    for want in "$@"; do
        echo "$out" | grep "^$layer: " | grep -qF -- "$want" ||
            fail "$a with $(basename "$p"): $layer description lacks \"$want\""
    done
}

expect_mismatch() { # app, library prefix, expected substrings...
    local a=$1 p=$2
    shift 2
    run "$a" "$p"
    [ "$rc" -eq 1 ] || fail "$a with $(basename "$p"): expected a mismatch"
    # wolfCrypt: features and sizes; the options hash is the TLS check's.
    expect_layer "$a" "$p" wc 0x6
    expect_layer "$a" "$p" tls 0xe
    expect_named "$a" "$p" wc "$@"
    expect_named "$a" "$p" tls "$@"
    expect_init "$a" "$p" 'wc=-1045 tls=-1045'
}

build a "${conf_a[@]}"
app app_a "$work/a"
build b "${conf_b[@]}"
app app_b "$work/b"
# Modified copies of A's options.h, found ahead of the installed one.
mkdir -p "$work/nohash/wolfssl" "$work/edited/wolfssl"
grep -v 'WOLFSSL_OPTIONS_HASH' "$work/a/include/wolfssl/options.h" \
    > "$work/nohash/wolfssl/options.h"
sed 's/^#define WOLFSSL_OPTIONS_HASH .*/#define WOLFSSL_OPTIONS_HASH 0x12345678U/' \
    "$work/a/include/wolfssl/options.h" > "$work/edited/wolfssl/options.h"
cmp -s "$work/a/include/wolfssl/options.h" "$work/edited/wolfssl/options.h" &&
    { echo "options.h of library a has no WOLFSSL_OPTIONS_HASH"; exit 1; }
app app_a_nohash "$work/a" -I"$work/nohash"
app app_a_edited "$work/a" -I"$work/edited"
app app_a_dtls "$work/a" -DWOLFSSL_DTLS
# One more than library A's WC_ASN_NAME_MAX: DecodedCert's name arrays grow
# by a byte, which its padding can absorb while the members after them move.
asn_name_max=$(printf '#include <wolfssl/options.h>\n#include <wolfssl/wolfcrypt/asn.h>\nWC_ASN_NAME_MAX\n' |
    ${CC:-cc} -E -P -I"$work/a/include" - | tail -n 1 | tr -d ' ')
asn_name_max=$((asn_name_max + 1))
app app_a_asnname "$work/a" -DWC_ASN_NAME_MAX=$asn_name_max

expect_match app_a "$work/a"
expect_match app_b "$work/b"
expect_match app_a_nohash "$work/a"

run app_a_edited "$work/a"
expect_layer app_a_edited "$work/a" wc 0
expect_layer app_a_edited "$work/a" tls 0x8
expect_named app_a_edited "$work/a" tls 'options.h hash: app=0x12345678 lib=0x'
expect_init app_a_edited "$work/a" 'wc=0 tls=-1045'

# The wolfCrypt check does not depend on the TLS configuration.
run app_a_dtls "$work/a"
expect_layer app_a_dtls "$work/a" wc 0
expect_layer app_a_dtls "$work/a" tls 0x2
expect_named app_a_dtls "$work/a" tls 'WOLFSSL_DTLS: app=on lib=off'
expect_init app_a_dtls "$work/a" 'wc=0 tls=-1045'

# An overridden array length is caught even when sizes do not change.
run app_a_asnname "$work/a"
expect_layer app_a_asnname "$work/a" wc 0x4
expect_named app_a_asnname "$work/a" wc \
    "WC_ASN_NAME_MAX: app=$asn_name_max lib=$((asn_name_max - 1))"
expect_init app_a_asnname "$work/a" 'wc=-1045 tls=-1045'

expect_mismatch app_a "$work/b" \
    'OPENSSL_EXTRA: app=off lib=on' \
    'WOLFSSL_SHA3: app=on lib=off' \
    'WOLFSSL_AES_XTS: app=off lib=on'
expect_named app_a "$work/b" wc 'sizeof(XtsAes): app=0 lib='
expect_named app_a "$work/b" tls \
    'sizeof(struct WOLFSSL_EVP_MD_CTX): app=0 lib=' \
    'options.h hash: app=0x'
expect_mismatch app_b "$work/a" \
    'OPENSSL_EXTRA: app=on lib=off' \
    'WOLFSSL_SHA3: app=off lib=on' \
    'WOLFSSL_AES_XTS: app=on lib=off'
expect_named app_b "$work/a" wc 'sizeof(XtsAes): app='
expect_named app_b "$work/a" tls \
    'sizeof(struct WOLFSSL_EVP_MD_CTX): app=' \
    'options.h hash: app=0x'

if [ "$failures" -ne 0 ]; then
    echo "build-config mismatch test: $failures failure(s)"
    exit 1
fi
echo "build-config mismatch test: OK"
