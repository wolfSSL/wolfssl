#!/bin/bash
# Checks that an application including every public wolfSSL header computes
# the same build configuration fingerprint as the library itself.
#
# The library's fingerprints are computed in wolfssl/wolfcrypt/build_check.h
# and, for the TLS layer, wolfssl/build_check.h, which include only some
# headers. If a header that they do not (always) include derives a
# fingerprinted macro, an application that includes it sees a different
# fingerprint and wc_CheckBuildConfig() or wolfSSL_CheckBuildConfig() reports
# a false mismatch. This builds and installs the library with the given
# configure arguments, then builds an application that includes options.h,
# every installed header and finally both build_check.h, and runs it against
# the installed library. Both checks are enabled; the TLS one is off in
# wolfCrypt-only configurations. A second application includes
# openssl/obj_mac.h first, which hides most of asn.h, and must still compile
# and match. If the configuration builds tests/unit.test, its build
# configuration tests are run as well (examples, and so unit.test, are not
# built in wolfCrypt-only configurations).
#
# Usage: build-config-match.sh WORK_DIR [CONFIGURE_ARGS...]
# Run from the top of a checkout that has been through ./autogen.sh.

set -euo pipefail

work=${1:?usage: $0 WORK_DIR [CONFIGURE_ARGS...]}
shift
mkdir -p "$work"
work=$(cd "$work" && pwd)
prefix=$work/install
jobs=$(nproc 2>/dev/null || echo 4)

./configure --prefix="$prefix" --enable-shared --disable-static \
    --enable-wc-build-config-check --enable-tls-build-config-check "$@"
make -j"$jobs"
make install

if [ -x tests/unit.test ]; then
    ./tests/unit.test --api -test_wc_BuildConfig -test_wc_BuildConfigNames \
        -test_wolfSSL_BuildConfig -test_wolfSSL_BuildConfigNames
fi

inc=$prefix/include
app=$work/app.c
{
    echo '#include <wolfssl/options.h>'
    echo '#include <wolfssl/wolfcrypt/settings.h>'
    # Skipped: port headers, which only compile on their platforms, and the
    # math backends, which conflict with each other (wolfmath.h includes
    # the configured one).
    (cd "$inc" && find wolfssl -name '*.h' | LC_ALL=C sort) | \
        grep -v -E '^wolfssl/(options|(wolfcrypt/)?build_check(_list|_common)?)\.h$' | \
        grep -v -E '^wolfssl/wolfcrypt/port/' | \
        grep -v -E '^wolfssl/wolfcrypt/(integer|tfm|sp_int)\.h$' | \
        while read -r h; do
            echo "#include <$h>"
        done
    echo '#include <wolfssl/wolfcrypt/build_check.h>'
    echo '#include <wolfssl/build_check.h>'
    cat <<'EOF'
#include <stdio.h>
#ifndef WC_BUILD_CONFIG_CHECK
    #error "WC_BUILD_CONFIG_CHECK is not defined in options.h"
#endif
#if !defined(WOLFCRYPT_ONLY) && !defined(WOLFSSL_BUILD_CONFIG_CHECK)
    #error "WOLFSSL_BUILD_CONFIG_CHECK is not defined in options.h"
#endif
int main(void)
{
    char desc[2048] = "(no description: WC_BUILD_CONFIG_DESCRIBE is off)";
    word32 mismatch = 0;
    int failed = 0;
#ifdef WC_BUILD_CONFIG_DESCRIBE
    int ret = wc_CheckBuildConfigEx(&mismatch, desc, (word32)sizeof(desc));
#else
    int ret = wc_CheckBuildConfig(&mismatch);
#endif
    if (ret != 0) {
        printf("wolfCrypt build config mismatch (%d, 0x%x): %s\n", ret,
               (unsigned)mismatch, desc);
        failed = 1;
    }
#ifdef WOLFSSL_BUILD_CONFIG_CHECK
    mismatch = 0;
  #ifdef WOLFSSL_BUILD_CONFIG_DESCRIBE
    ret = wolfSSL_CheckBuildConfigEx(&mismatch, desc, (word32)sizeof(desc));
  #else
    ret = wolfSSL_CheckBuildConfig(&mismatch);
  #endif
    if (ret != 0) {
        printf("TLS build config mismatch (%d, 0x%x): %s\n", ret,
               (unsigned)mismatch, desc);
        failed = 1;
    }
#endif
    if (failed) {
        return 1;
    }
    printf("build config matches\n");
    return 0;
}
EOF
} > "$app"

${CC:-cc} -I"$inc" -o "$work/app" "$app" -L"$prefix/lib" -lwolfssl
LD_LIBRARY_PATH=$prefix/lib "$work/app"

# openssl/obj_mac.h first: it includes only the SN_* names from asn.h, so
# the types in the rest of asn.h (DecodedCert, DNS_entry, ...) stay hidden
# from this file. Some headers need those types and then do not compile
# (pkcs7.h, and ssl.h with OPENSSL_ALL), so test each build_check.h where the
# headers it includes compile in that order: it must then compile too, record
# the hidden types as unknown, and match.
direct_includes() { # header -> the wolfSSL headers it includes directly
    printf '#include <wolfssl/options.h>\n#include <%s>\n' "$1" |
        ${CC:-cc} -E -H -I"$inc" -x c - 2>&1 >/dev/null |
        sed -n 's|^\.\. '"$inc"'/||p' | grep -v 'build_check' || true
}
# wolfssl/build_check.h includes the wolfCrypt one, so the TLS probe takes
# the headers of both, and runs only if the wolfCrypt one passed.
objmac_hdrs=""
probe_hdrs=""
for h in wolfssl/wolfcrypt/build_check.h wolfssl/build_check.h; do
    probe_hdrs="$probe_hdrs $(direct_includes "$h")"
    probe=$work/probe_objmac.c
    {
        echo '#include <wolfssl/options.h>'
        echo '#include <wolfssl/openssl/obj_mac.h>'
        for d in $probe_hdrs; do echo "#include <$d>"; done
        echo 'int main(void) { return 0; }'
    } > "$probe"
    if ${CC:-cc} -I"$inc" -fsyntax-only "$probe" 2>/dev/null; then
        objmac_hdrs="$objmac_hdrs $h"
    else
        echo "obj_mac.h first: the headers $h includes do not compile; skipped"
        break
    fi
done

if [ -n "$objmac_hdrs" ]; then
    app2=$work/app_objmac.c
    {
        echo '#include <wolfssl/options.h>'
        echo '#include <wolfssl/openssl/obj_mac.h>'
        for h in $objmac_hdrs; do echo "#include <$h>"; done
        cat <<'EOF'
#include <stdio.h>
int main(void)
{
    word32 mismatch = 0;
    int ret = 0;
#ifdef WOLF_CRYPT_BUILD_CHECK_H
    ret = wc_CheckBuildConfig(&mismatch);
#endif
#if defined(WOLFSSL_BUILD_CHECK_H) && defined(WOLFSSL_BUILD_CONFIG_CHECK)
    if (ret == 0) {
        ret = wolfSSL_CheckBuildConfig(&mismatch);
    }
#endif
    if (ret != 0) {
        printf("obj_mac.h first: build config mismatch (%d, 0x%x)\n", ret,
               (unsigned)mismatch);
        return 1;
    }
    printf("obj_mac.h first: build config matches\n");
    return 0;
}
EOF
    } > "$app2"

    ${CC:-cc} -I"$inc" -o "$work/app_objmac" "$app2" -L"$prefix/lib" -lwolfssl
    LD_LIBRARY_PATH=$prefix/lib "$work/app_objmac"
fi
