#!/bin/sh
# run.sh
#
# Copyright (C) 2006-2026 wolfSSL Inc.
#
# This file is part of wolfSSL.
#
# wolfSSL is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 3 of the License, or
# (at your option) any later version.
#
# wolfSSL is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA

# HMAC test for a WOLFSSL_MAXQ108X build on a stock host, where test.c stands in
# for the port and the vendor SDK. WOLFSSL_HMAC_COPY_HASH must be rejected with
# crypto callbacks and build without. Exit 0 = pass. Run from the repo root.
set -u
dir=tests/maxq108x-hmac
out="${TMPDIR:-/tmp}/maxq108x-hmac-test.$$"
flags="-DWOLFSSL_USER_SETTINGS -I $dir -I ."
status=0
if cc $flags -DWOLF_CRYPTO_CB -o "$out" \
        "$dir/test.c" \
        wolfcrypt/src/hmac.c \
        wolfcrypt/src/sha256.c \
        wolfcrypt/src/sha512.c \
        wolfcrypt/src/hash.c \
        wolfcrypt/src/cryptocb.c \
        wolfcrypt/src/memory.c \
        wolfcrypt/src/logging.c \
        wolfcrypt/src/error.c && "$out"; then
    echo "OK: MAXQ108x HMAC test passes."
else
    echo "FAIL: MAXQ108x HMAC test" >&2
    status=1
fi
rm -f "$out"
if cc $flags -DWOLF_CRYPTO_CB -DWOLFSSL_HMAC_COPY_HASH -fsyntax-only \
        wolfcrypt/src/hmac.c 2>&1 | \
        grep -q "WOLFSSL_HMAC_COPY_HASH holds a device hash"; then
    echo "OK: WOLFSSL_HMAC_COPY_HASH is rejected with crypto callbacks."
else
    echo "FAIL: WOLFSSL_HMAC_COPY_HASH is accepted with crypto callbacks" >&2
    status=1
fi
if cc $flags -DWOLFSSL_HMAC_COPY_HASH -fsyntax-only wolfcrypt/src/hmac.c; then
    echo "OK: WOLFSSL_HMAC_COPY_HASH builds without crypto callbacks."
else
    echo "FAIL: WOLFSSL_HMAC_COPY_HASH without crypto callbacks" >&2
    status=1
fi
exit $status
