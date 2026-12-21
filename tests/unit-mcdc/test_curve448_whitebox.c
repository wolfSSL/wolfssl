/* test_curve448_whitebox.c
 *
 * Copyright (C) 2006-2026 wolfSSL Inc.
 *
 * This file is part of wolfSSL.
 *
 * wolfSSL is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfSSL is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(HAVE_CURVE448) && defined(HAVE_CURVE448_SHARED_SECRET) && \
    !defined(WOLF_CRYPTO_CB_ONLY_CURVE448) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS)
#include <wolfssl/wolfcrypt/curve448.h>

/* The software backend normally succeeds. A callback error would return
 * before reaching the software path in either public entry point. */
static int backendError;
#define curve448(r, n, a) (backendError ? backendError : curve448((r), (n), (a)))
#include <wolfcrypt/src/curve448.c>
#undef curve448

int main(void)
{
    curve448_key priv, peer;
    byte pub[CURVE448_PUB_KEY_SIZE];
    byte out[CURVE448_PUB_KEY_SIZE];
    word32 len = sizeof(out);
    int failed = 0;

    if (wc_curve448_init(&priv) != 0)
        return 1;
    if (wc_curve448_init(&peer) != 0) {
        wc_curve448_free(&priv);
        return 1;
    }

    /* Use the same clamped scalar and base point for both operations. */
    XMEMSET(priv.k, 0, sizeof(priv.k));
    priv.k[sizeof(priv.k) - 1] = 0x80;
    priv.privSet = 1;
    XMEMSET(peer.p, 0, sizeof(peer.p));
    peer.p[0] = 5;
    peer.pubSet = 1;
    if (wc_curve448_generic(sizeof(pub), pub, sizeof(priv.k), priv.k,
                sizeof(peer.p), peer.p) != 0 ||
            wc_curve448_shared_secret_ex(&priv, &peer, out, &len,
                EC448_LITTLE_ENDIAN) != 0 ||
            len != sizeof(pub) || XMEMCMP(pub, out, sizeof(pub)) != 0)
        failed = 1;

#ifndef WOLFSSL_NO_ECDHX_SHARED_ZERO_CHECK
    /* A successful operation producing zero must report the range error.
     * With the same input a backend error must be preserved instead. */
    peer.p[0] = 0;
    if (wc_curve448_generic(sizeof(pub), pub, sizeof(priv.k), priv.k,
                sizeof(peer.p), peer.p) != WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E) ||
            wc_curve448_shared_secret_ex(&priv, &peer, out, &len,
                EC448_LITTLE_ENDIAN) != WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E))
        failed = 1;
#endif
    backendError = WC_NO_ERR_TRACE(WC_HW_E);
    if (wc_curve448_generic(sizeof(pub), pub, sizeof(priv.k), priv.k,
                sizeof(peer.p), peer.p) != backendError ||
            wc_curve448_shared_secret_ex(&priv, &peer, out, &len,
                EC448_LITTLE_ENDIAN) != backendError)
        failed = 1;
    wc_curve448_free(&peer);
    wc_curve448_free(&priv);
    return failed;
}
#else
int main(void)
{
    return 0;
}
#endif
