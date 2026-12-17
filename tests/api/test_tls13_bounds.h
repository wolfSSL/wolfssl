/* test_tls13_bounds.h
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

#ifndef WOLFCRYPT_TEST_TLS13_BOUNDS_H
#define WOLFCRYPT_TEST_TLS13_BOUNDS_H

#include <tests/api/api_decl.h>

int test_tls13_ch_legacy_version_below_ssl3(void);
int test_tls13_ch_legacy_version_is_tls13(void);
int test_tls13_ch_legacy_version_major_above_ssl3(void);
int test_tls13_ch_legacy_version_below_tls12(void);
int test_tls13_ch_legacy_downgrade_below_min(void);
int test_tls13_ch_legacy_downgrade_major_above(void);
int test_tls13_sh_legacy_version_below_tls12(void);
int test_tls13_sh_legacy_version_major_mismatch(void);
int test_tls13_cert_empty_ext_split(void);
int test_tls13_cert_24bit_limit(void);
int test_tls12_cert_24bit_limit(void);
int test_tls13_server_cert_fragment_want_write(void);
int test_tls13_client_cert_fragment_want_write(void);
int test_tls13_sh_empty_extensions_block(void);
int test_tls13_ch_supported_versions_tls12_only(void);
int test_tls13_ech_accepted_handshake(void);
int test_tls13_ech_rejected_handshake(void);
int test_tls13_mutual_auth_ecdsa(void);
int test_tls13_mutual_auth_ed25519(void);
int test_tls13_mutual_auth_ed448(void);
int test_tls13_mutual_auth_rsa(void);
int test_tls13_ffdhe_pms_too_small(void);

#define TEST_TLS13_BOUNDS_DECLS                                             \
    TEST_DECL_GROUP("tls13", test_tls13_ch_legacy_version_below_ssl3),      \
    TEST_DECL_GROUP("tls13", test_tls13_ch_legacy_version_is_tls13),        \
    TEST_DECL_GROUP("tls13", test_tls13_ch_legacy_version_major_above_ssl3),\
    TEST_DECL_GROUP("tls13", test_tls13_ch_legacy_version_below_tls12),     \
    TEST_DECL_GROUP("tls13", test_tls13_ch_legacy_downgrade_below_min),     \
    TEST_DECL_GROUP("tls13", test_tls13_ch_legacy_downgrade_major_above),   \
    TEST_DECL_GROUP("tls13", test_tls13_sh_legacy_version_below_tls12),     \
    TEST_DECL_GROUP("tls13", test_tls13_sh_legacy_version_major_mismatch),  \
    TEST_DECL_GROUP("tls13", test_tls13_cert_empty_ext_split),              \
    TEST_DECL_GROUP("tls13", test_tls13_cert_24bit_limit),                  \
    TEST_DECL_GROUP("tls13", test_tls12_cert_24bit_limit),                  \
    TEST_DECL_GROUP("tls13", test_tls13_server_cert_fragment_want_write),   \
    TEST_DECL_GROUP("tls13", test_tls13_client_cert_fragment_want_write),   \
    TEST_DECL_GROUP("tls13", test_tls13_sh_empty_extensions_block),         \
    TEST_DECL_GROUP("tls13", test_tls13_ch_supported_versions_tls12_only),  \
    TEST_DECL_GROUP("tls13", test_tls13_ech_accepted_handshake),            \
    TEST_DECL_GROUP("tls13", test_tls13_ech_rejected_handshake),            \
    TEST_DECL_GROUP("tls13", test_tls13_mutual_auth_ecdsa),                 \
    TEST_DECL_GROUP("tls13", test_tls13_mutual_auth_ed25519),               \
    TEST_DECL_GROUP("tls13", test_tls13_mutual_auth_ed448),                 \
    TEST_DECL_GROUP("tls13", test_tls13_mutual_auth_rsa),                   \
    TEST_DECL_GROUP("tls13", test_tls13_ffdhe_pms_too_small)

#endif /* WOLFCRYPT_TEST_TLS13_BOUNDS_H */
