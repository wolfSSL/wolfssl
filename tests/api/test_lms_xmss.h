/* test_lms_xmss.h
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

#ifndef WOLFCRYPT_TEST_LMS_XMSS_H
#define WOLFCRYPT_TEST_LMS_XMSS_H

#include <tests/api/api_decl.h>

int test_wc_LmsKey_sign_verify(void);
int test_wc_LmsKey_verify_mixed_params(void);
int test_wc_LmsKey_verify_mixed_hash(void);
int test_wc_LmsKey_write_fail(void);
int test_wc_LmsKey_reload_cache(void);
int test_wc_LmsKey_reload_devid(void);
int test_wc_LmsKey_reload_no_pub(void);
int test_wc_LmsKey_reload_devid_verify(void);
int test_wc_LmsKey_reload_fail_sigsleft(void);
int test_wc_LmsKey_makekey_fail_sigsleft(void);
int test_wc_LmsKey_keygen_no_sigsleft(void);
int test_wc_LmsKey_id_sigsleft(void);
int test_wc_LmsKey_id_verify(void);
int test_wc_LmsKey_cb_only_no_device(void);
int test_wc_XmssKey_reload_devid(void);
int test_wc_XmssKey_reload_no_pub(void);
int test_wc_XmssKey_reload_devid_verify(void);
int test_wc_XmssKey_keygen_sign_declined(void);
int test_wc_XmssKey_id_sigsleft(void);
int test_wc_XmssKey_id_verify(void);
int test_wc_XmssKey_cb_only_no_device(void);
int test_wc_LmsKey_reload_subtree_boundary(void);
int test_rfc9802_lms_x509_verify(void);
int test_rfc9802_xmss_x509_verify(void);
int test_rfc9802_lms_x509_gen(void);
int test_rfc9802_xmss_x509_gen(void);
int test_wc_LmsDecisionCoverage(void);
int test_wc_LmsFeatureCoverage(void);
int test_wc_XmssDecisionCoverage(void);
int test_wc_XmssFeatureCoverage(void);
int test_wc_LmsKey_make_key_id_dev(void);
int test_wc_XmssKey_make_key_id_dev(void);
int test_wc_XmssKey_sign_last_leaf(void);
int test_wc_XmssKey_mt_last_leaf(void);

/* LMS, and RFC 9802 (HSS/LMS and XMSS/XMSS^MT in X.509). */
#define TEST_LMS_XMSS_DECLS                                                  \
    TEST_DECL_GROUP("lms", test_wc_LmsKey_sign_verify),                 \
    TEST_DECL_GROUP("lms", test_wc_LmsKey_verify_mixed_params),         \
    TEST_DECL_GROUP("lms", test_wc_LmsKey_verify_mixed_hash),           \
    TEST_DECL_GROUP("lms", test_wc_LmsKey_write_fail),                  \
    TEST_DECL_GROUP("lms", test_wc_LmsKey_reload_cache),                \
    TEST_DECL_GROUP("lms", test_wc_LmsKey_reload_devid),                \
    TEST_DECL_GROUP("lms", test_wc_LmsKey_reload_no_pub),               \
    TEST_DECL_GROUP("lms", test_wc_LmsKey_reload_devid_verify),         \
    TEST_DECL_GROUP("lms", test_wc_LmsKey_reload_fail_sigsleft),        \
    TEST_DECL_GROUP("lms", test_wc_LmsKey_makekey_fail_sigsleft),       \
    TEST_DECL_GROUP("lms", test_wc_LmsKey_keygen_no_sigsleft),          \
    TEST_DECL_GROUP("lms", test_wc_LmsKey_id_sigsleft),                 \
    TEST_DECL_GROUP("lms", test_wc_LmsKey_id_verify),                   \
    TEST_DECL_GROUP("lms", test_wc_LmsKey_cb_only_no_device),           \
    TEST_DECL_GROUP("xmss", test_wc_XmssKey_reload_devid),              \
    TEST_DECL_GROUP("xmss", test_wc_XmssKey_reload_no_pub),             \
    TEST_DECL_GROUP("xmss", test_wc_XmssKey_reload_devid_verify),       \
    TEST_DECL_GROUP("xmss", test_wc_XmssKey_keygen_sign_declined),      \
    TEST_DECL_GROUP("xmss", test_wc_XmssKey_id_sigsleft),               \
    TEST_DECL_GROUP("xmss", test_wc_XmssKey_id_verify),                 \
    TEST_DECL_GROUP("xmss", test_wc_XmssKey_cb_only_no_device),         \
    TEST_DECL_GROUP("lms", test_wc_LmsKey_reload_subtree_boundary),     \
    TEST_DECL_GROUP("lms", test_rfc9802_lms_x509_verify),               \
    TEST_DECL_GROUP("xmss", test_rfc9802_xmss_x509_verify),             \
    TEST_DECL_GROUP("lms", test_rfc9802_lms_x509_gen),                  \
    TEST_DECL_GROUP("xmss", test_rfc9802_xmss_x509_gen),                \
    TEST_DECL_GROUP("lms", test_wc_LmsDecisionCoverage),               \
    TEST_DECL_GROUP("lms", test_wc_LmsFeatureCoverage),               \
    TEST_DECL_GROUP("xmss", test_wc_XmssDecisionCoverage),            \
    TEST_DECL_GROUP("xmss", test_wc_XmssFeatureCoverage),             \
    TEST_DECL_GROUP("lms", test_wc_LmsKey_make_key_id_dev),        \
    TEST_DECL_GROUP("xmss", test_wc_XmssKey_make_key_id_dev),     \
    TEST_DECL_GROUP("xmss", test_wc_XmssKey_sign_last_leaf),       \
    TEST_DECL_GROUP("xmss", test_wc_XmssKey_mt_last_leaf)

#endif /* WOLFCRYPT_TEST_LMS_XMSS_H */
