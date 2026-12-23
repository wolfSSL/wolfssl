/* test_ossl_x509_ext.c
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

#include <tests/unit.h>

#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#include <wolfssl/ssl.h>
#include <wolfssl/openssl/x509v3.h>
#include <wolfssl/internal.h>
#ifdef OPENSSL_EXTRA
    #include <wolfssl/openssl/pem.h>
#endif
#include <tests/api/api.h>
#include <tests/api/test_ossl_x509_ext.h>

/* A lone "." dNSName constraint base covers every DNS name, except with
 * OPENSSL_COMPATIBLE_DEFAULTS where it matches no name. */
#ifdef OPENSSL_COMPATIBLE_DEFAULTS
    #define NC_DNS_DOT_BASE_MATCH 0
#else
    #define NC_DNS_DOT_BASE_MATCH 1
#endif

int test_wolfSSL_X509_get_extension_flags(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)) && !defined(NO_RSA)
    XFILE f = XBADFILE;
    X509* x509 = NULL;
    unsigned int extFlags;
    unsigned int keyUsageFlags;
    unsigned int extKeyUsageFlags;

    ExpectIntEQ(X509_get_extension_flags(NULL), 0);
    ExpectIntEQ(X509_get_key_usage(NULL), 0);
    ExpectIntEQ(X509_get_extended_key_usage(NULL), 0);
    ExpectNotNull(x509 = wolfSSL_X509_new());
    ExpectIntEQ(X509_get_extension_flags(x509), 0);
    ExpectIntEQ(X509_get_key_usage(x509), -1);
    ExpectIntEQ(X509_get_extended_key_usage(x509), 0);
    wolfSSL_X509_free(x509);
    x509 = NULL;

    /* client-int-cert.pem has the following extension flags. */
    extFlags = EXFLAG_KUSAGE | EXFLAG_XKUSAGE;
    /* and the following key usage flags. */
    keyUsageFlags = KU_DIGITAL_SIGNATURE
                  | KU_NON_REPUDIATION
                  | KU_KEY_ENCIPHERMENT;
    /* and the following extended key usage flags. */
    extKeyUsageFlags = XKU_SSL_CLIENT | XKU_SMIME;

    ExpectTrue((f = XFOPEN("./certs/intermediate/client-int-cert.pem", "rb")) !=
        XBADFILE);
    ExpectNotNull(x509 = PEM_read_X509(f, NULL, NULL, NULL));
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }
    ExpectIntEQ(X509_get_extension_flags(x509), extFlags);
    ExpectIntEQ(X509_get_key_usage(x509), keyUsageFlags);
    ExpectIntEQ(X509_get_extended_key_usage(x509), extKeyUsageFlags);
    X509_free(x509);
    x509 = NULL;

    /* client-cert-ext.pem has the following extension flags. */
    extFlags = EXFLAG_KUSAGE;
    /* and the following key usage flags. */
    keyUsageFlags = KU_DIGITAL_SIGNATURE
                  | KU_KEY_CERT_SIGN
                  | KU_CRL_SIGN;

    ExpectTrue((f = fopen("./certs/client-cert-ext.pem", "rb")) != XBADFILE);
    ExpectNotNull(x509 = PEM_read_X509(f, NULL, NULL, NULL));
    if (f != XBADFILE)
        XFCLOSE(f);
    ExpectIntEQ(X509_get_extension_flags(x509), extFlags);
    ExpectIntEQ(X509_get_key_usage(x509), keyUsageFlags);
    X509_free(x509);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_get_ext(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)) && !defined(NO_RSA)
    int ret = 0;
    XFILE f = XBADFILE;
    WOLFSSL_X509* x509 = NULL;
    WOLFSSL_X509_EXTENSION* foundExtension;

    ExpectTrue((f = XFOPEN("./certs/server-cert.pem", "rb")) != XBADFILE);
    ExpectNotNull(x509 = wolfSSL_PEM_read_X509(f, NULL, NULL, NULL));
    if (f != XBADFILE)
        XFCLOSE(f);
    ExpectIntEQ((ret = wolfSSL_X509_get_ext_count(x509)), 5);

    /* wolfSSL_X509_get_ext() valid input */
    ExpectNotNull(foundExtension = wolfSSL_X509_get_ext(x509, 0));

    /* wolfSSL_X509_get_ext() valid x509, idx out of bounds */
    ExpectNull(foundExtension = wolfSSL_X509_get_ext(x509, -1));
    ExpectNull(foundExtension = wolfSSL_X509_get_ext(x509, 100));

    /* wolfSSL_X509_get_ext() NULL x509, idx out of bounds */
    ExpectNull(foundExtension = wolfSSL_X509_get_ext(NULL, -1));
    ExpectNull(foundExtension = wolfSSL_X509_get_ext(NULL, 100));

    /* wolfSSL_X509_get_ext() NULL x509, valid idx */
    ExpectNull(foundExtension = wolfSSL_X509_get_ext(NULL, 0));

    ExpectNull(wolfSSL_X509_get0_extensions(NULL));

    wolfSSL_X509_free(x509);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_get_ext_by_NID(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)) && !defined(NO_RSA)
    int rc = 0;
    XFILE f = XBADFILE;
    WOLFSSL_X509* x509 = NULL;
    ASN1_OBJECT* obj = NULL;

    ExpectNotNull(x509 = wolfSSL_X509_new());
    ExpectIntEQ(wolfSSL_X509_get_ext_by_NID(x509, NID_basic_constraints, -1),
        WOLFSSL_FATAL_ERROR);
    wolfSSL_X509_free(x509);
    x509 = NULL;

    ExpectTrue((f = XFOPEN("./certs/server-cert.pem", "rb")) != XBADFILE);
    ExpectNotNull(x509 = wolfSSL_PEM_read_X509(f, NULL, NULL, NULL));
    if (f != XBADFILE)
        XFCLOSE(f);

    ExpectIntGE(rc = wolfSSL_X509_get_ext_by_NID(x509, NID_basic_constraints,
        -1), 0);
    ExpectIntGE(wolfSSL_X509_get_ext_by_NID(x509, NID_basic_constraints, 20),
        -1);

    /* Start search from last location (should fail) */
    ExpectIntGE(rc = wolfSSL_X509_get_ext_by_NID(x509, NID_basic_constraints,
        rc), -1);

    ExpectIntGE(rc = wolfSSL_X509_get_ext_by_NID(x509, NID_basic_constraints,
        -2), -1);

    ExpectIntEQ(rc = wolfSSL_X509_get_ext_by_NID(NULL, NID_basic_constraints,
        -1), -1);

    ExpectIntEQ(rc = wolfSSL_X509_get_ext_by_NID(x509, NID_undef, -1), -1);

    /* NID_ext_key_usage, check also its nid and oid */
    ExpectIntGT(rc = wolfSSL_X509_get_ext_by_NID(x509, NID_ext_key_usage, -1),
        -1);
    ExpectNotNull(obj = wolfSSL_X509_EXTENSION_get_object(wolfSSL_X509_get_ext(
        x509, rc)));
    ExpectIntEQ(obj->nid, NID_ext_key_usage);
    ExpectIntEQ(obj->type, EXT_KEY_USAGE_OID);

    wolfSSL_X509_free(x509);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_get_ext_subj_alt_name(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)) && !defined(NO_RSA)
    int rc = 0;
    XFILE f = XBADFILE;
    WOLFSSL_X509* x509 = NULL;
    WOLFSSL_X509_EXTENSION* ext = NULL;
    WOLFSSL_ASN1_STRING* sanString = NULL;
    byte* sanDer = NULL;

    const byte expectedDer[] = {
        0x30, 0x13, 0x82, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e,
        0x63, 0x6f, 0x6d, 0x87, 0x04, 0x7f, 0x00, 0x00, 0x01};

    ExpectTrue((f = XFOPEN("./certs/server-cert.pem", "rb")) != XBADFILE);
    ExpectNotNull(x509 = PEM_read_X509(f, NULL, NULL, NULL));
    if (f != XBADFILE)
        XFCLOSE(f);

    ExpectIntNE(rc = X509_get_ext_by_NID(x509, NID_subject_alt_name, -1), -1);
    ExpectNotNull(ext = X509_get_ext(x509, rc));
    ExpectNotNull(sanString = X509_EXTENSION_get_data(ext));
    ExpectIntEQ(ASN1_STRING_length(sanString), sizeof(expectedDer));
    ExpectNotNull(sanDer = ASN1_STRING_data(sanString));
    ExpectIntEQ(XMEMCMP(sanDer, expectedDer, sizeof(expectedDer)), 0);

    X509_free(x509);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_set_ext(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)) && !defined(NO_RSA)
    WOLFSSL_X509* x509 = NULL;
    XFILE f = XBADFILE;
    int loc;

    ExpectNull(wolfSSL_X509_set_ext(NULL, 0));

    ExpectNotNull(x509 = wolfSSL_X509_new());
    /* Location too small. */
    ExpectNull(wolfSSL_X509_set_ext(x509, -1));
    /* Location too big. */
    ExpectNull(wolfSSL_X509_set_ext(x509, 1));
    /* No DER encoding. */
    ExpectNull(wolfSSL_X509_set_ext(x509, 0));
    wolfSSL_X509_free(x509);
    x509 = NULL;

    ExpectTrue((f = XFOPEN("./certs/server-cert.pem", "rb")) != XBADFILE);
    ExpectNotNull(x509 = PEM_read_X509(f, NULL, NULL, NULL));
    if (f != XBADFILE) {
        XFCLOSE(f);
    }
    for (loc = 0; loc < wolfSSL_X509_get_ext_count(x509); loc++) {
        ExpectNotNull(wolfSSL_X509_set_ext(x509, loc));
    }

    wolfSSL_X509_free(x509);
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)
static int test_X509_add_basic_constraints(WOLFSSL_X509* x509)
{
    EXPECT_DECLS;
    const byte basicConsObj[] = { 0x06, 0x03, 0x55, 0x1d, 0x13 };
    const byte* p;
    WOLFSSL_X509_EXTENSION* ext = NULL;
    WOLFSSL_ASN1_OBJECT* obj = NULL;
    ASN1_INTEGER* pathLen = NULL;

    p = basicConsObj;
    ExpectNotNull(obj = wolfSSL_d2i_ASN1_OBJECT(NULL, &p,
        sizeof(basicConsObj)));
    if (obj != NULL) {
        obj->type = NID_basic_constraints;
    }
    ExpectNotNull(pathLen = wolfSSL_ASN1_INTEGER_new());
    ExpectIntEQ(wolfSSL_ASN1_INTEGER_set(pathLen, 2), 1);
    if (obj != NULL) {
        obj->ca = 0;
    }
    ExpectNotNull(ext = wolfSSL_X509_EXTENSION_new());
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_object(ext, obj), WOLFSSL_SUCCESS);
    if (ext != NULL && ext->obj != NULL) {
        ext->obj->ca = 0;
        ext->obj->pathlen = pathLen;
    }
    ExpectIntEQ(wolfSSL_X509_add_ext(x509, ext, -1), WOLFSSL_SUCCESS);
    ExpectIntEQ(x509->isCa, 0);
    ExpectIntEQ(x509->pathLength, 2);
    ExpectIntEQ(x509->pathLengthSet, 1);
    if (ext != NULL && ext->obj != NULL) {
        /* Add second time to without path length. */
        ext->obj->ca = 1;
        ext->obj->pathlen = NULL;
    }
    ExpectIntEQ(wolfSSL_X509_add_ext(x509, ext, -1), WOLFSSL_SUCCESS);
    ExpectIntEQ(x509->isCa, 1);
    ExpectIntEQ(x509->pathLength, 2);
    ExpectIntEQ(x509->pathLengthSet, 1);
    ExpectIntEQ(wolfSSL_X509_get_isSet_pathLength(NULL), 0);
    ExpectIntEQ(wolfSSL_X509_get_isSet_pathLength(x509), 1);
    ExpectIntEQ(wolfSSL_X509_get_pathLength(NULL), 0);
    ExpectIntEQ(wolfSSL_X509_get_pathLength(x509), 2);

    wolfSSL_ASN1_INTEGER_free(pathLen);
    wolfSSL_ASN1_OBJECT_free(obj);
    wolfSSL_X509_EXTENSION_free(ext);

    return EXPECT_RESULT();
}

static int test_X509_add_key_usage(WOLFSSL_X509* x509)
{
    EXPECT_DECLS;
    const byte objData[] = { 0x06, 0x03, 0x55, 0x1d, 0x0f };
    const byte data[] = { 0x04, 0x02, 0x01, 0x80 };
    const byte emptyData[] = { 0x04, 0x00 };
    const char* strData = "digitalSignature,keyCertSign";
    const byte* p;
    WOLFSSL_X509_EXTENSION* ext = NULL;
    WOLFSSL_ASN1_OBJECT* obj = NULL;
    WOLFSSL_ASN1_STRING* str = NULL;

    p = objData;
    ExpectNotNull(obj = wolfSSL_d2i_ASN1_OBJECT(NULL, &p, sizeof(objData)));
    if (obj != NULL) {
        obj->type = NID_key_usage;
    }
    p = data;
    ExpectNotNull(str = d2i_ASN1_OCTET_STRING(NULL, &p, (long)sizeof(data)));
    ExpectNotNull(ext = wolfSSL_X509_EXTENSION_new());
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_object(ext, obj), WOLFSSL_SUCCESS);
    /* No Data - no change. */
    ExpectIntEQ(wolfSSL_X509_add_ext(x509, ext, -1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_data(ext, str), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_add_ext(x509, ext, -1), WOLFSSL_SUCCESS);
    ExpectIntEQ(x509->keyUsage, KEYUSE_DECIPHER_ONLY | KEYUSE_ENCIPHER_ONLY);

    /* Add second time with string to interpret. */
    wolfSSL_ASN1_STRING_free(str);
    str = NULL;
    ExpectNotNull(str = wolfSSL_ASN1_STRING_new());
    ExpectIntEQ(ASN1_STRING_set(str, strData, (word32)XSTRLEN(strData) + 1),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_data(ext, str), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_add_ext(x509, ext, -1), WOLFSSL_SUCCESS);
    ExpectIntEQ(x509->keyUsage, KEYUSE_DIGITAL_SIG | KEYUSE_KEY_CERT_SIGN);

    /* Empty data. */
    wolfSSL_ASN1_STRING_free(str);
    str = NULL;
    p = emptyData;
    ExpectNotNull(str = d2i_ASN1_OCTET_STRING(NULL, &p,
        (long)sizeof(emptyData)));
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_data(ext, str), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_add_ext(x509, ext, -1), WOLFSSL_FAILURE);

    /* Invalid string to parse. */
    wolfSSL_ASN1_STRING_free(str);
    str = NULL;
    ExpectNotNull(str = wolfSSL_ASN1_STRING_new());
    ExpectIntEQ(ASN1_STRING_set(str, "bad", 4), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_data(ext, str), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_add_ext(x509, ext, -1), WOLFSSL_FAILURE);

    wolfSSL_ASN1_STRING_free(str);
    wolfSSL_ASN1_OBJECT_free(obj);
    wolfSSL_X509_EXTENSION_free(ext);

    return EXPECT_RESULT();
}

static int test_X509_add_ext_key_usage(WOLFSSL_X509* x509)
{
    EXPECT_DECLS;
    const byte objData[] = { 0x06, 0x03, 0x55, 0x1d, 0x25 };
    const byte data[] = { 0x04, 0x01, 0x01 };
    const byte emptyData[] = { 0x04, 0x00 };
    const char* strData = "serverAuth,codeSigning";
    const byte* p;
    WOLFSSL_X509_EXTENSION* ext = NULL;
    WOLFSSL_ASN1_OBJECT* obj = NULL;
    WOLFSSL_ASN1_STRING* str = NULL;

    p = objData;
    ExpectNotNull(obj = wolfSSL_d2i_ASN1_OBJECT(NULL, &p, sizeof(objData)));
    if (obj != NULL) {
        obj->type = NID_ext_key_usage;
    }
    p = data;
    ExpectNotNull(str = d2i_ASN1_OCTET_STRING(NULL, &p, (long)sizeof(data)));
    ExpectNotNull(ext = wolfSSL_X509_EXTENSION_new());
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_object(ext, obj), WOLFSSL_SUCCESS);
    /* No Data - no change. */
    ExpectIntEQ(wolfSSL_X509_add_ext(x509, ext, -1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_data(ext, str), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_add_ext(x509, ext, -1), WOLFSSL_SUCCESS);
    ExpectIntEQ(x509->extKeyUsage, EXTKEYUSE_ANY);

    /* Add second time with string to interpret. */
    wolfSSL_ASN1_STRING_free(str);
    str = NULL;
    ExpectNotNull(str = wolfSSL_ASN1_STRING_new());
    ExpectIntEQ(ASN1_STRING_set(str, strData, (word32)XSTRLEN(strData) + 1),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_data(ext, str), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_add_ext(x509, ext, -1), WOLFSSL_SUCCESS);
    ExpectIntEQ(x509->extKeyUsage, EXTKEYUSE_SERVER_AUTH | EXTKEYUSE_CODESIGN);

    /* Empty data. */
    wolfSSL_ASN1_STRING_free(str);
    str = NULL;
    p = emptyData;
    ExpectNotNull(str = d2i_ASN1_OCTET_STRING(NULL, &p,
        (long)sizeof(emptyData)));
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_data(ext, str), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_add_ext(x509, ext, -1), WOLFSSL_FAILURE);

    /* Invalid string to parse. */
    wolfSSL_ASN1_STRING_free(str);
    str = NULL;
    ExpectNotNull(str = wolfSSL_ASN1_STRING_new());
    ExpectIntEQ(ASN1_STRING_set(str, "bad", 4), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_data(ext, str), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_add_ext(x509, ext, -1), WOLFSSL_FAILURE);

    wolfSSL_ASN1_STRING_free(str);
    wolfSSL_ASN1_OBJECT_free(obj);
    wolfSSL_X509_EXTENSION_free(ext);

    return EXPECT_RESULT();
}

static int test_x509_add_auth_key_id(WOLFSSL_X509* x509)
{
    EXPECT_DECLS;
    const byte objData[] = { 0x06, 0x03, 0x55, 0x1d, 0x23 };
    const byte data[] = {
        0x04, 0x81, 0xcc, 0x30, 0x81, 0xc9, 0x80, 0x14,
        0x27, 0x8e, 0x67, 0x11, 0x74, 0xc3, 0x26, 0x1d,
        0x3f, 0xed, 0x33, 0x63, 0xb3, 0xa4, 0xd8, 0x1d,
        0x30, 0xe5, 0xe8, 0xd5, 0xa1, 0x81, 0x9a, 0xa4,
        0x81, 0x97, 0x30, 0x81, 0x94, 0x31, 0x0b, 0x30,
        0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02,
        0x55, 0x53, 0x31, 0x10, 0x30, 0x0e, 0x06, 0x03,
        0x55, 0x04, 0x08, 0x0c, 0x07, 0x4d, 0x6f, 0x6e,
        0x74, 0x61, 0x6e, 0x61, 0x31, 0x10, 0x30, 0x0e,
        0x06, 0x03, 0x55, 0x04, 0x07, 0x0c, 0x07, 0x42,
        0x6f, 0x7a, 0x65, 0x6d, 0x61, 0x6e, 0x31, 0x11,
        0x30, 0x0f, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c,
        0x08, 0x53, 0x61, 0x77, 0x74, 0x6f, 0x6f, 0x74,
        0x68, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55,
        0x04, 0x0b, 0x0c, 0x0a, 0x43, 0x6f, 0x6e, 0x73,
        0x75, 0x6c, 0x74, 0x69, 0x6e, 0x67, 0x31, 0x18,
        0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c,
        0x0f, 0x77, 0x77, 0x77, 0x2e, 0x77, 0x6f, 0x6c,
        0x66, 0x73, 0x73, 0x6c, 0x2e, 0x63, 0x6f, 0x6d,
        0x31, 0x1f, 0x30, 0x1d, 0x06, 0x09, 0x2a, 0x86,
        0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01, 0x16,
        0x10, 0x69, 0x6e, 0x66, 0x6f, 0x40, 0x77, 0x6f,
        0x6c, 0x66, 0x73, 0x73, 0x6c, 0x2e, 0x63, 0x6f,
        0x6d, 0x82, 0x14, 0x33, 0x44, 0x1a, 0xa8, 0x6c,
        0x01, 0xec, 0xf6, 0x60, 0xf2, 0x70, 0x51, 0x0a,
        0x4c, 0xd1, 0x14, 0xfa, 0xbc, 0xe9, 0x44
    };
    const byte* p;
    WOLFSSL_X509_EXTENSION* ext = NULL;
    WOLFSSL_ASN1_OBJECT* obj = NULL;
    WOLFSSL_ASN1_STRING* str = NULL;

    p = objData;
    ExpectNotNull(obj = wolfSSL_d2i_ASN1_OBJECT(NULL, &p, sizeof(objData)));
    if (obj != NULL) {
        obj->type = NID_authority_key_identifier;
    }
    p = data;
    ExpectNotNull(str = d2i_ASN1_OCTET_STRING(NULL, &p, (long)sizeof(data)));
    ExpectNotNull(ext = wolfSSL_X509_EXTENSION_new());
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_object(ext, obj), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_data(ext, str), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_add_ext(x509, ext, -1), WOLFSSL_SUCCESS);

    /* Add second time with string to interpret. */
    ExpectIntEQ(wolfSSL_X509_add_ext(x509, ext, -1), WOLFSSL_SUCCESS);

    wolfSSL_ASN1_STRING_free(str);
    wolfSSL_ASN1_OBJECT_free(obj);
    wolfSSL_X509_EXTENSION_free(ext);

    return EXPECT_RESULT();
}

static int test_x509_add_subj_key_id(WOLFSSL_X509* x509)
{
    EXPECT_DECLS;
    const byte objData[] = { 0x06, 0x03, 0x55, 0x1d, 0x0e };
    const byte data[] = {
        0x04, 0x16, 0x04, 0x14, 0xb3, 0x11, 0x32, 0xc9,
        0x92, 0x98, 0x84, 0xe2, 0xc9, 0xf8, 0xd0, 0x3b,
        0x6e, 0x03, 0x42, 0xca, 0x1f, 0x0e, 0x8e, 0x3c
    };
    const byte* p;
    WOLFSSL_X509_EXTENSION* ext = NULL;
    WOLFSSL_ASN1_OBJECT* obj = NULL;
    WOLFSSL_ASN1_STRING* str = NULL;

    p = objData;
    ExpectNotNull(obj = wolfSSL_d2i_ASN1_OBJECT(NULL, &p, sizeof(objData)));
    if (obj != NULL) {
        obj->type = NID_subject_key_identifier;
    }
    p = data;
    ExpectNotNull(str = d2i_ASN1_OCTET_STRING(NULL, &p, (long)sizeof(data)));
    ExpectNotNull(ext = wolfSSL_X509_EXTENSION_new());
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_object(ext, obj), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_data(ext, str), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_add_ext(x509, ext, -1), WOLFSSL_SUCCESS);
    /* Add second time with string to interpret. */
    ExpectIntEQ(wolfSSL_X509_add_ext(x509, ext, -1), WOLFSSL_SUCCESS);

    wolfSSL_ASN1_STRING_free(str);
    wolfSSL_ASN1_OBJECT_free(obj);
    wolfSSL_X509_EXTENSION_free(ext);

    return EXPECT_RESULT();
}
#endif

int test_wolfSSL_X509_add_ext(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)
    WOLFSSL_X509* x509 = NULL;
    WOLFSSL_X509_EXTENSION* ext_empty = NULL;
    WOLFSSL_X509_EXTENSION* ext = NULL;
    WOLFSSL_ASN1_OBJECT* obj = NULL;
    WOLFSSL_ASN1_STRING* data = NULL;
    const byte* p;
    const byte subjAltNameObj[] = { 0x06, 0x03, 0x55, 0x1d, 0x11 };
    const byte subjAltName[] = {
        0x04, 0x15, 0x30, 0x13, 0x82, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c,
        0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x87, 0x04, 0x7f, 0x00, 0x00, 0x01
    };

    ExpectNotNull(x509 = wolfSSL_X509_new());

    /* Create extension: Subject Alternative Name */
    ExpectNotNull(ext_empty = wolfSSL_X509_EXTENSION_new());
    p = subjAltName;
    ExpectNotNull(data = d2i_ASN1_OCTET_STRING(NULL, &p,
        (long)sizeof(subjAltName)));
    p = subjAltNameObj;
    ExpectNotNull(obj = wolfSSL_d2i_ASN1_OBJECT(NULL, &p,
        sizeof(subjAltNameObj)));
    if (obj != NULL) {
        obj->type = NID_subject_alt_name;
    }
    ExpectNotNull(ext = wolfSSL_X509_EXTENSION_new());
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_object(ext, obj), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_data(ext, data), WOLFSSL_SUCCESS);

    /* Failure cases. */
    ExpectIntEQ(wolfSSL_X509_add_ext(NULL, NULL, 0),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_X509_add_ext(x509, NULL, 0),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_X509_add_ext(NULL, ext, 0),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_X509_add_ext(NULL, NULL, -1),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_X509_add_ext(NULL, ext, -1),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_X509_add_ext(x509, NULL, -1),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_X509_add_ext(x509, ext, 0),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_X509_add_ext(x509, ext_empty, -1),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    /* Add: Subject Alternative Name */
    ExpectIntEQ(wolfSSL_X509_add_ext(x509, ext, -1), WOLFSSL_SUCCESS);
    /* Add second time to ensure no memory leaks. */
    ExpectIntEQ(wolfSSL_X509_add_ext(x509, ext, -1), WOLFSSL_SUCCESS);

    wolfSSL_X509_EXTENSION_free(ext);
    wolfSSL_ASN1_OBJECT_free(obj);
    wolfSSL_ASN1_STRING_free(data);
    wolfSSL_X509_EXTENSION_free(ext_empty);

    EXPECT_TEST(test_X509_add_basic_constraints(x509));
    EXPECT_TEST(test_X509_add_key_usage(x509));
    EXPECT_TEST(test_X509_add_ext_key_usage(x509));
    EXPECT_TEST(test_x509_add_auth_key_id(x509));
    EXPECT_TEST(test_x509_add_subj_key_id(x509));

    wolfSSL_X509_free(x509);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_add_ext_dirname_san_rejected(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && !defined(NO_RSA)
    WOLFSSL_X509* x509 = NULL;
    WOLFSSL_X509_EXTENSION* ext = NULL;
    WOLFSSL_ASN1_OBJECT* obj = NULL;
    WOLFSSL_GENERAL_NAME* gn = NULL;
    WOLFSSL_X509_NAME* dirName = NULL;
    WOLFSSL_STACK* sk = NULL;

    ExpectNotNull(x509 = wolfSSL_X509_new());
    ExpectNotNull(ext = wolfSSL_X509_EXTENSION_new());

    /* Build a GEN_DIRNAME GENERAL_NAME with a real directoryName so that
     * gn->d.directoryName aliases an X509_NAME object via the union. */
    ExpectNotNull(gn = wolfSSL_GENERAL_NAME_new());
    ExpectNotNull(dirName = wolfSSL_X509_NAME_new());
    ExpectIntEQ(wolfSSL_X509_NAME_add_entry_by_NID(dirName, NID_commonName,
        MBSTRING_UTF8, (unsigned char*)"dirname-san-test", -1, -1, 0), 1);
    if (gn != NULL) {
        /* Drop the default IA5 string and install the X509_NAME. */
        wolfSSL_ASN1_STRING_free(gn->d.ia5);
        gn->type = GEN_DIRNAME;
        gn->d.directoryName = dirName;
        dirName = NULL; /* gn owns the X509_NAME now */
    }

    /* Build the ext: SAN OID + ext_sk containing the DirName GENERAL_NAME. */
    ExpectNotNull(sk = wolfSSL_sk_new_null());
    if (sk != NULL) {
        sk->type = STACK_TYPE_GEN_NAME;
    }
    ExpectIntGT(wolfSSL_sk_GENERAL_NAME_push(sk, gn), 0);
    if (EXPECT_SUCCESS()) {
        gn = NULL; /* sk owns gn now */
    }

    ExpectNotNull(obj = wolfSSL_OBJ_nid2obj(NID_subject_alt_name));
    if (obj != NULL) {
        obj->type = NID_subject_alt_name;
        obj->nid  = NID_subject_alt_name;
    }
    if ((ext != NULL) && (obj != NULL) && (sk != NULL)) {
        ext->obj = obj;
        obj = NULL;       /* ext owns obj now */
        ext->ext_sk = sk;
        sk = NULL;        /* ext owns sk now */
    }

    /* The unsupported GeneralName type must be rejected safely, NOT crash
     * or read OOB via a type-confused d.ia5 dereference. */
    ExpectIntEQ(wolfSSL_X509_add_ext(x509, ext, -1),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    /* Cleanup. The success-path owners (set to NULL above) are no-ops. */
    wolfSSL_ASN1_OBJECT_free(obj);
    wolfSSL_sk_GENERAL_NAME_pop_free(sk, wolfSSL_GENERAL_NAME_free);
    wolfSSL_GENERAL_NAME_free(gn);
    wolfSSL_X509_NAME_free(dirName);
    wolfSSL_X509_EXTENSION_free(ext);
    wolfSSL_X509_free(x509);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_get_ext_count(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    int ret = 0;
    WOLFSSL_X509* x509 = NULL;
    const char ocspRootCaFile[] = "./certs/ocsp/root-ca-cert.pem";
    XFILE f = XBADFILE;

    /* NULL parameter check */
    ExpectIntEQ(X509_get_ext_count(NULL), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectNotNull(x509 = wolfSSL_X509_new());
    ExpectIntEQ(X509_get_ext_count(x509), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    wolfSSL_X509_free(x509);
    x509 = NULL;

    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(svrCertFile,
        SSL_FILETYPE_PEM));
    ExpectIntEQ(X509_get_ext_count(x509), 5);
    wolfSSL_X509_free(x509);

    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(ocspRootCaFile,
        SSL_FILETYPE_PEM));
    ExpectIntEQ(X509_get_ext_count(x509), 5);
    wolfSSL_X509_free(x509);

    ExpectTrue((f = XFOPEN("./certs/server-cert.pem", "rb")) != XBADFILE);
    ExpectNotNull(x509 = wolfSSL_PEM_read_X509(f, NULL, NULL, NULL));
    if (f != XBADFILE)
        XFCLOSE(f);

    /* wolfSSL_X509_get_ext_count() valid input */
    ExpectIntEQ((ret = wolfSSL_X509_get_ext_count(x509)), 5);

    wolfSSL_X509_free(x509);
#endif
    return EXPECT_RESULT();
}

/* Tests X509v3_get_ext_count, X509v3_get_ext_by_NID, and X509v3_get_ext
 * working with a stack retrieved from wolfSSL_X509_get0_extensions().
 */
int test_wolfSSL_X509_stack_extensions(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && \
    !defined(NO_RSA)
    WOLFSSL_X509* x509 = NULL;
    const WOLFSSL_STACK* ext_stack = NULL;
    WOLFSSL_X509_EXTENSION* ext = NULL;
    int idx = -1;
    int count = 0;
    XFILE f = XBADFILE;

    /* Load a certificate */
    ExpectTrue((f = XFOPEN("./certs/server-cert.pem", "rb")) != XBADFILE);
    ExpectNotNull(x509 = wolfSSL_PEM_read_X509(f, NULL, NULL, NULL));
    if (f != XBADFILE)
        XFCLOSE(f);

    /* Get the stack of extensions */
    ExpectNotNull(ext_stack = wolfSSL_X509_get0_extensions(x509));

    /* Test X509v3_get_ext_count */
    ExpectIntGT((count = X509v3_get_ext_count(ext_stack)), 0);

    /* Test X509v3_get_ext_by_NID - find Basic Constraints extension */
    ExpectIntGE((idx = X509v3_get_ext_by_NID(ext_stack, NID_basic_constraints,
                -1)), 0);

    /* Test X509v3_get_ext - get extension by index */
    ExpectNotNull(ext = X509v3_get_ext(ext_stack, idx));

    /* Verify that the extension is the correct one */
    ExpectIntEQ(wolfSSL_OBJ_obj2nid(wolfSSL_X509_EXTENSION_get_object(ext)),
               NID_basic_constraints);

    /* Test negative cases */
    ExpectIntEQ(X509v3_get_ext_by_NID(NULL, NID_basic_constraints, -1),
               WOLFSSL_FATAL_ERROR);
    ExpectNull(X509v3_get_ext(NULL, 0));
    ExpectNull(X509v3_get_ext(ext_stack, -1));
    ExpectNull(X509v3_get_ext(ext_stack, count));

    wolfSSL_X509_free(x509);
#endif
    return EXPECT_RESULT();
}

/* wolfSSL_X509_get0_extensions() returns a stack the X509 owns, so a later
 * call must hand back the same objects: an application holding an
 * X509_EXTENSION from an earlier call still reads through it. The encodings
 * the compat layer could not convert - here an explicit "critical FALSE",
 * which the certificate parser accepts - used to make the entry count differ
 * from X509_get_ext_count() and the getter rebuild the stack every call. */
int test_wolfSSL_X509_get0_extensions_stable(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && \
    defined(HAVE_ECC)
    /* keyUsage extension: OID 2.5.29.15 then BOOLEAN TRUE. */
    static const byte keyUsageCrit[] = {
        0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff
    };
    WOLFSSL_X509* x509 = NULL;
    const WOLFSSL_STACK* sk1 = NULL;
    const WOLFSSL_STACK* sk2 = NULL;
    WOLFSSL_X509_EXTENSION* ext = NULL;
    const unsigned char* p = NULL;
    byte* der = NULL;
    word32 derSz = 0;
    word32 i;
    int found = 0;
    XFILE f = XBADFILE;

    ExpectTrue((f = XFOPEN("./certs/server-ecc.der", "rb")) != XBADFILE);
    ExpectNotNull(der = (byte*)XMALLOC(FOURK_BUF, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if ((f != XBADFILE) && (der != NULL)) {
        derSz = (word32)XFREAD(der, 1, FOURK_BUF, f);
    }
    if (f != XBADFILE)
        XFCLOSE(f);
    ExpectIntGT(derSz, sizeof(keyUsageCrit));

    /* Turn the critical flag into an explicit FALSE. */
    for (i = 0; (der != NULL) && (i + sizeof(keyUsageCrit) <= derSz); i++) {
        if (XMEMCMP(der + i, keyUsageCrit, sizeof(keyUsageCrit)) == 0) {
            der[i + sizeof(keyUsageCrit) - 1] = 0x00;
            found = 1;
            break;
        }
    }
    ExpectIntEQ(found, 1);

    p = der;
    ExpectNotNull(x509 = wolfSSL_d2i_X509(NULL, &p, (int)derSz));

    ExpectNotNull(sk1 = wolfSSL_X509_get0_extensions(x509));
    ExpectIntEQ(X509v3_get_ext_count(sk1),
        wolfSSL_X509_get_ext_count(x509));
    /* The extension that was turned into an explicit FALSE is still there. */
    ExpectIntGE(X509v3_get_ext_by_NID(sk1, NID_key_usage, -1), 0);
    ExpectNotNull(ext = X509v3_get_ext(sk1, 0));

    /* Second call must not release what the first one returned. */
    ExpectNotNull(sk2 = wolfSSL_X509_get0_extensions(x509));
    ExpectPtrEq(sk1, sk2);
    ExpectNotNull(wolfSSL_X509_EXTENSION_get_object(ext));
    ExpectPtrEq(X509v3_get_ext(sk2, 0), ext);

    wolfSSL_X509_free(x509);
    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_EXTENSION_new(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)
    WOLFSSL_X509_EXTENSION* ext = NULL;

    ExpectNotNull(ext = wolfSSL_X509_EXTENSION_new());
    ExpectNotNull(ext->obj = wolfSSL_ASN1_OBJECT_new());

    wolfSSL_X509_EXTENSION_free(NULL);
    wolfSSL_X509_EXTENSION_free(ext);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_EXTENSION_dup(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)
    WOLFSSL_X509_EXTENSION* ext = NULL;
    WOLFSSL_X509_EXTENSION* dup = NULL;

    ExpectNull(wolfSSL_X509_EXTENSION_dup(NULL));
    ExpectNotNull(ext = wolfSSL_X509_EXTENSION_new());
    ExpectNotNull(dup = wolfSSL_X509_EXTENSION_dup(ext));

    wolfSSL_X509_EXTENSION_free(dup);
    wolfSSL_X509_EXTENSION_free(ext);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_EXTENSION_get_object(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)) && !defined(NO_RSA)
    WOLFSSL_X509* x509 = NULL;
    WOLFSSL_X509_EXTENSION* ext = NULL;
    WOLFSSL_X509_EXTENSION* dup = NULL;
    WOLFSSL_ASN1_OBJECT* o = NULL;
    XFILE file = XBADFILE;

    ExpectTrue((file = XFOPEN("./certs/server-cert.pem", "rb")) != XBADFILE);
    ExpectNotNull(x509 = wolfSSL_PEM_read_X509(file, NULL, NULL, NULL));
    if (file != XBADFILE)
        XFCLOSE(file);

    /* wolfSSL_X509_EXTENSION_get_object() testing ext idx 0 */
    ExpectNotNull(ext = wolfSSL_X509_get_ext(x509, 0));
    ExpectNull(wolfSSL_X509_EXTENSION_get_object(NULL));
    ExpectNotNull(o = wolfSSL_X509_EXTENSION_get_object(ext));
    ExpectIntEQ(o->nid, SUBJ_KEY_OID);
    ExpectNotNull(dup = wolfSSL_X509_EXTENSION_dup(ext));
    wolfSSL_X509_EXTENSION_free(dup);

    /* wolfSSL_X509_EXTENSION_get_object() NULL argument */
    ExpectNull(o = wolfSSL_X509_EXTENSION_get_object(NULL));

    wolfSSL_X509_free(x509);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_EXTENSION_get_data(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)) && !defined(NO_RSA)
    WOLFSSL_X509* x509 = NULL;
    WOLFSSL_X509_EXTENSION* ext = NULL;
    WOLFSSL_ASN1_STRING* str = NULL;
    XFILE file = XBADFILE;
#ifndef WOLFSSL_OLD_EXTDATA_FMT
    unsigned char* utf8 = NULL;
    const byte ext_data[] = {
        0x04, 0x14, 0xB3, 0x11, 0x32, 0xC9, 0x92, 0x98,
        0x84, 0xE2, 0xC9, 0xF8, 0xD0, 0x3B, 0x6E, 0x03,
        0x42, 0xCA, 0x1F, 0x0E, 0x8E, 0x3C,
    };
#endif

    ExpectTrue((file = XFOPEN("./certs/server-cert.pem", "rb")) != XBADFILE);
    ExpectNotNull(x509 = wolfSSL_PEM_read_X509(file, NULL, NULL, NULL));
    if (file != XBADFILE)
        XFCLOSE(file);
    ExpectNotNull(ext = wolfSSL_X509_get_ext(x509, 0));

    ExpectNull(str = wolfSSL_X509_EXTENSION_get_data(NULL));
    ExpectNotNull(str = wolfSSL_X509_EXTENSION_get_data(ext));

#ifndef WOLFSSL_OLD_EXTDATA_FMT
    ExpectIntEQ(str->length, sizeof (ext_data));
    ExpectBufEQ(str->data, ext_data, sizeof (ext_data));
    /* Data is NUL terminated like any other ASN1_STRING. */
    ExpectIntEQ(str->data[str->length], '\0');
    ExpectIntEQ(wolfSSL_ASN1_STRING_to_UTF8(&utf8, str), sizeof (ext_data));
    ExpectBufEQ(utf8, ext_data, sizeof (ext_data));
    XFREE(utf8, NULL, DYNAMIC_TYPE_OPENSSL);
#endif

    wolfSSL_X509_free(x509);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_EXTENSION_set_data(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)
    WOLFSSL_X509_EXTENSION* ext = NULL;
    WOLFSSL_ASN1_STRING* str = NULL;
#ifndef WOLFSSL_OLD_EXTDATA_FMT
    WOLFSSL_ASN1_STRING* cur = NULL;
#endif
    /* Long enough that the ASN.1 STRING data is dynamically allocated. */
    byte longData[CTC_NAME_SIZE * 2];

    XMEMSET(longData, 'A', sizeof(longData));

    ExpectNotNull(ext = wolfSSL_X509_EXTENSION_new());
    ExpectNotNull(str = wolfSSL_ASN1_STRING_new());
    ExpectIntEQ(wolfSSL_ASN1_STRING_set(str, longData, (int)sizeof(longData)),
        1);

    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_data(NULL, NULL),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_data(ext, NULL),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_data(NULL, str),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    /* Replace a dynamically allocated value with another one. */
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_data(ext, str), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_data(ext, str), WOLFSSL_SUCCESS);

#ifndef WOLFSSL_OLD_EXTDATA_FMT
    /* Set the value from itself. */
    ExpectNotNull(cur = wolfSSL_X509_EXTENSION_get_data(ext));
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_data(ext, cur), WOLFSSL_SUCCESS);

    ExpectNotNull(cur = wolfSSL_X509_EXTENSION_get_data(ext));
    ExpectIntEQ(cur->length, (int)sizeof(longData));
    ExpectBufEQ(cur->data, longData, sizeof(longData));
#endif

    wolfSSL_ASN1_STRING_free(str);
    wolfSSL_X509_EXTENSION_free(ext);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_EXTENSION_get_critical(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)) && !defined(NO_RSA)
    WOLFSSL_X509* x509 = NULL;
    WOLFSSL_X509_EXTENSION* ext = NULL;
    XFILE file = XBADFILE;
    int crit = 0;

    ExpectTrue((file = XFOPEN("./certs/server-cert.pem", "rb")) != XBADFILE);
    ExpectNotNull(x509 = wolfSSL_PEM_read_X509(file, NULL, NULL, NULL));
    if (file != XBADFILE)
        XFCLOSE(file);
    ExpectNotNull(ext = wolfSSL_X509_get_ext(x509, 0));

    ExpectIntEQ(crit = wolfSSL_X509_EXTENSION_get_critical(NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(crit = wolfSSL_X509_EXTENSION_get_critical(ext), 0);

    wolfSSL_X509_free(x509);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_EXTENSION_create_by_OBJ(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)) && !defined(NO_RSA)
    XFILE file = XBADFILE;
    WOLFSSL_X509* x509 = NULL;
    WOLFSSL_X509* empty = NULL;
    WOLFSSL_X509_EXTENSION* ext = NULL;
    WOLFSSL_X509_EXTENSION* ext2 = NULL;
    WOLFSSL_X509_EXTENSION* ext3 = NULL;
    WOLFSSL_X509_EXTENSION* found = NULL;
    WOLFSSL_ASN1_OBJECT* o = NULL;
    int crit = 0;
    WOLFSSL_ASN1_STRING* str = NULL;

    ExpectTrue((file = XFOPEN("./certs/server-cert.pem", "rb")) != XBADFILE);
    ExpectNotNull(x509 = wolfSSL_PEM_read_X509(file, NULL, NULL, NULL));
    if (file != XBADFILE)
        XFCLOSE(file);
    ExpectNotNull(ext = wolfSSL_X509_get_ext(x509, 0));

    ExpectNotNull(o = wolfSSL_X509_EXTENSION_get_object(ext));
    ExpectIntEQ(crit = wolfSSL_X509_EXTENSION_get_critical(ext), 0);
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_critical(NULL, 1), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_critical(ext, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_EXTENSION_get_critical(ext), 1);
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_critical(ext, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_EXTENSION_get_critical(ext), 0);
    ExpectNotNull(str = wolfSSL_X509_EXTENSION_get_data(ext));

    ExpectNull(wolfSSL_X509_EXTENSION_create_by_OBJ(NULL, NULL, 0, NULL));
    ExpectNull(wolfSSL_X509_EXTENSION_create_by_OBJ(NULL, o, 0, NULL));
    ExpectNull(wolfSSL_X509_EXTENSION_create_by_OBJ(NULL, NULL, 0, str));
    ExpectNotNull(ext2 = wolfSSL_X509_EXTENSION_create_by_OBJ(NULL, o, crit,
        str));
    ExpectNotNull(ext3 = wolfSSL_X509_EXTENSION_create_by_OBJ(ext2, o, crit,
        str));
    if (ext3 == NULL) {
        wolfSSL_X509_EXTENSION_free(ext2);
    }
    /* Reuse the extension passing its own object as the source. This must not
     * read freed memory (the source object aliases ext3's current object). */
    if (ext3 != NULL) {
        WOLFSSL_ASN1_OBJECT* self = NULL;

        ExpectNotNull(self = wolfSSL_X509_EXTENSION_get_object(ext3));
        ExpectNotNull(wolfSSL_X509_EXTENSION_create_by_OBJ(ext3, self, crit,
            str));
    }
    wolfSSL_X509_EXTENSION_free(ext3);

    ExpectIntEQ(wolfSSL_X509_get_ext_by_OBJ(NULL, NULL, -1),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_X509_get_ext_by_OBJ(NULL, o, -1),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectNotNull(empty = wolfSSL_X509_new());
    ExpectIntEQ(wolfSSL_X509_get_ext_by_OBJ(empty, NULL, -1),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_X509_get_ext_by_OBJ(empty, o, -1),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    wolfSSL_X509_free(empty);
    empty = NULL;
    ExpectIntEQ(wolfSSL_X509_get_ext_by_OBJ(x509, o, -2), 0);
    ExpectIntEQ(wolfSSL_X509_get_ext_by_OBJ(x509, o, 0),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectNotNull(found = wolfSSL_X509_get_ext(x509, 0));
    ExpectNotNull(found->obj);
    ExpectIntEQ(wolfSSL_X509_get_ext_by_OBJ(x509, found->obj, -1), 0);

    wolfSSL_X509_free(x509);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509V3_set_ctx(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_ALL) || defined(OPENSSL_EXTRA)) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_CERT_REQ) && \
    defined(HAVE_CRL)
    WOLFSSL_X509V3_CTX ctx;
    WOLFSSL_X509* issuer = NULL;
    WOLFSSL_X509* subject = NULL;
    WOLFSSL_X509 req;
    WOLFSSL_X509_CRL crl;

    XMEMSET(&ctx, 0, sizeof(ctx));
    ExpectNotNull(issuer = wolfSSL_X509_new());
    ExpectNotNull(subject = wolfSSL_X509_new());
    XMEMSET(&req, 0, sizeof(req));
    XMEMSET(&crl, 0, sizeof(crl));

    wolfSSL_X509V3_set_ctx(NULL, NULL, NULL, NULL, NULL, 0);
    wolfSSL_X509V3_set_ctx(&ctx, NULL, NULL, NULL, NULL, 0);
    ExpectNull(ctx.issuer);
    ExpectNull(ctx.subject);
    wolfSSL_X509V3_set_ctx(&ctx, issuer, NULL, NULL, NULL, 0);
    ExpectPtrEq(ctx.issuer, issuer);
    ExpectNull(ctx.subject);
    wolfSSL_X509V3_set_ctx(&ctx, NULL, subject, NULL, NULL, 0);
    ExpectNull(ctx.issuer);
    ExpectPtrEq(ctx.subject, subject);
    wolfSSL_X509V3_set_ctx(&ctx, issuer, subject, &req, &crl, 1);
    ExpectPtrEq(ctx.issuer, issuer);
    ExpectPtrEq(ctx.subject, subject);
    /* No zero init required. */
    XMEMSET(&ctx, 0xff, sizeof(ctx));
    wolfSSL_X509V3_set_ctx(&ctx, issuer, subject, NULL, NULL, 0);
    ExpectPtrEq(ctx.issuer, issuer);
    ExpectPtrEq(ctx.subject, subject);

    wolfSSL_X509_free(subject);
    wolfSSL_X509_free(issuer);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509V3_EXT_get(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)) && !defined(NO_RSA)
    XFILE f = XBADFILE;
    int numOfExt =0;
    int extNid = 0;
    int i = 0;
    WOLFSSL_X509* x509 = NULL;
    WOLFSSL_X509_EXTENSION* ext = NULL;
    const WOLFSSL_v3_ext_method* method = NULL;
    WOLFSSL_ASN1_OBJECT* obj = NULL;

    ExpectNotNull(ext = wolfSSL_X509_EXTENSION_new());
    /* No object in extension. */
    ExpectNull(wolfSSL_X509V3_EXT_get(ext));
    ExpectNotNull(obj = wolfSSL_ASN1_OBJECT_new());
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_object(ext, obj), WOLFSSL_SUCCESS);
    /* NID is zero. */
    ExpectNull(wolfSSL_X509V3_EXT_get(ext));
    /* NID is not known. */
    if (ext != NULL && ext->obj != NULL) {
        ext->obj->nid = 1;
    }
    ExpectNull(wolfSSL_X509V3_EXT_get(ext));

    /* NIDs not in certificate. */
    if (ext != NULL && ext->obj != NULL) {
        ext->obj->nid = NID_certificate_policies;
    }
    ExpectNotNull(method = wolfSSL_X509V3_EXT_get(ext));
    ExpectIntEQ(method->ext_nid, NID_certificate_policies);
    if (ext != NULL && ext->obj != NULL) {
        ext->obj->nid = NID_crl_distribution_points;
    }
    ExpectNotNull(method = wolfSSL_X509V3_EXT_get(ext));
    ExpectIntEQ(method->ext_nid, NID_crl_distribution_points);

    wolfSSL_ASN1_OBJECT_free(obj);
    wolfSSL_X509_EXTENSION_free(ext);
    ext = NULL;

    ExpectTrue((f = XFOPEN("./certs/server-cert.pem", "rb")) != XBADFILE);
    ExpectNotNull(x509 = wolfSSL_PEM_read_X509(f, NULL, NULL, NULL));
    if (f != XBADFILE)
        XFCLOSE(f);

    /* wolfSSL_X509V3_EXT_get() return struct and nid test */
    ExpectIntEQ((numOfExt = wolfSSL_X509_get_ext_count(x509)), 5);
    for (i = 0; i < numOfExt; i++) {
        ExpectNotNull(ext = wolfSSL_X509_get_ext(x509, i));
        ExpectIntNE((extNid = ext->obj->nid), NID_undef);
        ExpectNotNull(method = wolfSSL_X509V3_EXT_get(ext));
        ExpectIntEQ(method->ext_nid, extNid);
        if (EXPECT_SUCCESS()) {
            if (method->ext_nid == NID_subject_key_identifier) {
                ExpectNotNull(method->i2s);
            }
        }
    }

    /* wolfSSL_X509V3_EXT_get() NULL argument test */
    ExpectNull(method = wolfSSL_X509V3_EXT_get(NULL));

    wolfSSL_X509_free(x509);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509V3_EXT_nconf(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)
    const char *ext_names[] = {
        "subjectKeyIdentifier",
        "authorityKeyIdentifier",
        "subjectAltName",
        "keyUsage",
        "extendedKeyUsage",
    };
    size_t ext_names_count = sizeof(ext_names)/sizeof(*ext_names);
    int ext_nids[] = {
        NID_subject_key_identifier,
        NID_authority_key_identifier,
        NID_subject_alt_name,
        NID_key_usage,
        NID_ext_key_usage,
    };
    size_t ext_nids_count = sizeof(ext_nids)/sizeof(*ext_nids);
    const char *ext_values[] = {
        "hash",
        "hash",
        "DNS:example.com, IP:127.0.0.1",
        "digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment,"
            "keyAgreement,keyCertSign,cRLSign,encipherOnly,decipherOnly",
        "serverAuth,clientAuth,codeSigning,emailProtection,timeStamping,"
            "OCSPSigning",
    };
    size_t i;
    X509_EXTENSION* ext = NULL;
    X509* x509 = NULL;
    X509* x509Crit = NULL;
    unsigned int keyUsageFlags;
    unsigned int extKeyUsageFlags;
    WOLFSSL_CONF conf;
    WOLFSSL_X509V3_CTX ctx;
#ifndef NO_WOLFSSL_STUB
    WOLFSSL_LHASH lhash;
#endif
    char bcTooLong[32];

    ExpectNotNull(x509 = X509_new());
    ExpectNull(X509V3_EXT_nconf(NULL, NULL, ext_names[0], NULL));
    ExpectNull(X509V3_EXT_nconf_nid(NULL, NULL, ext_nids[0], NULL));
    ExpectNull(X509V3_EXT_nconf(NULL, NULL, "", ext_values[0]));
    ExpectNull(X509V3_EXT_nconf(NULL, NULL, NULL, ext_values[0]));
    ExpectNull(X509V3_EXT_nconf_nid(NULL, NULL, 0, ext_values[0]));

    /* conf and ctx ignored. */
    ExpectNull(X509V3_EXT_nconf_nid(&conf, NULL, 0, ext_values[0]));
    ExpectNull(X509V3_EXT_nconf_nid(NULL , &ctx, 0, ext_values[0]));
    ExpectNull(X509V3_EXT_nconf_nid(&conf, &ctx, 0, ext_values[0]));

    /* keyUsage / extKeyUsage should match string above */
    keyUsageFlags = KU_DIGITAL_SIGNATURE
                  | KU_NON_REPUDIATION
                  | KU_KEY_ENCIPHERMENT
                  | KU_DATA_ENCIPHERMENT
                  | KU_KEY_AGREEMENT
                  | KU_KEY_CERT_SIGN
                  | KU_CRL_SIGN
                  | KU_ENCIPHER_ONLY
                  | KU_DECIPHER_ONLY;
    extKeyUsageFlags = XKU_SSL_CLIENT
                     | XKU_SSL_SERVER
                     | XKU_CODE_SIGN
                     | XKU_SMIME
                     | XKU_TIMESTAMP
                     | XKU_OCSP_SIGN;

    for (i = 0; i < ext_names_count; i++) {
        ExpectNotNull(ext = X509V3_EXT_nconf(NULL, NULL, ext_names[i],
            ext_values[i]));
        X509_EXTENSION_free(ext);
        ext = NULL;
    }

    for (i = 0; i < ext_nids_count; i++) {
        ExpectNotNull(ext = X509V3_EXT_nconf_nid(NULL, NULL, ext_nids[i],
            ext_values[i]));
        X509_EXTENSION_free(ext);
        ext = NULL;
    }

    /* basicConstraints from string */
    ExpectNotNull(ext = X509V3_EXT_nconf_nid(NULL, NULL, NID_basic_constraints,
        "CA:FALSE"));
    if (ext != NULL) {
        ExpectNotNull(ext->obj);
        ExpectIntEQ(ext->obj->type, NID_basic_constraints);
        ExpectIntEQ(ext->obj->ca, 0);
        ExpectNull(ext->obj->pathlen);
        ExpectIntEQ(ext->crit, 0);
    }
    X509_EXTENSION_free(ext);
    ext = NULL;
    ExpectNotNull(ext = X509V3_EXT_nconf_nid(NULL, NULL,
        NID_basic_constraints, "critical, CA:TRUE, pathlen:2"));
    if (ext != NULL) {
        ExpectNotNull(ext->obj);
        ExpectIntEQ(ext->obj->ca, 1);
        ExpectNotNull(ext->obj->pathlen);
        ExpectIntEQ(wolfSSL_ASN1_INTEGER_get(ext->obj->pathlen), 2);
        ExpectIntEQ(ext->crit, 1);
    }
    ExpectIntEQ(X509_add_ext(x509, ext, -1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_get_pathLength(x509), 2);
    X509_EXTENSION_free(ext);
    ext = NULL;
    ExpectNull(X509V3_EXT_nconf_nid(NULL, NULL, NID_basic_constraints,
        "CA:MAYBE"));
    ExpectNull(X509V3_EXT_nconf_nid(NULL, NULL, NID_basic_constraints,
        "pathlen:1"));
    ExpectNull(X509V3_EXT_nconf_nid(NULL, NULL, NID_basic_constraints,
        "CA:TRUE,pathlen:x"));
    (void)XSNPRINTF(bcTooLong, sizeof(bcTooLong), "CA:TRUE,pathlen:%d",
        WOLFSSL_MAX_PATH_LEN + 1);
    ExpectNull(X509V3_EXT_nconf_nid(NULL, NULL, NID_basic_constraints,
        bcTooLong));
    /* critical is only accepted as a prefix, and only once. */
    ExpectNull(X509V3_EXT_nconf_nid(NULL, NULL, NID_basic_constraints,
        "CA:TRUE,critical"));
    ExpectNull(X509V3_EXT_nconf_nid(NULL, NULL, NID_basic_constraints,
        "critical,critical,CA:TRUE"));

    /* The critical prefix is handled for every extension type. */
    ExpectNotNull(ext = X509V3_EXT_nconf_nid(NULL, NULL, NID_key_usage,
        "critical,digitalSignature"));
    ExpectIntEQ(ext->crit, 1);
    ExpectNotNull(x509Crit = X509_new());
    ExpectIntEQ(X509_add_ext(x509Crit, ext, -1), WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_get_key_usage(x509Crit), KU_DIGITAL_SIGNATURE);
    X509_free(x509Crit);
    x509Crit = NULL;
    X509_EXTENSION_free(ext);
    ext = NULL;

    /* Test adding extension to X509 */
    for (i = 0; i < ext_nids_count; i++) {
        ExpectNotNull(ext = X509V3_EXT_nconf(NULL, NULL, ext_names[i],
            ext_values[i]));
        ExpectIntEQ(X509_add_ext(x509, ext, -1), WOLFSSL_SUCCESS);

        if (ext_nids[i] == NID_key_usage) {
            ExpectIntEQ(X509_get_key_usage(x509), keyUsageFlags);
        }
        else if (ext_nids[i] == NID_ext_key_usage) {
            ExpectIntEQ(X509_get_extended_key_usage(x509), extKeyUsageFlags);
        }
        X509_EXTENSION_free(ext);
        ext = NULL;
    }
    X509_free(x509);

#ifndef NO_WOLFSSL_STUB
#if defined(OPENSSL_ALL) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSL_CERT_REQ) && defined(WOLFSSL_CERT_EXT)
    /* Implemented: see test_wolfSSL_X509V3_EXT_add_nconf(). */
    ExpectIntEQ(wolfSSL_X509V3_EXT_add_nconf(NULL, NULL, NULL, NULL),
        WOLFSSL_FAILURE);
#else
    ExpectIntEQ(wolfSSL_X509V3_EXT_add_nconf(NULL, NULL, NULL, NULL),
        WOLFSSL_SUCCESS);
#endif
    ExpectNull(wolfSSL_X509V3_EXT_conf_nid(NULL, NULL, 0, NULL));
    ExpectNull(wolfSSL_X509V3_EXT_conf_nid(&lhash, NULL, 0, NULL));
    wolfSSL_X509V3_set_ctx_nodb(NULL);
#endif
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_ALL) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSL_CERT_REQ) && defined(WOLFSSL_CERT_EXT) && \
    !defined(NO_FILESYSTEM) && !defined(NO_BIO) && defined(HAVE_ECC) && \
    !defined(NO_SHA) && !defined(NO_SHA256)
/* Check "subjectKeyIdentifier = hash" gives the subject key identifier that
 * OpenSSL made the same way for the certificate in file. The public key is
 * either the one parsed from the file or one set with X509_set_pubkey(). */
static int test_X509V3_EXT_add_nconf_skid_hash(CONF* conf, const char* file,
    int setPubKey)
{
    EXPECT_DECLS;
    X509* ref = NULL;
    X509* x509 = NULL;
    EVP_PKEY* pub = NULL;
    const ASN1_STRING* skid = NULL;
    byte expSkid[CTC_MAX_SKID_SIZE];
    int expSkidSz = 0;

    ExpectNotNull(ref = wolfSSL_X509_load_certificate_file(file,
        WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(skid = X509_get0_subject_key_id(ref));
    ExpectIntLE(expSkidSz = ASN1_STRING_length(skid), (int)sizeof(expSkid));
    if (EXPECT_SUCCESS()) {
        XMEMCPY(expSkid, ASN1_STRING_get0_data(skid), (size_t)expSkidSz);
    }
    if (setPubKey) {
        ExpectNotNull(x509 = X509_new());
        ExpectNotNull(pub = X509_get_pubkey(ref));
        ExpectIntEQ(X509_set_pubkey(x509, pub), WOLFSSL_SUCCESS);
        EVP_PKEY_free(pub);
    }
    else {
        x509 = ref;
        ref = NULL;
    }

    /* Start without a key identifier so the result is the computed one. */
    if (EXPECT_SUCCESS() && x509 != NULL && x509->subjKeyId != NULL) {
        XMEMSET(x509->subjKeyId, 0, x509->subjKeyIdSz);
        x509->subjKeyIdSet = 0;
    }
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, NULL, "skid_hash", x509),
        WOLFSSL_SUCCESS);
    ExpectNotNull(skid = X509_get0_subject_key_id(x509));
    ExpectIntEQ(ASN1_STRING_length(skid), expSkidSz);
    ExpectBufEQ(ASN1_STRING_get0_data(skid), expSkid, expSkidSz);

    X509_free(x509);
    X509_free(ref);
    return EXPECT_RESULT();
}
#endif

int test_wolfSSL_X509V3_EXT_add_nconf(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_ALL) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSL_CERT_REQ) && defined(WOLFSSL_CERT_EXT) && \
    !defined(NO_FILESYSTEM) && !defined(NO_BIO) && defined(HAVE_ECC) && \
    !defined(NO_SHA) && !defined(NO_SHA256)
    const char* confFile = "./tests/X509V3_EXT_nconf_test.cnf";
    const byte serverSkid[] = { 0x01, 0x02, 0x03, 0x04 };
    CONF* conf = NULL;
    long eline = 0;
    X509V3_CTX ctx;
    X509* caCert = NULL;
    X509* srvCert = NULL;
    X509* root = NULL;
    X509* leaf = NULL;
    X509* decoded = NULL;
    EVP_PKEY* pub = NULL;
    EVP_PKEY* caKey = NULL;
    BIO* bio = NULL;
    const ASN1_STRING* expSkid = NULL;
    const ASN1_STRING* skid = NULL;
    GENERAL_NAMES* names = NULL;
    BASIC_CONSTRAINTS* bc = NULL;
    unsigned char* der = NULL;
    const unsigned char* p = NULL;
    int derSz = 0;
    DNS_entry* dns = NULL;
    int sanCnt = 0;
#ifdef WOLFSSL_ASN_TEMPLATE
    int i;
#endif
    int crit = -1;
    WOLF_STACK_OF(WOLFSSL_ASN1_OBJECT)* eku = NULL;
    X509* anyCert = NULL;
    X509* noSkidIssuer = NULL;
    X509* akidSubj = NULL;
    X509V3_CTX akidCtx;

    ExpectNotNull(conf = NCONF_new(NULL));
    ExpectIntEQ(NCONF_load(conf, confFile, &eline), 1);
    ExpectNotNull(caCert = wolfSSL_X509_load_certificate_file(
        "./certs/ca-ecc-cert.pem", WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(srvCert = wolfSSL_X509_load_certificate_file(
        "./certs/server-ecc.pem", WOLFSSL_FILETYPE_PEM));
    /* SKID of ca-ecc-cert.pem was made by OpenSSL with
     * "subjectKeyIdentifier = hash". */
    ExpectNotNull(expSkid = X509_get0_subject_key_id(caCert));

    /* Self-signed CA built from the public key of ca-ecc-cert.pem. */
    ExpectNotNull(root = X509_new());
    ExpectNotNull(pub = X509_get_pubkey(caCert));
    ExpectIntEQ(X509_set_pubkey(root, pub), WOLFSSL_SUCCESS);
    EVP_PKEY_free(pub);
    pub = NULL;

    XMEMSET(&ctx, 0, sizeof(ctx));
    X509V3_set_ctx(&ctx, root, root, NULL, NULL, 0);
    X509V3_set_nconf(&ctx, conf);
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, &ctx, "v3_ca", root),
        WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_X509_get_isCA(root), 1);
    ExpectIntEQ(X509_get_key_usage(root), KU_KEY_CERT_SIGN | KU_CRL_SIGN);
    ExpectNotNull(skid = X509_get0_subject_key_id(root));
    ExpectIntEQ(ASN1_STRING_length(skid), ASN1_STRING_length(expSkid));
    ExpectBufEQ(ASN1_STRING_get0_data(skid), ASN1_STRING_get0_data(expSkid),
        ASN1_STRING_length(expSkid));
    /* Self-signed: authority key identifier is its own key identifier. */
    if (EXPECT_SUCCESS() && root != NULL) {
        ExpectIntEQ(root->authKeyIdSz, ASN1_STRING_length(expSkid));
        ExpectBufEQ(root->authKeyId, ASN1_STRING_get0_data(expSkid),
            ASN1_STRING_length(expSkid));
    }

    /* Leaf issued by root, signed and parsed back. */
    ExpectNotNull(leaf = X509_new());
    ExpectNotNull(pub = X509_get_pubkey(srvCert));
    ExpectIntEQ(X509_set_pubkey(leaf, pub), WOLFSSL_SUCCESS);
    EVP_PKEY_free(pub);
    pub = NULL;
    ExpectIntEQ(X509_set_version(leaf, 2), WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_set_subject_name(leaf, X509_get_subject_name(srvCert)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_set_issuer_name(leaf, X509_get_subject_name(caCert)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_set1_notBefore(leaf, X509_get0_notBefore(srvCert)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_set1_notAfter(leaf, X509_get0_notAfter(srvCert)),
        WOLFSSL_SUCCESS);

    XMEMSET(&ctx, 0, sizeof(ctx));
    X509V3_set_ctx(&ctx, root, leaf, NULL, NULL, 0);
    X509V3_set_nconf(&ctx, conf);
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, &ctx, "v3_server", leaf),
        WOLFSSL_SUCCESS);

    /* Extensions can be read back before signing. */
    ExpectNotNull(eku = (WOLF_STACK_OF(WOLFSSL_ASN1_OBJECT)*)X509_get_ext_d2i(
        leaf, NID_ext_key_usage, NULL, NULL));
    ExpectIntEQ(sk_ASN1_OBJECT_num(eku), 2);
    wolfSSL_sk_ASN1_OBJECT_pop_free(eku, NULL);
    eku = NULL;
    ExpectIntEQ(wolfSSL_X509_ext_isSet_by_NID(leaf, NID_subject_alt_name), 1);
    ExpectNotNull(names = (GENERAL_NAMES*)X509_get_ext_d2i(leaf,
        NID_subject_alt_name, NULL, NULL));
    ExpectIntEQ(sk_GENERAL_NAME_num(names), 4);
    GENERAL_NAMES_free(names);
    names = NULL;

    /* anyExtendedKeyUsage is encoded alone, so mixing it with other usages
     * is rejected and leaves the configured usages unchanged. */
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, &ctx, "bad_eku_any_mixed", leaf),
        WOLFSSL_FAILURE);
    ExpectIntEQ(X509_get_extended_key_usage(leaf),
        XKU_SSL_SERVER | XKU_SSL_CLIENT);

    ExpectNotNull(bio = BIO_new_file("./certs/ca-ecc-key.pem", "rb"));
    ExpectNotNull(caKey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL));
    BIO_free(bio);
    bio = NULL;
    ExpectIntGT(X509_sign(leaf, caKey, EVP_sha256()), 0);
    ExpectIntGT(derSz = i2d_X509(leaf, &der), 0);
    p = der;
    ExpectNotNull(decoded = d2i_X509(NULL, &p, derSz));

    ExpectNotNull(bc = (BASIC_CONSTRAINTS*)X509_get_ext_d2i(decoded,
        NID_basic_constraints, &crit, NULL));
    ExpectIntEQ(crit, 0);
    if (bc != NULL) {
        ExpectIntEQ(bc->ca, 0);
    }
    BASIC_CONSTRAINTS_free(bc);
    bc = NULL;
    /* Criticality is as configured after signing and parsing. */
    crit = -1;
    ASN1_STRING_free((ASN1_STRING*)X509_get_ext_d2i(decoded, NID_key_usage,
        &crit, NULL));
    ExpectIntEQ(crit, 1);
    /* X509_get_ext_d2i() gives -2 for criticality with more than one
     * KeyPurposeId, so check the parsed flag. */
    if (EXPECT_SUCCESS() && decoded != NULL) {
        ExpectIntEQ(decoded->extKeyUsageCrit, 0);
    }
    ExpectIntEQ(X509_get_key_usage(decoded), KU_DIGITAL_SIGNATURE);
    ExpectIntEQ(X509_get_extended_key_usage(decoded),
        XKU_SSL_SERVER | XKU_SSL_CLIENT);
    ExpectNotNull(skid = X509_get0_subject_key_id(decoded));
    ExpectIntEQ(ASN1_STRING_length(skid), (int)sizeof(serverSkid));
    ExpectBufEQ(ASN1_STRING_get0_data(skid), serverSkid, sizeof(serverSkid));
    if (EXPECT_SUCCESS() && decoded != NULL) {
        ExpectIntEQ(decoded->authKeyIdSz, ASN1_STRING_length(expSkid));
        ExpectBufEQ(decoded->authKeyId, ASN1_STRING_get0_data(expSkid),
            ASN1_STRING_length(expSkid));
    }
    /* As for extendedKeyUsage, the getter gives -2 with more than one name. */
    if (EXPECT_SUCCESS() && decoded != NULL) {
        ExpectIntEQ(decoded->subjAltNameCrit, 1);
    }
    ExpectNotNull(names = (GENERAL_NAMES*)X509_get_ext_d2i(decoded,
        NID_subject_alt_name, NULL, NULL));
    ExpectIntEQ(sk_GENERAL_NAME_num(names), 4);
    GENERAL_NAMES_free(names);

    /* Error cases. */
    ExpectIntEQ(X509V3_EXT_add_nconf(NULL, &ctx, "v3_ca", root),
        WOLFSSL_FAILURE);
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, &ctx, NULL, root),
        WOLFSSL_FAILURE);
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, &ctx, "v3_ca", NULL),
        WOLFSSL_FAILURE);
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, &ctx, "missing", root),
        WOLFSSL_FAILURE);
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, &ctx, "bad_name", root),
        WOLFSSL_FAILURE);
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, &ctx, "bad_key_usage", root),
        WOLFSSL_FAILURE);
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, &ctx, "bad_akid", root),
        WOLFSSL_FAILURE);
    /* Issuer name and serial number cannot be encoded. */
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, &ctx, "bad_akid_issuer", root),
        WOLFSSL_FAILURE);
    /* keyid,issuer: the key identifier is used when available. */
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, &ctx, "akid_keyid_issuer", root),
        WOLFSSL_SUCCESS);
    if (EXPECT_SUCCESS() && root != NULL) {
        ExpectIntEQ(root->authKeyIdSz, ASN1_STRING_length(expSkid));
        ExpectBufEQ(root->authKeyId, ASN1_STRING_get0_data(expSkid),
            ASN1_STRING_length(expSkid));
    }
    /* Issuer without a subject key identifier: keyid alone leaves out the
     * extension, keyid,issuer fails as the issuer fallback is not
     * supported. */
    ExpectNotNull(noSkidIssuer = X509_new());
    ExpectNotNull(pub = X509_get_pubkey(caCert));
    ExpectIntEQ(X509_set_pubkey(noSkidIssuer, pub), WOLFSSL_SUCCESS);
    EVP_PKEY_free(pub);
    pub = NULL;
    ExpectNotNull(akidSubj = X509_new());
    XMEMSET(&akidCtx, 0, sizeof(akidCtx));
    X509V3_set_ctx(&akidCtx, noSkidIssuer, akidSubj, NULL, NULL, 0);
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, &akidCtx, "akid_keyid", akidSubj),
        WOLFSSL_SUCCESS);
    if (EXPECT_SUCCESS() && akidSubj != NULL) {
        ExpectIntEQ(akidSubj->authKeyIdSet, 0);
    }
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, &akidCtx, "akid_keyid_issuer",
        akidSubj), WOLFSSL_FAILURE);
    X509_free(akidSubj);
    X509_free(noSkidIssuer);
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, &ctx, "bad_san", root),
        WOLFSSL_FAILURE);
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, &ctx, "bad_empty_token", root),
        WOLFSSL_FAILURE);
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, &ctx, "bad_pathlen", root),
        WOLFSSL_FAILURE);
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, &ctx, "bad_pathlen_noca", root),
        WOLFSSL_FAILURE);
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, &ctx, "bad_skid", root),
        WOLFSSL_FAILURE);
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, &ctx, "bad_ip", root),
        WOLFSSL_FAILURE);
    /* Criticality the certificate encoder cannot produce. */
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, &ctx, "bad_ku_noncrit", root),
        WOLFSSL_FAILURE);
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, &ctx, "bad_eku_crit", root),
        WOLFSSL_FAILURE);
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, &ctx, "bad_skid_crit", root),
        WOLFSSL_FAILURE);
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, &ctx, "bad_akid_crit", root),
        WOLFSSL_FAILURE);

    /* anyExtendedKeyUsage alone is kept through signing and parsing. */
    ExpectNotNull(anyCert = X509_new());
    ExpectNotNull(pub = X509_get_pubkey(srvCert));
    ExpectIntEQ(X509_set_pubkey(anyCert, pub), WOLFSSL_SUCCESS);
    EVP_PKEY_free(pub);
    pub = NULL;
    ExpectIntEQ(X509_set_version(anyCert, 2), WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_set_subject_name(anyCert,
        X509_get_subject_name(srvCert)), WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_set_issuer_name(anyCert, X509_get_subject_name(caCert)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_set1_notBefore(anyCert, X509_get0_notBefore(srvCert)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_set1_notAfter(anyCert, X509_get0_notAfter(srvCert)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, NULL, "eku_any", anyCert),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_get_extended_key_usage(anyCert), XKU_ANYEKU);
    /* The OpenSSL short name is accepted too. */
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, NULL, "eku_any_sn", anyCert),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(X509_get_extended_key_usage(anyCert), XKU_ANYEKU);
    ExpectIntGT(X509_sign(anyCert, caKey, EVP_sha256()), 0);
    XFREE(der, NULL, DYNAMIC_TYPE_OPENSSL);
    der = NULL;
    X509_free(decoded);
    decoded = NULL;
    ExpectIntGT(derSz = i2d_X509(anyCert, &der), 0);
    p = der;
    ExpectNotNull(decoded = d2i_X509(NULL, &p, derSz));
    ExpectIntEQ(X509_get_extended_key_usage(decoded), XKU_ANYEKU);
    /* Reconfiguring basicConstraints without pathlen removes the existing
     * path-length constraint. */
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, NULL, "bc_ca_pathlen", anyCert),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_get_isSet_pathLength(anyCert), 1);
    ExpectIntEQ(wolfSSL_X509_get_pathLength(anyCert), 1);
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, NULL, "bc_ca", anyCert),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_get_isSet_pathLength(anyCert), 0);
    ExpectIntEQ(wolfSSL_X509_get_pathLength(anyCert), 0);
    ExpectIntGT(X509_sign(anyCert, caKey, EVP_sha256()), 0);
    XFREE(der, NULL, DYNAMIC_TYPE_OPENSSL);
    der = NULL;
    X509_free(decoded);
    decoded = NULL;
    ExpectIntGT(derSz = i2d_X509(anyCert, &der), 0);
    p = der;
    ExpectNotNull(decoded = d2i_X509(NULL, &p, derSz));
    ExpectIntEQ(wolfSSL_X509_get_isCA(decoded), 1);
    ExpectIntEQ(wolfSSL_X509_get_isSet_pathLength(decoded), 0);
    crit = -1;
    ExpectNotNull(bc = (BASIC_CONSTRAINTS*)X509_get_ext_d2i(decoded,
        NID_basic_constraints, &crit, NULL));
#ifdef WOLFSSL_ASN_TEMPLATE
    /* The non-template encoder never marks basicConstraints critical. */
    ExpectIntEQ(crit, 1);
#endif
    if (bc != NULL) {
        ExpectIntEQ(bc->ca, 1);
        ExpectNull(bc->pathlen);
    }
    BASIC_CONSTRAINTS_free(bc);
    bc = NULL;
#ifdef WOLFSSL_ASN_TEMPLATE
    /* Criticality is encoded with a pathlen and with CA:FALSE too. */
    for (i = 0; i < 2; i++) {
        ExpectIntEQ(X509V3_EXT_add_nconf(conf, NULL,
            (i == 0) ? "bc_ca_pathlen" : "bc_noca_crit", anyCert),
            WOLFSSL_SUCCESS);
        ExpectIntGT(X509_sign(anyCert, caKey, EVP_sha256()), 0);
        XFREE(der, NULL, DYNAMIC_TYPE_OPENSSL);
        der = NULL;
        X509_free(decoded);
        decoded = NULL;
        ExpectIntGT(derSz = i2d_X509(anyCert, &der), 0);
        p = der;
        ExpectNotNull(decoded = d2i_X509(NULL, &p, derSz));
        ExpectIntEQ(wolfSSL_X509_get_isCA(decoded), (i == 0) ? 1 : 0);
        ExpectIntEQ(wolfSSL_X509_get_isSet_pathLength(decoded),
            (i == 0) ? 1 : 0);
        crit = -1;
        ExpectNotNull(bc = (BASIC_CONSTRAINTS*)X509_get_ext_d2i(decoded,
            NID_basic_constraints, &crit, NULL));
        ExpectIntEQ(crit, 1);
        BASIC_CONSTRAINTS_free(bc);
        bc = NULL;
    }
#endif
    X509_free(anyCert);
    /* subjectKeyIdentifier = hash for each way a public key is held. */
    ExpectIntEQ(test_X509V3_EXT_add_nconf_skid_hash(conf,
        "./certs/ca-ecc-cert.pem", 0), TEST_SUCCESS);
#ifndef NO_RSA
    ExpectIntEQ(test_X509V3_EXT_add_nconf_skid_hash(conf,
        "./certs/ca-cert.pem", 0), TEST_SUCCESS);
    ExpectIntEQ(test_X509V3_EXT_add_nconf_skid_hash(conf,
        "./certs/ca-cert.pem", 1), TEST_SUCCESS);
#endif
#if defined(HAVE_ED25519) && defined(HAVE_ED25519_KEY_EXPORT)
    ExpectIntEQ(test_X509V3_EXT_add_nconf_skid_hash(conf,
        "./certs/ed25519/ca-ed25519.pem", 0), TEST_SUCCESS);
    ExpectIntEQ(test_X509V3_EXT_add_nconf_skid_hash(conf,
        "./certs/ed25519/ca-ed25519.pem", 1), TEST_SUCCESS);
#endif
    /* A failing subjectAltName value leaves the existing names unchanged. */
    for (dns = (leaf != NULL) ? leaf->altNames : NULL; dns != NULL;
            dns = dns->next) {
        sanCnt++;
    }
    ExpectIntEQ(sanCnt, 4);
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, &ctx, "bad_san_partial", leaf),
        WOLFSSL_FAILURE);
    sanCnt = 0;
    for (dns = (leaf != NULL) ? leaf->altNames : NULL; dns != NULL;
            dns = dns->next) {
        sanCnt++;
    }
    ExpectIntEQ(sanCnt, 4);
    /* No issuer certificate for authorityKeyIdentifier. */
    ExpectIntEQ(X509V3_EXT_add_nconf(conf, NULL, "v3_server", leaf),
        WOLFSSL_FAILURE);
    X509V3_set_nconf(NULL, conf);

    XFREE(der, NULL, DYNAMIC_TYPE_OPENSSL);
    X509_free(decoded);
    EVP_PKEY_free(caKey);
    X509_free(leaf);
    X509_free(root);
    X509_free(srvCert);
    X509_free(caCert);
    NCONF_free(conf);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509V3_EXT_bc(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)) && !defined(NO_RSA)
    WOLFSSL_X509_EXTENSION* ext = NULL;
    WOLFSSL_ASN1_OBJECT* obj = NULL;
    WOLFSSL_BASIC_CONSTRAINTS* bc = NULL;
    WOLFSSL_ASN1_INTEGER* pathLen = NULL;

    ExpectNotNull(ext = wolfSSL_X509_EXTENSION_new());
    ExpectNotNull(obj = wolfSSL_ASN1_OBJECT_new());

    if (obj != NULL) {
        obj->type = NID_basic_constraints;
        obj->nid = NID_basic_constraints;
    }
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_object(ext, obj), WOLFSSL_SUCCESS);
    ExpectNotNull(wolfSSL_X509V3_EXT_get(ext));

    /* No pathLenConstraint present. Per RFC 5280 4.2.1.9 no limit is imposed,
     * so pathlen must be NULL (and distinguishable from a value of 0). */
    ExpectNotNull(bc = (WOLFSSL_BASIC_CONSTRAINTS*)wolfSSL_X509V3_EXT_d2i(ext));
    ExpectNull(bc->pathlen);
    wolfSSL_BASIC_CONSTRAINTS_free(bc);
    bc = NULL;

    /* pathLenConstraint of 0 is valid and meaningful (the CA may only issue
     * end-entity certificates). It must be preserved, not conflated with an
     * absent constraint. */
    ExpectNotNull(pathLen = wolfSSL_ASN1_INTEGER_new());
    ExpectIntEQ(wolfSSL_ASN1_INTEGER_set(pathLen, 0), 1);
    if ((ext != NULL) && (ext->obj != NULL)) {
        ext->obj->pathlen = pathLen;
        pathLen = NULL;
    }
    ExpectNotNull(bc = (WOLFSSL_BASIC_CONSTRAINTS*)wolfSSL_X509V3_EXT_d2i(ext));
    ExpectNotNull(bc->pathlen);
    ExpectIntEQ(wolfSSL_ASN1_INTEGER_get(bc->pathlen), 0);
    wolfSSL_BASIC_CONSTRAINTS_free(bc);
    bc = NULL;

    /* A non-zero pathLenConstraint is preserved as-is. */
    if ((ext != NULL) && (ext->obj != NULL)) {
        wolfSSL_ASN1_INTEGER_free(ext->obj->pathlen);
        ext->obj->pathlen = NULL;
    }
    ExpectNotNull(pathLen = wolfSSL_ASN1_INTEGER_new());
    ExpectIntEQ(wolfSSL_ASN1_INTEGER_set(pathLen, 2), 1);
    if ((ext != NULL) && (ext->obj != NULL)) {
        ext->obj->pathlen = pathLen;
        pathLen = NULL;
    }
    ExpectNotNull(bc = (WOLFSSL_BASIC_CONSTRAINTS*)wolfSSL_X509V3_EXT_d2i(ext));
    ExpectNotNull(bc->pathlen);
    ExpectIntEQ(wolfSSL_ASN1_INTEGER_get(bc->pathlen), 2);

    wolfSSL_ASN1_INTEGER_free(pathLen);
    wolfSSL_BASIC_CONSTRAINTS_free(bc);
    wolfSSL_ASN1_OBJECT_free(obj);
    wolfSSL_X509_EXTENSION_free(ext);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_get_ext_d2i_basic_constraints(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && defined(OPENSSL_ALL) && !defined(NO_RSA)
    XFILE f = XBADFILE;
    WOLFSSL_X509* x509 = NULL;
    WOLFSSL_BASIC_CONSTRAINTS* bc = NULL;
    int crit = 0;

    /* CA certificate with basicConstraints CA:TRUE and *no* pathLenConstraint.
     * Per RFC 5280 4.2.1.9 no path length limit is imposed, so the returned
     * pathlen must be NULL - it must not be reported as a value of 0. */
    ExpectTrue((f = XFOPEN("./certs/ca-cert.pem", "rb")) != XBADFILE);
    ExpectNotNull(x509 = wolfSSL_PEM_read_X509(f, NULL, NULL, NULL));
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }
    ExpectNotNull(bc = (WOLFSSL_BASIC_CONSTRAINTS*)wolfSSL_X509_get_ext_d2i(
        x509, NID_basic_constraints, &crit, NULL));
    ExpectNull(bc->pathlen);
    wolfSSL_BASIC_CONSTRAINTS_free(bc);
    bc = NULL;
    wolfSSL_X509_free(x509);
    x509 = NULL;

    /* Intermediate CA with basicConstraints CA:TRUE, pathlen:1. */
    ExpectTrue((f = XFOPEN("./certs/intermediate/ca-int-cert.pem", "rb")) !=
        XBADFILE);
    ExpectNotNull(x509 = wolfSSL_PEM_read_X509(f, NULL, NULL, NULL));
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }
    ExpectNotNull(bc = (WOLFSSL_BASIC_CONSTRAINTS*)wolfSSL_X509_get_ext_d2i(
        x509, NID_basic_constraints, &crit, NULL));
    ExpectNotNull(bc->pathlen);
    ExpectIntEQ(wolfSSL_ASN1_INTEGER_get(bc->pathlen), 1);
    /* Value bytes only, as in OpenSSL. */
    if (bc != NULL && bc->pathlen != NULL) {
        ExpectIntEQ(bc->pathlen->type, WOLFSSL_V_ASN1_INTEGER);
        ExpectIntEQ(bc->pathlen->length, 1);
        ExpectIntEQ(bc->pathlen->data[0], 0x01);
    }
    wolfSSL_BASIC_CONSTRAINTS_free(bc);
    bc = NULL;
    wolfSSL_X509_free(x509);
    x509 = NULL;

    /* CA with basicConstraints CA:TRUE, pathlen:0. A pathLenConstraint of 0 is
     * valid and meaningful (the CA may only issue end-entity certificates) and
     * must be reported (non-NULL pathlen, value 0) - it must not be conflated
     * with an absent constraint. */
    ExpectTrue((f = XFOPEN("./certs/test-pathlen/chainG-ICA1-pathlen0.pem",
        "rb")) != XBADFILE);
    ExpectNotNull(x509 = wolfSSL_PEM_read_X509(f, NULL, NULL, NULL));
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }
    ExpectNotNull(bc = (WOLFSSL_BASIC_CONSTRAINTS*)wolfSSL_X509_get_ext_d2i(
        x509, NID_basic_constraints, &crit, NULL));
    ExpectNotNull(bc->pathlen);
    ExpectIntEQ(wolfSSL_ASN1_INTEGER_get(bc->pathlen), 0);
    /* Zero is the single byte 0x00. */
    if (bc != NULL && bc->pathlen != NULL) {
        ExpectIntEQ(bc->pathlen->length, 1);
        ExpectIntEQ(bc->pathlen->data[0], 0x00);
    }
    wolfSSL_BASIC_CONSTRAINTS_free(bc);
    bc = NULL;
    wolfSSL_X509_free(x509);
    x509 = NULL;
#endif
    return EXPECT_RESULT();
}

/* wolfSSL_X509_get_ext_d2i(NID_subject_alt_name) on a certificate whose SAN
 * carries a directoryName entry. GENERAL_NAME_new() pre-allocates d.ia5, which
 * shares the union slot with d.dirn; the ASN_DIR_TYPE arm must release it
 * before storing the parsed X509_NAME, otherwise one ASN1_STRING leaks per
 * directoryName entry (caught by the memory checkers under make check). */
int test_wolfSSL_X509_get_ext_d2i_dirname_san(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && (defined(OPENSSL_EXTRA) || \
    defined(OPENSSL_ALL)) && !defined(NO_RSA) && \
    !defined(IGNORE_NAME_CONSTRAINTS) && \
    (!defined(WOLFSSL_X509_TINY) || defined(WOLFSSL_X509_TINY_SAN_DIR))
    XFILE f = XBADFILE;
    WOLFSSL_X509* x509 = NULL;
    WOLFSSL_GENERAL_NAMES* gns = NULL;
    WOLFSSL_GENERAL_NAME* gn = NULL;
    char buf[64];
    int crit = 0;
    int i;
    int dnsCount = 0;
    int dirCount = 0;

    /* SAN = DNS:example.com, dirName:{C=US, O=wolfSSL, CN=Dir Name SAN} */
    ExpectTrue((f = XFOPEN("./certs/test/cert-ext-dirsan.pem", "rb")) !=
        XBADFILE);
    ExpectNotNull(x509 = wolfSSL_PEM_read_X509(f, NULL, NULL, NULL));
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }

    ExpectNotNull(gns = (WOLFSSL_GENERAL_NAMES*)wolfSSL_X509_get_ext_d2i(x509,
        NID_subject_alt_name, &crit, NULL));
    ExpectIntEQ(wolfSSL_sk_GENERAL_NAME_num(gns), 2);
    /* More than one SAN entry is reported as -2. */
    ExpectIntEQ(crit, -2);

    for (i = 0; i < wolfSSL_sk_GENERAL_NAME_num(gns); i++) {
        ExpectNotNull(gn = wolfSSL_sk_GENERAL_NAME_value(gns, i));
        if (gn == NULL)
            break;
        if (gn->type == WOLFSSL_GEN_DNS) {
            dnsCount++;
            ExpectNotNull(gn->d.dNSName);
            ExpectIntEQ(wolfSSL_ASN1_STRING_length(gn->d.dNSName), 11);
            ExpectIntEQ(XMEMCMP(wolfSSL_ASN1_STRING_data(gn->d.dNSName),
                "example.com", 11), 0);
        }
        else if (gn->type == WOLFSSL_GEN_DIRNAME) {
            dirCount++;
            ExpectNotNull(gn->d.dirn);
            XMEMSET(buf, 0, sizeof(buf));
            ExpectIntGT(wolfSSL_X509_NAME_get_text_by_NID(gn->d.dirn,
                NID_commonName, buf, (int)sizeof(buf)), 0);
            ExpectStrEQ(buf, "Dir Name SAN");
            XMEMSET(buf, 0, sizeof(buf));
            ExpectIntGT(wolfSSL_X509_NAME_get_text_by_NID(gn->d.dirn,
                NID_organizationName, buf, (int)sizeof(buf)), 0);
            ExpectStrEQ(buf, "wolfSSL");
            XMEMSET(buf, 0, sizeof(buf));
            ExpectIntGT(wolfSSL_X509_NAME_get_text_by_NID(gn->d.dirn,
                NID_countryName, buf, (int)sizeof(buf)), 0);
            ExpectStrEQ(buf, "US");
        }
        else {
            ExpectIntEQ(gn->type, -1); /* unexpected entry type */
        }
    }
    ExpectIntEQ(dnsCount, 1);
    ExpectIntEQ(dirCount, 1);

    wolfSSL_GENERAL_NAMES_free(gns);
    gns = NULL;

    /* Repeated calls must each produce independent, fully-owned results. */
    for (i = 0; i < 3; i++) {
        ExpectNotNull(gns = (WOLFSSL_GENERAL_NAMES*)wolfSSL_X509_get_ext_d2i(
            x509, NID_subject_alt_name, NULL, NULL));
        ExpectIntEQ(wolfSSL_sk_GENERAL_NAME_num(gns), 2);
        wolfSSL_GENERAL_NAMES_free(gns);
        gns = NULL;
    }

    wolfSSL_X509_free(x509);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509V3_EXT_san(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)) && !defined(NO_RSA)
    WOLFSSL_X509_EXTENSION* ext = NULL;
    WOLFSSL_ASN1_OBJECT* obj = NULL;
    WOLFSSL_STACK* sk = NULL;

    ExpectNotNull(ext = wolfSSL_X509_EXTENSION_new());
    ExpectNotNull(obj = wolfSSL_ASN1_OBJECT_new());

    if (obj != NULL) {
        obj->type = NID_subject_alt_name;
        obj->nid = NID_subject_alt_name;
    }
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_object(ext, obj), WOLFSSL_SUCCESS);
    ExpectNotNull(wolfSSL_X509V3_EXT_get(ext));
    /* No extension stack set. */
    ExpectNull(wolfSSL_X509V3_EXT_d2i(ext));

    ExpectNotNull(sk = wolfSSL_sk_new_null());
    if (ext != NULL) {
        ext->ext_sk = sk;
        sk = NULL;
    }
    /* Extension stack set. */
    ExpectNull(wolfSSL_X509V3_EXT_d2i(ext));

    wolfSSL_sk_free(sk);
    wolfSSL_ASN1_OBJECT_free(obj);
    wolfSSL_X509_EXTENSION_free(ext);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509V3_EXT_aia(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)) && !defined(NO_RSA)
    WOLFSSL_X509_EXTENSION* ext = NULL;
    WOLFSSL_ASN1_OBJECT* obj = NULL;
    WOLFSSL_STACK* sk = NULL;
    WOLFSSL_STACK* node = NULL;
    WOLFSSL_AUTHORITY_INFO_ACCESS* aia = NULL;
    WOLFSSL_ASN1_OBJECT* entry = NULL;

    ExpectNotNull(ext = wolfSSL_X509_EXTENSION_new());
    ExpectNotNull(obj = wolfSSL_ASN1_OBJECT_new());

    if (obj != NULL) {
        obj->type = NID_info_access;
        obj->nid = NID_info_access;
    }
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_object(ext, obj), WOLFSSL_SUCCESS);
    ExpectNotNull(wolfSSL_X509V3_EXT_get(ext));
    /* No extension stack set. */
    ExpectNull(wolfSSL_X509V3_EXT_d2i(ext));

    ExpectNotNull(sk = wolfSSL_sk_new_null());
    if (ext != NULL) {
        ext->ext_sk = sk;
        sk = NULL;
    }
    /* Extension stack set but empty. */
    ExpectNotNull(aia = (WOLFSSL_AUTHORITY_INFO_ACCESS *)
        wolfSSL_X509V3_EXT_d2i(ext));
    wolfSSL_AUTHORITY_INFO_ACCESS_free(aia);
    aia = NULL;

    if (ext != NULL) {
        wolfSSL_sk_free(ext->ext_sk);
        ext->ext_sk = NULL;
    }
    ExpectNotNull(sk = wolfSSL_sk_new_asn1_obj());
    if (ext != NULL) {
        ext->ext_sk = sk;
        sk = NULL;
    }
    ExpectNotNull(aia = (WOLFSSL_AUTHORITY_INFO_ACCESS *)
        wolfSSL_X509V3_EXT_d2i(ext));
    ExpectIntEQ(wolfSSL_sk_num(aia), 0);
    wolfSSL_AUTHORITY_INFO_ACCESS_free(aia);
    aia = NULL;

    ExpectNotNull(entry = wolfSSL_ASN1_OBJECT_new());
    if (entry != NULL) {
        entry->nid = WC_NID_ad_OCSP;
        entry->obj = (const unsigned char*)"http://127.0.0.1";
        entry->objSz = 16;
    }
    ExpectNotNull(node = wolfSSL_sk_new_node(NULL));
    if ((node != NULL) && (ext != NULL)) {
        node->type = STACK_TYPE_OBJ;
        node->data.obj = entry;
        entry = NULL;
        ExpectIntEQ(wolfSSL_sk_push_node(&ext->ext_sk, node), WOLFSSL_SUCCESS);
        if (EXPECT_SUCCESS()) {
            node = NULL;
        }
    }
    ExpectNotNull(aia = (WOLFSSL_AUTHORITY_INFO_ACCESS *)
        wolfSSL_X509V3_EXT_d2i(ext));
    wolfSSL_ACCESS_DESCRIPTION_free(NULL);

    wolfSSL_AUTHORITY_INFO_ACCESS_pop_free(aia,
        wolfSSL_ACCESS_DESCRIPTION_free);
    aia = NULL;
    /* Plain free releases the entries too. */
    ExpectNotNull(aia = (WOLFSSL_AUTHORITY_INFO_ACCESS *)
        wolfSSL_X509V3_EXT_d2i(ext));
    wolfSSL_AUTHORITY_INFO_ACCESS_free(aia);
    wolfSSL_ASN1_OBJECT_free(entry);
    wolfSSL_sk_free(node);
    wolfSSL_ASN1_OBJECT_free(obj);
    wolfSSL_X509_EXTENSION_free(ext);
#endif
    return EXPECT_RESULT();
}

#if (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)) && \
    !defined(WOLFSSL_X509_TINY)
static int test_X509V3_EXT_d2i_keyid(int nid, const byte* der, int derSz,
    const byte* keyId, int keyIdSz)
{
    EXPECT_DECLS;
    WOLFSSL_X509_EXTENSION* ext = NULL;
    WOLFSSL_ASN1_OBJECT* obj = NULL;
    WOLFSSL_ASN1_STRING* val = NULL;
    WOLFSSL_ASN1_STRING* str = NULL;
    WOLFSSL_AUTHORITY_KEYID* akey = NULL;
    void* d2i = NULL;

    ExpectNotNull(ext = wolfSSL_X509_EXTENSION_new());
    ExpectNotNull(obj = wolfSSL_ASN1_OBJECT_new());
    if (obj != NULL) {
        obj->type = nid;
        obj->nid = nid;
    }
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_object(ext, obj), WOLFSSL_SUCCESS);
    ExpectNotNull(val = wolfSSL_ASN1_STRING_new());
    ExpectIntEQ(wolfSSL_ASN1_STRING_set(val, der, derSz), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_data(ext, val), WOLFSSL_SUCCESS);

    ExpectNotNull(d2i = wolfSSL_X509V3_EXT_d2i(ext));
    if (nid == NID_authority_key_identifier) {
        akey = (WOLFSSL_AUTHORITY_KEYID*)d2i;
        str = (akey != NULL) ? akey->keyid : NULL;
    }
    else {
        str = (WOLFSSL_ASN1_STRING*)d2i;
    }
    ExpectNotNull(str);
    ExpectIntEQ(wolfSSL_ASN1_STRING_length(str), keyIdSz);
    ExpectBufEQ(wolfSSL_ASN1_STRING_data(str), keyId, keyIdSz);

    if (akey != NULL)
        wolfSSL_AUTHORITY_KEYID_free(akey);
    else
        wolfSSL_ASN1_STRING_free((WOLFSSL_ASN1_STRING*)d2i);
    wolfSSL_ASN1_STRING_free(val);
    wolfSSL_ASN1_OBJECT_free(obj);
    wolfSSL_X509_EXTENSION_free(ext);
    return EXPECT_RESULT();
}
#endif

int test_wolfSSL_X509V3_EXT_d2i_keyid(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)) && \
    !defined(WOLFSSL_X509_TINY)
    static const byte id8[8] = {
        0x41, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08
    };
    static const byte id33[33] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
        0x21
    };
    byte der[2 + 2 + sizeof(id33)];
    word32 i;
    const byte* ids[2];
    word32 idSzs[2];

    ids[0] = id8;  idSzs[0] = (word32)sizeof(id8);
    ids[1] = id33; idSzs[1] = (word32)sizeof(id33);

    for (i = 0; i < 2; i++) {
        der[0] = ASN_OCTET_STRING;
        der[1] = (byte)idSzs[i];
        XMEMCPY(der + 2, ids[i], idSzs[i]);
        ExpectIntEQ(test_X509V3_EXT_d2i_keyid(NID_subject_key_identifier,
            der, (int)(2 + idSzs[i]), ids[i], (int)idSzs[i]), TEST_SUCCESS);

        der[0] = ASN_SEQUENCE | ASN_CONSTRUCTED;
        der[1] = (byte)(2 + idSzs[i]);
        der[2] = ASN_CONTEXT_SPECIFIC | 0;
        der[3] = (byte)idSzs[i];
        XMEMCPY(der + 4, ids[i], idSzs[i]);
        ExpectIntEQ(test_X509V3_EXT_d2i_keyid(NID_authority_key_identifier,
            der, (int)(4 + idSzs[i]), ids[i], (int)idSzs[i]), TEST_SUCCESS);
    }
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509V3_EXT(void)
{
    EXPECT_DECLS;
/* This test walks the OCSP root CA's extensions by hardcoded index (i=0 basic
 * constraints, i=1 subject key id, i=2 authority key id, ...) and asserts fixed
 * values. That ordering/index assumption only holds for OPENSSL_ALL builds; in
 * OPENSSL_EXTRA-only configs the stored-extension order can differ, so the SKID
 * i2s check reads the AKID instead and fails. Keep this test OPENSSL_ALL-only
 * (its state on master); the by-NID AIA test above is the one that needed
 * widening to OPENSSL_EXTRA. */
#if !defined(NO_FILESYSTEM) && defined(OPENSSL_ALL) && !defined(NO_RSA)
    XFILE f = XBADFILE;
    int numOfExt = 0, nid = 0, i = 0, expected, actual = 0;
    char* str = NULL;
    unsigned char* data = NULL;
    const WOLFSSL_v3_ext_method* method = NULL;
    WOLFSSL_X509* x509 = NULL;
    WOLFSSL_X509_EXTENSION* ext = NULL;
    WOLFSSL_X509_EXTENSION* ext2 = NULL;
    WOLFSSL_ASN1_OBJECT *obj = NULL;
    WOLFSSL_ASN1_OBJECT *adObj = NULL;
    WOLFSSL_ASN1_STRING* asn1str = NULL;
    WOLFSSL_AUTHORITY_KEYID* aKeyId = NULL;
    WOLFSSL_AUTHORITY_INFO_ACCESS* aia = NULL;
    WOLFSSL_BASIC_CONSTRAINTS* bc = NULL;
    WOLFSSL_ACCESS_DESCRIPTION* ad = NULL;
    WOLFSSL_GENERAL_NAME* gn = NULL;
    int critical = -1;

    /* Check NULL argument */
    ExpectNull(wolfSSL_X509V3_EXT_d2i(NULL));

    ExpectNotNull(ext = wolfSSL_X509_EXTENSION_new());
    ExpectNotNull(obj = wolfSSL_ASN1_OBJECT_new());

    ExpectNull(wolfSSL_X509V3_EXT_d2i(ext));
    ExpectIntEQ(wolfSSL_X509_EXTENSION_set_object(ext, obj), WOLFSSL_SUCCESS);
    ExpectNull(wolfSSL_X509V3_EXT_d2i(ext));
    if (ext != NULL && ext->obj != NULL) {
        ext->obj->nid = ext->obj->type = NID_ext_key_usage;
    }
    ExpectNull(wolfSSL_X509V3_EXT_d2i(ext));
    if (ext != NULL && ext->obj != NULL) {
        ext->obj->nid = ext->obj->type = NID_certificate_policies;
    }
    ExpectNull(wolfSSL_X509V3_EXT_d2i(ext));
    if (ext != NULL && ext->obj != NULL) {
        ext->obj->nid = ext->obj->type = NID_crl_distribution_points;
    }
    ExpectNull(wolfSSL_X509V3_EXT_d2i(ext));
    if (ext != NULL && ext->obj != NULL) {
        ext->obj->nid = ext->obj->type = NID_subject_alt_name;
    }
    ExpectNull(wolfSSL_X509V3_EXT_d2i(ext));

    wolfSSL_ASN1_OBJECT_free(obj);
    obj = NULL;
    wolfSSL_X509_EXTENSION_free(ext);
    ext = NULL;

    /* Using OCSP cert with X509V3 extensions */
    ExpectTrue((f = XFOPEN("./certs/ocsp/root-ca-cert.pem", "rb")) != XBADFILE);
    ExpectNotNull(x509 = wolfSSL_PEM_read_X509(f, NULL, NULL, NULL));
    if (f != XBADFILE)
        XFCLOSE(f);

    ExpectIntEQ((numOfExt = wolfSSL_X509_get_ext_count(x509)), 5);

    /* Basic Constraints */
    ExpectNotNull(ext = wolfSSL_X509_get_ext(x509, i));
    ExpectNotNull(obj = wolfSSL_X509_EXTENSION_get_object(ext));
    ExpectIntEQ((nid = wolfSSL_OBJ_obj2nid(obj)), NID_basic_constraints);
    ExpectNotNull(bc = (WOLFSSL_BASIC_CONSTRAINTS*)wolfSSL_X509V3_EXT_d2i(ext));
    critical = -1;
    ExpectNotNull(ext2 = (WOLFSSL_X509_EXTENSION*)X509_get_ext_d2i(x509, NID_basic_constraints,
        &critical, NULL));
    ExpectIntNE(critical, -1);
    /* X509_get_ext_d2i() returns a newly-allocated object; free before reuse. */
    wolfSSL_BASIC_CONSTRAINTS_free((WOLFSSL_BASIC_CONSTRAINTS*)ext2);
    ext2 = NULL;
    ExpectNotNull(ext2 = wolfSSL_X509V3_EXT_i2d(NID_basic_constraints, 1, bc));
    X509_EXTENSION_free(ext2);
    ext2 = NULL;

    ExpectIntEQ(bc->ca, 1);
    ExpectNull(bc->pathlen);
    wolfSSL_BASIC_CONSTRAINTS_free(bc);
    bc = NULL;
    i++;

    /* Subject Key Identifier */
    ExpectNotNull(ext = wolfSSL_X509_get_ext(x509, i));
    ExpectNotNull(obj = wolfSSL_X509_EXTENSION_get_object(ext));
    ExpectIntEQ((nid = wolfSSL_OBJ_obj2nid(obj)), NID_subject_key_identifier);

    ExpectNotNull(asn1str = (WOLFSSL_ASN1_STRING*)wolfSSL_X509V3_EXT_d2i(ext));
    critical = -1;
    ExpectNotNull(ext2 = (WOLFSSL_X509_EXTENSION*)X509_get_ext_d2i(x509, NID_subject_key_identifier,
        &critical, NULL));
    ExpectIntNE(critical, -1);
    /* get_ext_d2i(subject_key_identifier) wraps the value in a
     * STACK_OF(ASN1_OBJECT) (see wolfSSL_X509_get_ext_d2i). */
    wolfSSL_sk_ASN1_OBJECT_pop_free((WOLF_STACK_OF(WOLFSSL_ASN1_OBJECT)*)ext2,
        NULL);
    ext2 = NULL;
    ExpectNotNull(ext2 = wolfSSL_X509V3_EXT_i2d(NID_subject_key_identifier, 0,
        asn1str));
    X509_EXTENSION_free(ext2);
    ext2 = NULL;
    ExpectNotNull(method = wolfSSL_X509V3_EXT_get(ext));
    ExpectNotNull(method->i2s);
    ExpectNotNull(str = method->i2s((WOLFSSL_v3_ext_method*)method, asn1str));
    wolfSSL_ASN1_STRING_free(asn1str);
    asn1str = NULL;
    if (str != NULL) {
        actual = strcmp(str,
            "73:B0:1C:A4:2F:82:CB:CF:47:A5:38:D7:B0:04:82:3A:7E:72:15:21");
    }
    ExpectIntEQ(actual, 0);
    XFREE(str, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    str = NULL;
    i++;

    /* Authority Key Identifier */
    ExpectNotNull(ext = wolfSSL_X509_get_ext(x509, i));
    ExpectNotNull(obj = wolfSSL_X509_EXTENSION_get_object(ext));
    ExpectIntEQ((nid = wolfSSL_OBJ_obj2nid(obj)), NID_authority_key_identifier);

    ExpectNotNull(aKeyId = (WOLFSSL_AUTHORITY_KEYID*)wolfSSL_X509V3_EXT_d2i(
        ext));
    critical = -1;
    ExpectNotNull(ext2 = (WOLFSSL_X509_EXTENSION*)X509_get_ext_d2i(x509, NID_authority_key_identifier,
        &critical, NULL));
    ExpectIntNE(critical, -1);
    wolfSSL_AUTHORITY_KEYID_free((WOLFSSL_AUTHORITY_KEYID*)ext2);
    ext2 = NULL;
    ExpectNotNull(ext2 = wolfSSL_X509V3_EXT_i2d(NID_authority_key_identifier,
        0, aKeyId));
    X509_EXTENSION_free(ext2);
    ext2 = NULL;
    ExpectNotNull(method = wolfSSL_X509V3_EXT_get(ext));
    ExpectNotNull(asn1str = aKeyId->keyid);
    ExpectNotNull(str = wolfSSL_i2s_ASN1_STRING((WOLFSSL_v3_ext_method*)method,
        asn1str));
    asn1str = NULL;
    if (str != NULL) {
        actual = strcmp(str,
            "73:B0:1C:A4:2F:82:CB:CF:47:A5:38:D7:B0:04:82:3A:7E:72:15:21");
    }
    ExpectIntEQ(actual, 0);
    XFREE(str, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    str = NULL;
    wolfSSL_AUTHORITY_KEYID_free(aKeyId);
    aKeyId = NULL;
    i++;

    /* Key Usage */
    ExpectNotNull(ext = wolfSSL_X509_get_ext(x509, i));
    ExpectNotNull(obj = wolfSSL_X509_EXTENSION_get_object(ext));
    ExpectIntEQ((nid = wolfSSL_OBJ_obj2nid(obj)), NID_key_usage);

    ExpectNotNull(asn1str = (WOLFSSL_ASN1_STRING*)wolfSSL_X509V3_EXT_d2i(ext));
    critical = -1;
    ExpectNotNull(ext2 = (WOLFSSL_X509_EXTENSION*)X509_get_ext_d2i(x509, NID_key_usage, &critical,
        NULL));
    ExpectIntNE(critical, -1);
    wolfSSL_ASN1_STRING_free((WOLFSSL_ASN1_STRING*)ext2);
    ext2 = NULL;
    ExpectNotNull(ext2 = wolfSSL_X509V3_EXT_i2d(NID_key_usage, 0, asn1str));
    X509_EXTENSION_free(ext2);
    ext2 = NULL;
#if defined(WOLFSSL_QT)
    ExpectNotNull(data = (unsigned char*)ASN1_STRING_get0_data(asn1str));
#else
    ExpectNotNull(data = wolfSSL_ASN1_STRING_data(asn1str));
#endif
    expected = KEYUSE_KEY_CERT_SIGN | KEYUSE_CRL_SIGN;
    if (data != NULL) {
    #ifdef BIG_ENDIAN_ORDER
        actual = data[1];
    #else
        actual = data[0];
    #endif
    }
    ExpectIntEQ(actual, expected);
    wolfSSL_ASN1_STRING_free(asn1str);
    asn1str = NULL;
    ExpectIntEQ(wolfSSL_X509_get_keyUsage(NULL), 0);
    ExpectIntEQ(wolfSSL_X509_get_keyUsage(x509), expected);
    i++;

    /* Authority Info Access */
    ExpectNotNull(ext = wolfSSL_X509_get_ext(x509, i));
    ExpectNotNull(obj = wolfSSL_X509_EXTENSION_get_object(ext));
    ExpectIntEQ((nid = wolfSSL_OBJ_obj2nid(obj)), NID_info_access);
    ExpectNotNull(aia = (WOLFSSL_AUTHORITY_INFO_ACCESS*)wolfSSL_X509V3_EXT_d2i(
        ext));
    critical = -1;
    ExpectNotNull(ext2 = (WOLFSSL_X509_EXTENSION*)X509_get_ext_d2i(x509, NID_info_access, &critical,
        NULL));
    ExpectIntNE(critical, -1);
    wolfSSL_sk_ACCESS_DESCRIPTION_pop_free(
        (WOLFSSL_AUTHORITY_INFO_ACCESS*)ext2, NULL);
    ext2 = NULL;
    /* Stack of ASN1_OBJECTs borrowing x509 data: must not free that data. */
    ExpectNotNull(ext2 = (WOLFSSL_X509_EXTENSION*)X509_get_ext_d2i(x509,
        NID_info_access, NULL, NULL));
    wolfSSL_AUTHORITY_INFO_ACCESS_free((WOLFSSL_AUTHORITY_INFO_ACCESS*)ext2);
    ext2 = NULL;
#if defined(WOLFSSL_QT)
    ExpectIntEQ(OPENSSL_sk_num(aia), 1); /* Only one URI entry for this cert */
#else
    ExpectIntEQ(wolfSSL_sk_num(aia), 1); /* Only one URI entry for this cert */
#endif
    /* URI entry is an ACCESS_DESCRIPTION type */
#if defined(WOLFSSL_QT)
    ExpectNotNull(ad = (WOLFSSL_ACCESS_DESCRIPTION*)wolfSSL_sk_value(aia, 0));
#else
    ExpectNotNull(ad = (WOLFSSL_ACCESS_DESCRIPTION*)OPENSSL_sk_value(aia, 0));
#endif
    ExpectNotNull(adObj = ad->method);
    /* Make sure nid is OCSP */
    ExpectIntEQ(wolfSSL_OBJ_obj2nid(adObj), NID_ad_OCSP);

    /* GENERAL_NAME stores URI as an ASN1_STRING */
    ExpectNotNull(gn = ad->location);
    ExpectIntEQ(gn->type, GEN_URI); /* Type should always be GEN_URI */
    ExpectNotNull(asn1str = gn->d.uniformResourceIdentifier);
    ExpectIntEQ(wolfSSL_ASN1_STRING_length(asn1str), 22);
#if defined(WOLFSSL_QT)
    ExpectNotNull(str = (char*)ASN1_STRING_get0_data(asn1str));
#else
    ExpectNotNull(str = (char*)wolfSSL_ASN1_STRING_data(asn1str));
#endif
    if (str != NULL) {
         actual = strcmp(str, "http://127.0.0.1:22220");
    }
    ExpectIntEQ(actual, 0);

    ExpectIntEQ(wolfSSL_sk_ACCESS_DESCRIPTION_num(NULL), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_sk_ACCESS_DESCRIPTION_num(aia), 1);
    ExpectNull(wolfSSL_sk_ACCESS_DESCRIPTION_value(NULL, 0));
    ExpectNull(wolfSSL_sk_ACCESS_DESCRIPTION_value(aia, 1));
    ExpectNotNull(wolfSSL_sk_ACCESS_DESCRIPTION_value(aia, 0));
    /* Pass the element free explicitly: the stack's default (type-based) element
     * free for ACCESS_DESCRIPTION is only wired up under OPENSSL_ALL, so with a
     * NULL callback an OPENSSL_EXTRA-only build (this block now compiles there)
     * frees the stack nodes but leaks each ACCESS_DESCRIPTION. */
    wolfSSL_sk_ACCESS_DESCRIPTION_pop_free(aia, wolfSSL_ACCESS_DESCRIPTION_free);
    aia = NULL;

#ifndef NO_WOLFSSL_STUB
    ExpectNull(wolfSSL_X509_delete_ext(x509, 0));
#endif

    wolfSSL_X509_free(x509);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_X509V3_EXT_print(void)
{
    EXPECT_DECLS;
#if !defined(NO_FILESYSTEM) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)) && \
    !defined(NO_BIO) && !defined(NO_RSA)

    {
        XFILE f = XBADFILE;
        WOLFSSL_X509* x509 = NULL;
        X509_EXTENSION * ext = NULL;
        int loc = 0;
        BIO *bio = NULL;

        ExpectTrue((f = XFOPEN(svrCertFile, "rb")) != XBADFILE);
        ExpectNotNull(x509 = wolfSSL_PEM_read_X509(f, NULL, NULL, NULL));
        if (f != XBADFILE)
            fclose(f);

        ExpectNotNull(bio = wolfSSL_BIO_new(BIO_s_mem()));

        ExpectIntGT(loc = wolfSSL_X509_get_ext_by_NID(x509,
            NID_basic_constraints, -1), -1);
        ExpectNotNull(ext = wolfSSL_X509_get_ext(x509, loc));

        /* Failure cases. */
        ExpectIntEQ(wolfSSL_X509V3_EXT_print(NULL, NULL, 0, 0),
            WOLFSSL_FAILURE);
        ExpectIntEQ(wolfSSL_X509V3_EXT_print(bio , NULL, 0, 0),
            WOLFSSL_FAILURE);
        ExpectIntEQ(wolfSSL_X509V3_EXT_print(NULL, ext , 0, 0),
            WOLFSSL_FAILURE);
        /* Good case. */
        ExpectIntEQ(wolfSSL_X509V3_EXT_print(bio, ext, 0, 0), WOLFSSL_SUCCESS);

        ExpectIntGT(loc = wolfSSL_X509_get_ext_by_NID(x509,
            NID_subject_key_identifier, -1), -1);
        ExpectNotNull(ext = wolfSSL_X509_get_ext(x509, loc));
        ExpectIntEQ(wolfSSL_X509V3_EXT_print(bio, ext, 0, 0), WOLFSSL_SUCCESS);

        ExpectIntGT(loc = wolfSSL_X509_get_ext_by_NID(x509,
            NID_authority_key_identifier, -1), -1);
        ExpectNotNull(ext = wolfSSL_X509_get_ext(x509, loc));
        ExpectIntEQ(wolfSSL_X509V3_EXT_print(bio, ext, 0, 0), WOLFSSL_SUCCESS);

        wolfSSL_BIO_free(bio);
        wolfSSL_X509_free(x509);
    }

    {
        X509 *x509 = NULL;
        BIO *bio = NULL;
        X509_EXTENSION *ext = NULL;
        unsigned int i = 0;
        unsigned int idx = 0;
        /* Some NIDs to test with */
        int nids[] = {
                /* NID_key_usage, currently X509_get_ext returns this as a bit
                 * string, which messes up X509V3_EXT_print */
                /* NID_ext_key_usage, */
                NID_subject_alt_name,
        };
        int* n = NULL;

        ExpectNotNull(bio = BIO_new_fp(stderr, BIO_NOCLOSE));

        ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(cliCertFileExt,
            WOLFSSL_FILETYPE_PEM));

        ExpectIntGT(fprintf(stderr, "\nPrinting extension values:\n"), 0);

        for (i = 0, n = nids; i<(sizeof(nids)/sizeof(int)); i++, n++) {
            /* X509_get_ext_by_NID should return 3 for now. If that changes then
             * update the index */
            ExpectIntEQ((idx = X509_get_ext_by_NID(x509, *n, -1)), 3);
            ExpectNotNull(ext = X509_get_ext(x509, (int)idx));
            ExpectIntEQ(X509V3_EXT_print(bio, ext, 0, 0), 1);
            ExpectIntGT(fprintf(stderr, "\n"), 0);
        }

        BIO_free(bio);
        X509_free(x509);
    }

#ifdef WOLFSSL_FPKI
    {
        /* rid-cert.der SAN: otherName (UPN), registeredID, DNS, URI and a
         * second otherName. With WOLFSSL_FPKI the otherName entries are put
         * in the GENERAL_NAME stack and must not be read as an ASN1_STRING. */
        const char* ridCert = "./certs/rid-cert.der";
        X509* x509 = NULL;
        BIO* bio = NULL;
        X509_EXTENSION* ext = NULL;
        char buf[256];
        int loc = 0;
        int len = 0;

        ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(ridCert,
            WOLFSSL_FILETYPE_ASN1));
        ExpectNotNull(bio = BIO_new(BIO_s_mem()));

        ExpectIntGT(loc = X509_get_ext_by_NID(x509, NID_subject_alt_name, -1),
            -1);
        ExpectNotNull(ext = X509_get_ext(x509, loc));
        ExpectIntEQ(X509V3_EXT_print(bio, ext, 0, 0), 1);

        XMEMSET(buf, 0, sizeof(buf));
        ExpectIntGT(len = BIO_read(bio, buf, sizeof(buf) - 1), 0);
        ExpectNotNull(XSTRSTR(buf, "www.example.org"));

        BIO_free(bio);
        X509_free(x509);
    }
#endif /* WOLFSSL_FPKI */

    {
        BIO* bio = NULL;
        X509_EXTENSION* ext = NULL;
        WOLFSSL_ASN1_OBJECT* obj = NULL;

        ExpectNotNull(bio = BIO_new_fp(stderr, BIO_NOCLOSE));
        ExpectNotNull(ext = X509_EXTENSION_new());

        /* No object. */
        ExpectIntEQ(wolfSSL_X509V3_EXT_print(bio, ext, 0, 0), WOLFSSL_FAILURE);

        ExpectNotNull(obj = wolfSSL_ASN1_OBJECT_new());
        ExpectIntEQ(wolfSSL_X509_EXTENSION_set_object(ext, obj),
            WOLFSSL_SUCCESS);

        /* NID not supported yet - just doesn't write anything. */
        if (ext != NULL && ext->obj != NULL) {
            ext->obj->nid = AUTH_INFO_OID;
            ExpectIntEQ(wolfSSL_X509V3_EXT_print(bio, ext, 0, 0),
                WOLFSSL_SUCCESS);
            ext->obj->nid = CERT_POLICY_OID;
            ExpectIntEQ(wolfSSL_X509V3_EXT_print(bio, ext, 0, 0),
                WOLFSSL_SUCCESS);
            ext->obj->nid = CRL_DIST_OID;
            ExpectIntEQ(wolfSSL_X509V3_EXT_print(bio, ext, 0, 0),
                WOLFSSL_SUCCESS);
            ext->obj->nid = KEY_USAGE_OID;
            ExpectIntEQ(wolfSSL_X509V3_EXT_print(bio, ext, 0, 0),
                WOLFSSL_SUCCESS);

            ext->obj->nid = EXT_KEY_USAGE_OID;
            ExpectIntEQ(wolfSSL_X509V3_EXT_print(bio, ext, 0, 0),
                WOLFSSL_SUCCESS);
        }

        wolfSSL_ASN1_OBJECT_free(obj);
        X509_EXTENSION_free(ext);
        BIO_free(bio);
    }
#endif
    return EXPECT_RESULT();
}

/*
 * Test retrieving Name Constraints extension via X509_get_ext_d2i.
 * Tests basic retrieval of permitted and excluded subtrees, stack operations
 * (num, value), GENERAL_NAME type and data extraction, free functions.
 */
int test_wolfSSL_X509_get_ext_d2i_name_constraints(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_RSA) && !defined(IGNORE_NAME_CONSTRAINTS)
    XFILE f = XBADFILE;
    X509* x509 = NULL;
    NAME_CONSTRAINTS* nc = NULL;
    GENERAL_SUBTREE* subtree = NULL;
    GENERAL_NAME* gn = NULL;
    int numPermitted = 0;
    int numExcluded = 0;
    int critical = -1;

    /* Test NULL input handling */
    ExpectNull(X509_get_ext_d2i(NULL, NID_name_constraints, NULL, NULL));

    /* Test certificate without name constraints
     * server-cert.pem does not have name constraints extension */
    ExpectTrue((f = XFOPEN("./certs/server-cert.pem", "rb")) != XBADFILE);
    ExpectNotNull(x509 = PEM_read_X509(f, NULL, NULL, NULL));
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }

    /* Should return NULL for certificate without name constraints */
    nc = (NAME_CONSTRAINTS*)X509_get_ext_d2i(x509, NID_name_constraints,
                                             &critical, NULL);
    ExpectNull(nc);
    X509_free(x509);
    x509 = NULL;

    /* Test certificate with permitted email name constraint.
     * cert-ext-nc.pem has nameConstraints with permitted email */
    ExpectTrue((f = XFOPEN("./certs/test/cert-ext-nc.pem", "rb")) != XBADFILE);
    ExpectNotNull(x509 = PEM_read_X509(f, NULL, NULL, NULL));
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }

    critical = -1;
    nc = (NAME_CONSTRAINTS*)X509_get_ext_d2i(x509, NID_name_constraints,
                                             &critical, NULL);
    ExpectNotNull(nc);

    /* Verify critical flag is set (cert marks it critical) */
    ExpectIntEQ(critical, 1);

    /* Check permitted subtrees */
    if (nc != NULL) {
        ExpectNotNull(nc->permittedSubtrees);
        if (nc->permittedSubtrees != NULL) {
            numPermitted = sk_GENERAL_SUBTREE_num(nc->permittedSubtrees);
            ExpectIntGT(numPermitted, 0);

            /* Get first permitted subtree */
            subtree = sk_GENERAL_SUBTREE_value(nc->permittedSubtrees, 0);
            ExpectNotNull(subtree);
            if (subtree != NULL) {
                ExpectNotNull(subtree->base);
                if (subtree->base != NULL) {
                    /* Check GENERAL_NAME type is GEN_EMAIL */
                    gn = subtree->base;
                    ExpectIntEQ(gn->type, GEN_EMAIL);

                    /* Verify email constraint value */
                    ExpectNotNull(gn->d.ia5);
                    if (gn->d.ia5 != NULL) {
                        ExpectNotNull(gn->d.ia5->data);
                        ExpectIntGT(gn->d.ia5->length, 0);
                    }
                }
            }
        }

        /* Check excluded subtrees, should be NULL or empty */
        if (nc->excludedSubtrees != NULL) {
            numExcluded = sk_GENERAL_SUBTREE_num(nc->excludedSubtrees);
            ExpectIntEQ(numExcluded, 0);
        }

        /* Test out of bounds access */
        if (nc->permittedSubtrees != NULL) {
            ExpectNull(sk_GENERAL_SUBTREE_value(nc->permittedSubtrees, 100));
        }
    }

    /* Test NULL stack handling, wolfSSL returns 0 */
    ExpectIntEQ(sk_GENERAL_SUBTREE_num(NULL), 0);
    ExpectNull(sk_GENERAL_SUBTREE_value(NULL, 0));

    NAME_CONSTRAINTS_free(nc);
    nc = NULL;
    X509_free(x509);
    x509 = NULL;

    /* Test free functions with NULL */
    NAME_CONSTRAINTS_free(NULL);
    wolfSSL_GENERAL_SUBTREE_free(NULL);

#endif /* OPENSSL_EXTRA && !NO_FILESYSTEM && !NO_CERTS && !NO_RSA &&
        * !IGNORE_NAME_CONSTRAINTS */
    return EXPECT_RESULT();
}

/*
 * Test sk_GENERAL_SUBTREE_num and sk_GENERAL_SUBTREE_value functions.
 */
int test_wolfSSL_sk_GENERAL_SUBTREE(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_RSA) && !defined(IGNORE_NAME_CONSTRAINTS)
    XFILE f = XBADFILE;
    X509* x509 = NULL;
    NAME_CONSTRAINTS* nc = NULL;
    GENERAL_SUBTREE* subtree = NULL;
    int num = 0;
    int i;

    /* Load certificate with name constraints (cert-ext-nc.pem has 1 email) */
    ExpectTrue((f = XFOPEN("./certs/test/cert-ext-nc.pem", "rb")) != XBADFILE);
    ExpectNotNull(x509 = PEM_read_X509(f, NULL, NULL, NULL));
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }

    nc = (NAME_CONSTRAINTS*)X509_get_ext_d2i(x509, NID_name_constraints,
                                             NULL, NULL);
    ExpectNotNull(nc);

    if (nc != NULL) {
        ExpectNotNull(nc->permittedSubtrees);
        if (nc->permittedSubtrees != NULL) {
            /* Test sk_GENERAL_SUBTREE_num */
            num = sk_GENERAL_SUBTREE_num(nc->permittedSubtrees);
            ExpectIntGT(num, 0);

            /* Test sk_GENERAL_SUBTREE_value with valid indices */
            for (i = 0; i < num && i < 10; i++) {
                subtree = sk_GENERAL_SUBTREE_value(nc->permittedSubtrees, i);
                ExpectNotNull(subtree);
                if (subtree != NULL) {
                    ExpectNotNull(subtree->base);
                }
            }

            /* Test sk_GENERAL_SUBTREE_value at boundaries */
            ExpectNotNull(sk_GENERAL_SUBTREE_value(nc->permittedSubtrees, 0));
            if (num > 0) {
                ExpectNotNull(sk_GENERAL_SUBTREE_value(nc->permittedSubtrees,
                                                       num - 1));
            }

            /* Test invalid indices (out of bounds) */
            ExpectNull(sk_GENERAL_SUBTREE_value(nc->permittedSubtrees, num));
            ExpectNull(sk_GENERAL_SUBTREE_value(nc->permittedSubtrees,
                                                num + 1));
            ExpectNull(sk_GENERAL_SUBTREE_value(nc->permittedSubtrees, 10000));
        }
    }

    /* Test NULL stack - wolfSSL returns 0 */
    ExpectIntEQ(sk_GENERAL_SUBTREE_num(NULL), 0);
    ExpectNull(sk_GENERAL_SUBTREE_value(NULL, 0));

    NAME_CONSTRAINTS_free(nc);
    X509_free(x509);

#endif /* OPENSSL_EXTRA && !NO_FILESYSTEM && !NO_CERTS && !NO_RSA &&
        * !IGNORE_NAME_CONSTRAINTS */
    return EXPECT_RESULT();
}

/*
 * Test GENERAL_NAME types in Name Constraints.
 * Verify that different GENERAL_NAME types (DNS, EMAIL, DIRNAME) are properly
 * extracted from name constraints.
 */
int test_wolfSSL_NAME_CONSTRAINTS_types(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_RSA) && !defined(IGNORE_NAME_CONSTRAINTS)
    XFILE f = XBADFILE;
    X509* x509 = NULL;
    NAME_CONSTRAINTS* nc = NULL;
    GENERAL_SUBTREE* subtree = NULL;
    GENERAL_NAME* gn = NULL;

    /* Test EMAIL type constraint from cert-ext-nc.pem */
    ExpectTrue((f = XFOPEN("./certs/test/cert-ext-nc.pem", "rb")) != XBADFILE);
    ExpectNotNull(x509 = PEM_read_X509(f, NULL, NULL, NULL));
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }

    nc = (NAME_CONSTRAINTS*)X509_get_ext_d2i(x509, NID_name_constraints,
                                             NULL, NULL);
    ExpectNotNull(nc);
    if (EXPECT_SUCCESS()) {
        ExpectNotNull(nc->permittedSubtrees);
    }
    if (EXPECT_SUCCESS()) {
        subtree = sk_GENERAL_SUBTREE_value(nc->permittedSubtrees, 0);
        ExpectNotNull(subtree);
    }
    if (EXPECT_SUCCESS()) {
        ExpectNotNull(subtree->base);
    }
    if (EXPECT_SUCCESS()) {
        gn = subtree->base;
        ExpectIntEQ(gn->type, GEN_EMAIL);
        ExpectNotNull(gn->d.ia5);
    }
    if (EXPECT_SUCCESS()) {
        ExpectNotNull(gn->d.ia5->data);
        ExpectIntGT(gn->d.ia5->length, 0);
    }
    if (EXPECT_SUCCESS()) {
        /* Constraint should contain "wolfssl.com" */
        ExpectNotNull(XSTRSTR((const char*)gn->d.ia5->data, "wolfssl.com"));
    }

    NAME_CONSTRAINTS_free(nc);
    X509_free(x509);

#endif /* OPENSSL_EXTRA && !NO_FILESYSTEM && !NO_CERTS && !NO_RSA &&
        * !IGNORE_NAME_CONSTRAINTS */
    return EXPECT_RESULT();
}

/*
 * Test URI type in Name Constraints. Verifies that GEN_URI type name
 * constraints are properly extracted and stored as IA5STRING.
 */
int test_wolfSSL_NAME_CONSTRAINTS_uri(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_RSA) && !defined(IGNORE_NAME_CONSTRAINTS)
    XFILE f = XBADFILE;
    X509* x509 = NULL;
    NAME_CONSTRAINTS* nc = NULL;
    GENERAL_SUBTREE* subtree = NULL;
    GENERAL_NAME* gn = NULL;
    int i;
    int numSubtrees;
    int foundUri = 0;

    /* Test URI type constraint from cert-ext-nc-combined.pem
     * This cert has both URI and DNS constraints */
    ExpectTrue((f = XFOPEN("./certs/test/cert-ext-nc-combined.pem", "rb"))
                    != XBADFILE);
    ExpectNotNull(x509 = PEM_read_X509(f, NULL, NULL, NULL));
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }

    nc = (NAME_CONSTRAINTS*)X509_get_ext_d2i(x509, NID_name_constraints,
                                             NULL, NULL);
    ExpectNotNull(nc);
    if (EXPECT_SUCCESS()) {
        ExpectNotNull(nc->permittedSubtrees);
    }
    /* Find the URI constraint by iterating through subtrees
     * (wolfSSL may store them in a different order than in the cert) */
    if (EXPECT_SUCCESS()) {
        numSubtrees = sk_GENERAL_SUBTREE_num(nc->permittedSubtrees);
        for (i = 0; i < numSubtrees; i++) {
            subtree = sk_GENERAL_SUBTREE_value(nc->permittedSubtrees, i);
            if (subtree != NULL && subtree->base != NULL &&
                subtree->base->type == GEN_URI) {
                gn = subtree->base;
                foundUri = 1;
                break;
            }
        }
        ExpectIntEQ(foundUri, 1);
    }
    if (EXPECT_SUCCESS() && foundUri) {
        ExpectNotNull(gn->d.ia5);
    }
    if (EXPECT_SUCCESS() && foundUri) {
        ExpectNotNull(gn->d.ia5->data);
        ExpectIntGT(gn->d.ia5->length, 0);
    }
    if (EXPECT_SUCCESS() && foundUri) {
        /* Constraint should contain "wolfssl.com" */
        ExpectNotNull(XSTRSTR((const char*)gn->d.ia5->data, "wolfssl.com"));
    }

    /* Test URI constraint matching with NAME_CONSTRAINTS_check_name
     * Constraint is ".wolfssl.com" (leading dot), matches subdomains only */
    if (EXPECT_SUCCESS()) {
        /* Full URIs with subdomain hosts - should match */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "https://www.wolfssl.com/path", 28), 1);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "http://sub.wolfssl.com", 22), 1);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "https://a.b.c.wolfssl.com:8080/path?q=1", 39), 1);

        /* Exact domain, should not match .wolfssl.com per RFC 5280 */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "https://wolfssl.com/", 20), 0);

        /* Different domains, should not match */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "https://www.example.com/", 24), 0);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "https://fakewolfssl.com/", 24), 0);

        /* URI with userinfo, should extract host correctly */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "https://user@www.wolfssl.com/", 29), 1);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "https://user:pass@www.wolfssl.com/path", 38), 1);

        /* URI constraints require a DNS reg-name host, so IP-literals do not
         * match the .wolfssl.com constraint. */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "https://[::1]:8080/path", 23), 0);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "https://[2001:db8::1]/", 22), 0);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "https://[fe80::1%25eth0]:443/", 29), 0);

        /* Escaped unreserved characters are decoded before comparison
         * (RFC 5280 7.4). URI constraints require a valid reg-name host, so
         * malformed escapes and other invalid hosts are rejected, even though
         * the raw suffix matches. */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "https://w%77w.wolfssl.com/", 26), 1);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "https://w%ZZw.wolfssl.com/", 26), 0);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "https://w%2Fw.wolfssl.com/", 26), 0);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "https://w!w.wolfssl.com/", 24), 0);

        /* IPv6 with userinfo */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "https://user@[::1]:8080/", 24), 0);

        /* Malformed IPv6 (missing closing bracket), should fail */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "https://[::1/path", 17), 0);

        /* Invalid URIs, should fail */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "not-a-uri", 9), 0);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "://no-scheme", 12), 0);
    }

    NAME_CONSTRAINTS_free(nc);
    X509_free(x509);

#endif /* OPENSSL_EXTRA && !NO_FILESYSTEM && !NO_CERTS && !NO_RSA &&
        * !IGNORE_NAME_CONSTRAINTS */
    return EXPECT_RESULT();
}

/*
 * Test IP address type in Name Constraints.
 * Verifies that GEN_IPADD type name constraints are properly extracted
 * and contain the raw IP bytes in OCTET_STRING format.
 * Format: [IP bytes][subnet mask bytes] (8 bytes for IPv4, 32 for IPv6)
 */
int test_wolfSSL_NAME_CONSTRAINTS_ipaddr(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_RSA) && !defined(IGNORE_NAME_CONSTRAINTS)
    XFILE f = XBADFILE;
    X509* x509 = NULL;
    NAME_CONSTRAINTS* nc = NULL;
    GENERAL_SUBTREE* subtree = NULL;
    GENERAL_NAME* gn = NULL;
    int numPermitted = 0;
    int critical = -1;

    /* Test IP address type constraint from cert-ext-ncip.pem
     * This cert has permitted IP: 192.168.1.0/255.255.255.0 */
    if ((f = XFOPEN("./certs/test/cert-ext-ncip.pem", "rb")) == XBADFILE) {
        return TEST_SKIPPED;
    }
    x509 = PEM_read_X509(f, NULL, NULL, NULL);
    XFCLOSE(f);
    f = XBADFILE;

    if (x509 == NULL) {
        /* Certificate may fail to load due to constraints, skip */
        return TEST_SKIPPED;
    }

    critical = -1;
    nc = (NAME_CONSTRAINTS*)X509_get_ext_d2i(x509, NID_name_constraints,
                                             &critical, NULL);
    ExpectNotNull(nc);

    /* Verify critical flag is set */
    ExpectIntEQ(critical, 1);

    if (EXPECT_SUCCESS()) {
        ExpectNotNull(nc->permittedSubtrees);
    }
    if (EXPECT_SUCCESS()) {
        numPermitted = sk_GENERAL_SUBTREE_num(nc->permittedSubtrees);
        ExpectIntEQ(numPermitted, 1);
        subtree = sk_GENERAL_SUBTREE_value(nc->permittedSubtrees, 0);
        ExpectNotNull(subtree);
    }
    if (EXPECT_SUCCESS()) {
        ExpectNotNull(subtree->base);
    }
    if (EXPECT_SUCCESS()) {
        gn = subtree->base;
        /* Verify GENERAL_NAME type is GEN_IPADD */
        ExpectIntEQ(gn->type, GEN_IPADD);
        /* Verify IP data is stored in d.ip as OCTET_STRING */
        ExpectNotNull(gn->d.ip);
    }
    if (EXPECT_SUCCESS()) {
        ExpectNotNull(gn->d.ip->data);
        /* IPv4 constraint: 4 bytes IP + 4 bytes mask = 8 */
        ExpectIntEQ(gn->d.ip->length, 8);
    }
    if (EXPECT_SUCCESS()) {
        /* Verify the IP address bytes (192.168.1.0) */
        ExpectIntEQ((unsigned char)gn->d.ip->data[0], 192);
        ExpectIntEQ((unsigned char)gn->d.ip->data[1], 168);
        ExpectIntEQ((unsigned char)gn->d.ip->data[2], 1);
        ExpectIntEQ((unsigned char)gn->d.ip->data[3], 0);
        /* Verify the subnet mask bytes (255.255.255.0) */
        ExpectIntEQ((unsigned char)gn->d.ip->data[4], 255);
        ExpectIntEQ((unsigned char)gn->d.ip->data[5], 255);
        ExpectIntEQ((unsigned char)gn->d.ip->data[6], 255);
        ExpectIntEQ((unsigned char)gn->d.ip->data[7], 0);
    }
    if (EXPECT_SUCCESS() && nc->excludedSubtrees != NULL) {
        /* Excluded subtrees should be empty */
        ExpectIntEQ(sk_GENERAL_SUBTREE_num(nc->excludedSubtrees), 0);
    }

    NAME_CONSTRAINTS_free(nc);
    X509_free(x509);

#endif /* OPENSSL_EXTRA && !NO_FILESYSTEM && !NO_CERTS && !NO_RSA &&
        * !IGNORE_NAME_CONSTRAINTS */
    return EXPECT_RESULT();
}

/*
 * Test wolfSSL_NAME_CONSTRAINTS_check_name() function, checking individual
 * names against name constraints.
 */
int test_wolfSSL_NAME_CONSTRAINTS_check_name(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_RSA) && !defined(IGNORE_NAME_CONSTRAINTS)
    XFILE f = XBADFILE;
    X509* x509 = NULL;
    NAME_CONSTRAINTS* nc = NULL;

    /* Test email constraint checking with cert-ext-nc.pem
     * This cert has permitted email for .wolfssl.com (subdomains only) */
    ExpectTrue((f = XFOPEN("./certs/test/cert-ext-nc.pem", "rb")) != XBADFILE);
    ExpectNotNull(x509 = PEM_read_X509(f, NULL, NULL, NULL));
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }

    nc = (NAME_CONSTRAINTS*)X509_get_ext_d2i(x509, NID_name_constraints,
                                             NULL, NULL);
    ExpectNotNull(nc);

    if (EXPECT_SUCCESS()) {
        /* Constraint is ".wolfssl.com" (leading dot). Per RFC 5280, this
         * matches emails where domain ends with  ".wolfssl.com" (subdomains
         * only), not the exact domain. */

        /* Subdomain emails, should match .wolfssl.com */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_EMAIL,
            "test@sub.wolfssl.com", 20), 1);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_EMAIL,
            "user@mail.wolfssl.com", 21), 1);
        /* Deeper subdomain, should also match */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_EMAIL,
            "admin@a.b.c.wolfssl.com", 23), 1);

        /* Exact domain, should not match .wolfssl.com per RFC */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_EMAIL,
            "user@wolfssl.com", 16), 0);

        /* Different domains, should not match */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_EMAIL,
            "user@other.com", 14), 0);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_EMAIL,
            "user@notwolfssl.com", 19), 0);
        /* Suffix that doesn't have dot boundary */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_EMAIL,
            "user@fakewolfssl.com", 20), 0);

        /* Test DNS names, no DNS constraint, so all should pass */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "www.example.com", 15), 1);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "any.domain.org", 14), 1);

        /* Test NULL/invalid arguments */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(NULL, GEN_EMAIL,
            "user@wolfssl.com", 16), 0);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_EMAIL,
            NULL, 16), 0);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_EMAIL,
            "user@wolfssl.com", 0), 0);
        /* Invalid email format (no @) */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_EMAIL,
            "invalid-email", 13), 0);
        /* @ at start */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_EMAIL,
            "@wolfssl.com", 12), 0);
        /* @ at end */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_EMAIL,
            "user@", 5), 0);
        /* An '@' outside a quoted local-part is not permitted */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_EMAIL,
            "x@evil.com@sub.wolfssl.com", 26), 0);
        /* A quoted local-part may hold an '@' */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_EMAIL,
            "\"x@y\"@sub.wolfssl.com", 21), 1);
    }

    NAME_CONSTRAINTS_free(nc);
    X509_free(x509);
    x509 = NULL;
    nc = NULL;

    /* Wildcard names against an excluded DNS subtree. Build the constraints
     * programmatically: excluded;DNS:foo.example.com */
    ExpectNotNull(nc = wolfSSL_NAME_CONSTRAINTS_new());
    if (EXPECT_SUCCESS()) {
        GENERAL_SUBTREE* subtree = NULL;

        ExpectNotNull(nc->excludedSubtrees = wolfSSL_sk_new_null());
        if (EXPECT_SUCCESS()) {
            nc->excludedSubtrees->type = STACK_TYPE_GENERAL_SUBTREE;
        }
        ExpectNotNull(subtree = wolfSSL_GENERAL_SUBTREE_new());
        if (EXPECT_SUCCESS()) {
            ExpectNotNull(subtree->base = wolfSSL_GENERAL_NAME_new());
        }
        if (EXPECT_SUCCESS()) {
            subtree->base->type = GEN_DNS;
            ExpectIntEQ(wolfSSL_ASN1_STRING_set(subtree->base->d.ia5,
                "foo.example.com", 15), WOLFSSL_SUCCESS);
        }
        if (EXPECT_SUCCESS()) {
            ExpectIntGT(wolfSSL_sk_push(nc->excludedSubtrees, subtree), 0);
        }
        if (EXPECT_FAIL()) {
            wolfSSL_GENERAL_SUBTREE_free(subtree);
        }
    }

    if (EXPECT_SUCCESS()) {
        /* Literal names inside the excluded subtree are rejected. */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "foo.example.com", 15), 0);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "a.foo.example.com", 17), 0);
        /* Names outside the subtree pass; there are no permitted subtrees. */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "bar.example.com", 15), 1);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "*.other.com", 11), 1);
        /* A wildcard's '*' can expand to "foo", so "*.example.com" covers
         * the excluded "foo.example.com" and must be rejected. */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "*.example.com", 13), 0);
    }

    if (EXPECT_SUCCESS()) {
        /* One trailing dot on the base is the absolute-FQDN marker:
         * excluded;DNS:foo.example.com. covers the same subtree, so the
         * bare name is still rejected. */
        GENERAL_SUBTREE* subtree = NULL;

        ExpectNotNull(subtree =
            wolfSSL_sk_GENERAL_SUBTREE_value(nc->excludedSubtrees, 0));
        if (EXPECT_SUCCESS()) {
            ExpectIntEQ(wolfSSL_ASN1_STRING_set(subtree->base->d.ia5,
                "foo.example.com.", 16), WOLFSSL_SUCCESS);
        }
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "foo.example.com", 15), 0);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "bar.example.com", 15), 1);
    }

    if (EXPECT_SUCCESS()) {
        /* An empty excluded dNSName covers every DNS name (RFC 5280
         * 4.2.1.10), as does a lone trailing dot unless OpenSSL
         * compatible. */
        GENERAL_SUBTREE* subtree = NULL;

        ExpectNotNull(subtree =
            wolfSSL_sk_GENERAL_SUBTREE_value(nc->excludedSubtrees, 0));
        if (EXPECT_SUCCESS()) {
            ExpectIntEQ(wolfSSL_ASN1_STRING_set(subtree->base->d.ia5,
                "", 0), WOLFSSL_SUCCESS);
        }
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "evil.com", 8), 0);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "*.evil.com", 10), 0);
        if (EXPECT_SUCCESS()) {
            ExpectIntEQ(wolfSSL_ASN1_STRING_set(subtree->base->d.ia5,
                ".", 1), WOLFSSL_SUCCESS);
        }
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "evil.com", 8), !NC_DNS_DOT_BASE_MATCH);
    }

    if (EXPECT_SUCCESS()) {
        /* Moved to the permitted side, an empty dNSName permits every DNS
         * name. */
        nc->permittedSubtrees = nc->excludedSubtrees;
        nc->excludedSubtrees = NULL;
        ExpectIntEQ(wolfSSL_ASN1_STRING_set(
            wolfSSL_sk_GENERAL_SUBTREE_value(nc->permittedSubtrees, 0)->
            base->d.ia5, "", 0), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "any.example.org", 15), 1);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "*.example.org", 13), 1);
    }

    if (EXPECT_SUCCESS()) {
        /* A percent-encoded host decodes to the permitted host:
         * permitted;URI:host.example.com */
        GENERAL_SUBTREE* subtree = NULL;

        ExpectNotNull(subtree =
            wolfSSL_sk_GENERAL_SUBTREE_value(nc->permittedSubtrees, 0));
        if (EXPECT_SUCCESS()) {
            subtree->base->type = GEN_URI;
            ExpectIntEQ(wolfSSL_ASN1_STRING_set(subtree->base->d.ia5,
                "host.example.com", 16), WOLFSSL_SUCCESS);
        }
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "https://h%6Fst.example.com/", 27), 1);

        /* A URI base that is not a valid reg-name host matches no valid host,
         * so permitted;URI:h%6Fst.example.com satisfies nothing. */
        if (EXPECT_SUCCESS()) {
            ExpectIntEQ(wolfSSL_ASN1_STRING_set(subtree->base->d.ia5,
                "h%6Fst.example.com", 18), WOLFSSL_SUCCESS);
        }
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "https://host.example.com/", 25), 0);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "https://h%6Fst.example.com/", 27), 0);

        /* RFC 5280 4.2.1.10: a URI without a DNS host is rejected under
         * any URI constraint, even one it is outside of:
         * excluded;URI:host.example.com */
        if (EXPECT_SUCCESS()) {
            nc->excludedSubtrees = nc->permittedSubtrees;
            nc->permittedSubtrees = NULL;
            ExpectIntEQ(wolfSSL_ASN1_STRING_set(subtree->base->d.ia5,
                "host.example.com", 16), WOLFSSL_SUCCESS);
        }
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "https://other.example.com/", 26), 1);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "https://12.31.2.3/", 18), 0);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "https://[2001:db8::1]/", 22), 0);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "https://h%5Fst.example.com/", 27), 1);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "urn:example:host.example.com", 28), 0);
        /* A percent-encoded host decodes to the excluded host. */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "https://h%6Fst.example.com/", 27), 0);

        /* The base is not decoded, so excluded;URI:h%6Fst.example.com excludes
         * nothing. A URI without a DNS host is still rejected. */
        if (EXPECT_SUCCESS()) {
            ExpectIntEQ(wolfSSL_ASN1_STRING_set(subtree->base->d.ia5,
                "h%6Fst.example.com", 18), WOLFSSL_SUCCESS);
        }
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "https://host.example.com/", 25), 1);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "https://h%6Fst.example.com/", 27), 1);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_URI,
            "https://12.31.2.3/", 18), 0);
    }

    NAME_CONSTRAINTS_free(nc);
    nc = NULL;

    /* Test IP address constraint checking with cert-ext-ncip.pem
     * This cert has permitted IP 192.168.1.0/255.255.255.0 */
    if ((f = XFOPEN("./certs/test/cert-ext-ncip.pem", "rb")) == XBADFILE) {
        return TEST_SKIPPED;
    }
    x509 = PEM_read_X509(f, NULL, NULL, NULL);
    XFCLOSE(f);
    f = XBADFILE;

    if (x509 == NULL) {
        return TEST_SKIPPED;
    }

    nc = (NAME_CONSTRAINTS*)X509_get_ext_d2i(x509, NID_name_constraints,
                                             NULL, NULL);
    ExpectNotNull(nc);

    if (EXPECT_SUCCESS()) {
        /* Test permitted IPs, within 192.168.1.0/24 subnet */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_IPADD,
            "192.168.1.1", 11), 1);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_IPADD,
            "192.168.1.50", 12), 1);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_IPADD,
            "192.168.1.254", 13), 1);

        /* Test non-permitted IPs, outside 192.168.1.0/24 subnet */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_IPADD,
            "192.168.2.1", 11), 0);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_IPADD,
            "10.0.0.1", 8), 0);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_IPADD,
            "8.8.8.8", 7), 0);

        /* Test invalid IP format */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_IPADD,
            "invalid", 7), 0);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_IPADD,
            "256.1.1.1", 9), 0);
    }

    NAME_CONSTRAINTS_free(nc);
    X509_free(x509);

#endif /* OPENSSL_EXTRA && !NO_FILESYSTEM && !NO_CERTS && !NO_RSA &&
        * !IGNORE_NAME_CONSTRAINTS */
    return EXPECT_RESULT();
}

int test_wolfSSL_NAME_CONSTRAINTS_manual_paths(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(IGNORE_NAME_CONSTRAINTS)
    NAME_CONSTRAINTS* nc = NULL;
    GENERAL_SUBTREE* subtree = NULL;
    GENERAL_NAME* gn = NULL;
    const char dnsName[] = ".wolfssl.com";

    ExpectNotNull(nc = NAME_CONSTRAINTS_new());
    if (EXPECT_SUCCESS()) {
        ExpectNotNull(nc->permittedSubtrees = wolfSSL_sk_new_null());
    }
    if (EXPECT_SUCCESS()) {
        nc->permittedSubtrees->type = STACK_TYPE_GENERAL_SUBTREE;
        ExpectNotNull(subtree = GENERAL_SUBTREE_new());
    }
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(wolfSSL_sk_push(nc->permittedSubtrees, subtree), 1);
        subtree = NULL;
    }

    /* base == NULL should be skipped, leaving the name permitted. */
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "www.example.com", 15), 1);
    }

    if (EXPECT_SUCCESS()) {
        ExpectNotNull(subtree = sk_GENERAL_SUBTREE_value(nc->permittedSubtrees,
            0));
        ExpectNotNull(gn = GENERAL_NAME_new());
    }
    if (EXPECT_SUCCESS()) {
        subtree->base = gn;
        gn = NULL;
        subtree->base->type = GEN_EMAIL;
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "www.example.com", 15), 1);
    }

    /* Same-type permitted constraint with no match should now reject. */
    if (EXPECT_SUCCESS()) {
        subtree->base->type = GEN_DNS;
        ExpectIntEQ(ASN1_STRING_set(subtree->base->d.dNSName, dnsName,
            (int)XSTRLEN(dnsName)), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "www.example.com", 15), 0);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "www.sub.wolfssl.com", 19), 1);
    }

    NAME_CONSTRAINTS_free(nc);
#endif /* OPENSSL_EXTRA && !IGNORE_NAME_CONSTRAINTS */
    return EXPECT_RESULT();
}

/*
 * Test DNS type name constraint checking with leading dot (subdomain matching).
 * Uses cert-ext-nc-combined.pem which has permitted;DNS:.wolfssl.com
 */
int test_wolfSSL_NAME_CONSTRAINTS_dns(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_RSA) && !defined(IGNORE_NAME_CONSTRAINTS)
    XFILE f = XBADFILE;
    X509* x509 = NULL;
    NAME_CONSTRAINTS* nc = NULL;

    /* Test DNS constraint checking with cert-ext-nc-combined.pem
     * This cert has permitted DNS for .wolfssl.com (subdomains only) */
    f = XFOPEN("./certs/test/cert-ext-nc-combined.pem", "rb");
    if (f == XBADFILE) {
        return TEST_SKIPPED;
    }
    x509 = PEM_read_X509(f, NULL, NULL, NULL);
    XFCLOSE(f);
    f = XBADFILE;

    if (x509 == NULL) {
        return TEST_SKIPPED;
    }

    nc = (NAME_CONSTRAINTS*)X509_get_ext_d2i(x509, NID_name_constraints,
                                             NULL, NULL);
    ExpectNotNull(nc);

    if (EXPECT_SUCCESS()) {
        /* Constraint is ".wolfssl.com" (leading dot). Per RFC 5280, this
         * matches DNS names that end with ".wolfssl.com" (subdomains only). */

        /* Subdomain DNS names, should match */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "www.wolfssl.com", 15), 1);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "mail.wolfssl.com", 16), 1);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "a.b.c.wolfssl.com", 17), 1);

        /* Exact domain, should not match .wolfssl.com per RFC */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "wolfssl.com", 11), 0);

        /* Different domains, should not match */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "www.example.com", 15), 0);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "fakewolfssl.com", 15), 0);
    }

    NAME_CONSTRAINTS_free(nc);
    X509_free(x509);

#endif /* OPENSSL_EXTRA && !NO_FILESYSTEM && !NO_CERTS && !NO_RSA &&
        * !IGNORE_NAME_CONSTRAINTS */
    return EXPECT_RESULT();
}

/*
 * Test excluded name constraints.
 * Uses cert-ext-ncmulti.pem which has:
 *   permitted;DNS:.example.com, permitted;email:.example.com
 *   excluded;DNS:.blocked.example.com, excluded;email:.blocked.example.com
 */
int test_wolfSSL_NAME_CONSTRAINTS_excluded(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(NO_RSA) && !defined(IGNORE_NAME_CONSTRAINTS)
    XFILE f = XBADFILE;
    X509* x509 = NULL;
    NAME_CONSTRAINTS* nc = NULL;

    /* Test excluded constraint checking with cert-ext-ncmulti.pem
     * This cert permits .example.com but excludes .blocked.example.com */
    if ((f = XFOPEN("./certs/test/cert-ext-ncmulti.pem", "rb")) == XBADFILE) {
        return TEST_SKIPPED;
    }
    x509 = PEM_read_X509(f, NULL, NULL, NULL);
    XFCLOSE(f);
    f = XBADFILE;

    if (x509 == NULL) {
        return TEST_SKIPPED;
    }

    nc = (NAME_CONSTRAINTS*)X509_get_ext_d2i(x509, NID_name_constraints,
                                             NULL, NULL);
    ExpectNotNull(nc);

    if (EXPECT_SUCCESS()) {
        /* Verify both permitted and excluded subtrees are populated */
        ExpectNotNull(nc->permittedSubtrees);
        ExpectNotNull(nc->excludedSubtrees);
        ExpectIntGT(sk_GENERAL_SUBTREE_num(nc->excludedSubtrees), 0);
    }

    if (EXPECT_SUCCESS()) {
        /* Permitted .example.com subdomains should be allowed */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "www.example.com", 15), 1);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "mail.example.com", 16), 1);

        /* Excluded .blocked.example.com, subdomains should be blocked */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "www.blocked.example.com", 23), 0);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "sub.blocked.example.com", 23), 0);

        /* blocked.example.com is permitted because
         * .blocked.example.com (with leading dot) only matches subdomains
         * per RFC 5280, and it still matches the permitted .example.com
         * constraint */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "blocked.example.com", 19), 1);

        /* Domains outside permitted .example.com should not be allowed */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_DNS,
            "www.wolfssl.com", 15), 0);

        /* Permitted email .example.com subdomains should be allowed */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_EMAIL,
            "user@www.example.com", 20), 1);

        /* Excluded email .blocked.example.com, should be blocked */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_EMAIL,
            "user@www.blocked.example.com", 28), 0);

        /* A leading '.' in the local-part does not hide the host-part */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_EMAIL,
            ".x@www.example.com", 18), 1);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_EMAIL,
            ".x@www.blocked.example.com", 26), 0);

        /* A malformed mailbox is not shown to be outside the excluded
         * subtree */
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_EMAIL,
            "x@www.blocked.example.com@", 26), 0);
        ExpectIntEQ(wolfSSL_NAME_CONSTRAINTS_check_name(nc, GEN_EMAIL,
            "x@.www.blocked.example.com", 26), 0);
    }

    NAME_CONSTRAINTS_free(nc);
    X509_free(x509);

#endif /* OPENSSL_EXTRA && !NO_FILESYSTEM && !NO_CERTS && !NO_RSA &&
        * !IGNORE_NAME_CONSTRAINTS */
    return EXPECT_RESULT();
}

int test_wolfSSL_X509_set_ext_oid_collision(void)
{
    EXPECT_DECLS;
/* The fixture's OID collides under wc_oid_sum() only. With WOLFSSL_OLD_OID_SUM
 * it maps elsewhere, no canonical OID is cached, and there is nothing to
 * shrink. */
#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    defined(HAVE_ECC) && !defined(WOLFSSL_OLD_OID_SUM)
    /* The fixture's extension OID, tag and length included. */
    static const unsigned char certOid[] = {
        0x06, 0x04, 0xE8, 0x85, 0xB6, 0x49
    };
    X509* x509 = NULL;
    int count = 0;
    int i;

    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(
        "./certs/test/cert-ext-oid-collide.der", WOLFSSL_FILETYPE_ASN1));
    ExpectIntEQ((count = X509_get_ext_count(x509)), 1);

    for (i = 0; i < count; i++) {
        X509_EXTENSION* ext = NULL;
        ASN1_OBJECT* obj = NULL;
        ASN1_OBJECT* canonical = NULL;

        ExpectNotNull(ext = X509_get_ext(x509, i));
        ExpectNotNull(obj = X509_EXTENSION_get_object(ext));

        /* Must be the certificate's OID, byte for byte. */
        ExpectIntEQ((int)obj->objSz, (int)sizeof(certOid));
        ExpectBufEQ(obj->obj, certOid, sizeof(certOid));

        /* Premise: the mapped NID's canonical OID is still longer, so the
         * shrink is exercised. If this fails, regenerate the fixture with
         * certs/test/gen-oid-collide-cert.sh. */
        ExpectNotNull(canonical = wolfSSL_OBJ_nid2obj(obj->nid));
        ExpectIntGT((int)canonical->objSz, (int)obj->objSz);
        ASN1_OBJECT_free(canonical);
    }

    X509_free(x509);
#endif /* OPENSSL_EXTRA && !NO_FILESYSTEM && !NO_CERTS && HAVE_ECC &&
        * !WOLFSSL_OLD_OID_SUM */
    return EXPECT_RESULT();
}

/* An otherName UTF8String of 128 bytes or more needs a long-form length. */
int test_wolfSSL_X509_add_ext_othername_long(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSL_CERT_EXT) && defined(WOLFSSL_ALT_NAMES) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA) && \
    !defined(NO_SHA256) && defined(WOLFSSL_PEM_TO_DER) && \
    !defined(WOLFSSL_RSA_PUBLIC_ONLY) && !defined(WOLFSSL_RSA_VERIFY_ONLY) && \
    !defined(WC_NO_RNG) && !defined(NO_PWDBASED) && \
    (!defined(WC_CTC_MAX_ALT_SIZE) || (WC_CTC_MAX_ALT_SIZE >= 1024))
    /* UPN type-id 1.3.6.1.4.1.311.20.2.3 */
    static const byte upnOid[] = {
        0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x14, 0x02, 0x03
    };
    static const byte valueHdr[] = { 0xA0, 0x81, 0xCB, 0x0C, 0x81, 0xC8 };
    char upn[201];
    X509* x509 = NULL;
    GENERAL_NAME* gn = NULL;
    GENERAL_NAMES* gns = NULL;
    ASN1_OBJECT* oid = NULL;
    ASN1_UTF8STRING* str = NULL;
    ASN1_TYPE* value = NULL;
    X509_EXTENSION* ext = NULL;
    EVP_PKEY* priv = NULL;
    const byte* der = NULL;
    const unsigned char* pt;
    byte* key = NULL;
    size_t keySz = 0;
    int derSz = 0;
    char* big = NULL;
    int i;
    int found = 0;

    XMEMSET(upn, 'u', sizeof(upn) - 1);
    upn[sizeof(upn) - 1] = '\0';

    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(
        "./certs/server-cert.pem", WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(gn = GENERAL_NAME_new());
    ExpectNotNull(oid = OBJ_txt2obj("1.3.6.1.4.1.311.20.2.3", 1));
    ExpectNotNull(str = ASN1_UTF8STRING_new());
    ExpectIntEQ(ASN1_STRING_set(str, upn, -1), 1);
    ExpectNotNull(value = ASN1_TYPE_new());
    if (value != NULL) {
        ASN1_TYPE_set(value, V_ASN1_UTF8STRING, str);
        str = NULL;
    }
    ExpectIntEQ(GENERAL_NAME_set0_othername(gn, oid, value), 1);
    if (EXPECT_SUCCESS()) {
        value = NULL;
    }
    ExpectNotNull(gns = sk_GENERAL_NAME_new(NULL));
    ExpectIntEQ(sk_GENERAL_NAME_push(gns, gn), 1);
    if (EXPECT_SUCCESS()) {
        gn = NULL;
    }
    ExpectNotNull(ext = X509V3_EXT_i2d(NID_subject_alt_name, 0, gns));
    ExpectIntEQ(X509_add_ext(x509, ext, -1), 1);

    ExpectIntEQ(load_file("./certs/server-key.der", &key, &keySz), 0);
    pt = key;
    ExpectNotNull(priv = d2i_PrivateKey(EVP_PKEY_RSA, NULL, &pt,
        (long)keySz));
    ExpectIntGT(X509_sign(x509, priv, EVP_sha256()), 0);
    ExpectNotNull(der = wolfSSL_X509_get_der(x509, &derSz));

    for (i = 0; (der != NULL) && (i + (int)(sizeof(upnOid) +
            sizeof(valueHdr) + sizeof(upn) - 1) <= derSz); i++) {
        if (XMEMCMP(der + i, upnOid, sizeof(upnOid)) == 0) {
            ExpectBufEQ(der + i + sizeof(upnOid), valueHdr, sizeof(valueHdr));
            ExpectBufEQ(der + i + sizeof(upnOid) + sizeof(valueHdr), upn,
                sizeof(upn) - 1);
            found = 1;
            break;
        }
    }
    ExpectIntEQ(found, 1);

    /* SANs that do not fit in CTC_MAX_ALT_SIZE make signing fail. */
    X509_EXTENSION_free(ext);
    ext = NULL;
    sk_GENERAL_NAME_pop_free(gns, GENERAL_NAME_free);
    gns = NULL;
    ExpectNotNull(big = (char*)XMALLOC(CTC_MAX_ALT_SIZE + 1, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (big != NULL) {
        XMEMSET(big, 'b', CTC_MAX_ALT_SIZE);
        big[CTC_MAX_ALT_SIZE] = '\0';
    }
    ExpectNotNull(gn = GENERAL_NAME_new());
    ExpectNotNull(str = ASN1_UTF8STRING_new());
    ExpectIntEQ(ASN1_STRING_set(str, big, -1), 1);
    ExpectNotNull(value = ASN1_TYPE_new());
    if (value != NULL) {
        ASN1_TYPE_set(value, V_ASN1_UTF8STRING, str);
        str = NULL;
    }
    ExpectIntEQ(GENERAL_NAME_set0_othername(gn, oid, value), 1);
    if (EXPECT_SUCCESS()) {
        value = NULL;
    }
    ExpectNotNull(gns = sk_GENERAL_NAME_new(NULL));
    ExpectIntEQ(sk_GENERAL_NAME_push(gns, gn), 1);
    if (EXPECT_SUCCESS()) {
        gn = NULL;
    }
    ExpectNotNull(ext = X509V3_EXT_i2d(NID_subject_alt_name, 0, gns));
    ExpectIntEQ(X509_add_ext(x509, ext, -1), 1);
    ExpectIntLE(X509_sign(x509, priv, EVP_sha256()), 0);

    XFREE(big, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    X509_EXTENSION_free(ext);
    sk_GENERAL_NAME_pop_free(gns, GENERAL_NAME_free);
    GENERAL_NAME_free(gn);
    ASN1_OBJECT_free(oid);
    ASN1_TYPE_free(value);
    ASN1_UTF8STRING_free(str);
    EVP_PKEY_free(priv);
    XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    X509_free(x509);
#endif
    return EXPECT_RESULT();
}

/* otherName values other than UTF8String keep their own encoding. */
int test_wolfSSL_X509_add_ext_othername_types(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_CERT_GEN) && \
    defined(WOLFSSL_CERT_EXT) && defined(WOLFSSL_ALT_NAMES) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA) && \
    !defined(NO_SHA256) && defined(WOLFSSL_PEM_TO_DER) && \
    !defined(WOLFSSL_RSA_PUBLIC_ONLY) && !defined(WOLFSSL_RSA_VERIFY_ONLY) && \
    !defined(WC_NO_RNG) && !defined(NO_PWDBASED) && \
    (!defined(WC_CTC_MAX_ALT_SIZE) || (WC_CTC_MAX_ALT_SIZE >= 1024))
    /* HardwareModuleName { 1.3.6.1.4.1.99999.1, "SN-0001" }, as decoded. */
    static const byte hmn[] = {
        0x30, 0x14, 0x06, 0x09, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x86, 0x8D,
        0x1F, 0x01, 0x04, 0x07, 'S', 'N', '-', '0', '0', '0', '1'
    };
    static const byte hmnEnc[] = {
        0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x08, 0x04, 0xA0, 0x16
    };
    /* SRVName (RFC 4985) IA5String "_sip.example.com" */
    static const char srv[] = "_sip.example.com";
    static const byte srvEnc[] = {
        0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x08, 0x07, 0xA0, 0x12,
        0x16, 0x10
    };
    /* OCTET STRING value under a private type-id 1.2.3.4 */
    static const byte oct[] = { 0x00, 0x01, 0xFE, 0xFF };
    static const byte octEnc[] = {
        0x06, 0x03, 0x2A, 0x03, 0x04, 0xA0, 0x06, 0x04, 0x04
    };
    /* [32] "A", a high tag number, under a private type-id 1.2.3.5 */
    static const byte ctx32[] = { 0x9F, 0x20, 0x01, 'A' };
    static const byte ctx32Enc[] = { 0x06, 0x03, 0x2A, 0x03, 0x05, 0xA0, 0x04 };
    static const byte twoElems[] = { 0x30, 0x00, 0x05, 0x00 };
    static const byte eoc[] = { 0x00, 0x00 };
    static const byte highTag[] = { 0x1F, 0x81 };
    static const byte indef[] = { 0x30, 0x80 };
    /* SEQUENCE holding an OCTET STRING that is missing its content */
    static const byte badInner[] = { 0x30, 0x02, 0x04, 0x01 };
    byte deep[40];
    const byte* badVals[6];
    int badSzs[6];
    const char* oids[4] = { "1.3.6.1.5.5.7.8.4", "1.3.6.1.5.5.7.8.7",
        "1.2.3.4", "1.2.3.5" };
    const byte* vals[4];
    int valSzs[4];
    int types[4] = { V_ASN1_SEQUENCE, V_ASN1_IA5STRING, V_ASN1_OCTET_STRING,
        V_ASN1_SEQUENCE };
    const byte* encs[4];
    int encSzs[4];
    X509* x509 = NULL;
    GENERAL_NAME* gn = NULL;
    GENERAL_NAME* dns = NULL;
    GENERAL_NAMES* gns = NULL;
    ASN1_STRING* dnsStr = NULL;
    DNS_entry* entry;
    int altCnt = 0;
    int cnt;
    ASN1_OBJECT* oid = NULL;
    ASN1_STRING* str = NULL;
    ASN1_TYPE* value = NULL;
    X509_EXTENSION* ext = NULL;
    EVP_PKEY* priv = NULL;
    const byte* der = NULL;
    const unsigned char* pt;
    byte* key = NULL;
    size_t keySz = 0;
    int derSz = 0;
    int i;
    int k;
    int found;

    vals[0] = hmn;
    valSzs[0] = (int)sizeof(hmn);
    vals[1] = (const byte*)srv;
    valSzs[1] = (int)sizeof(srv) - 1;
    encs[0] = hmnEnc;
    encSzs[0] = (int)sizeof(hmnEnc);
    encs[1] = srvEnc;
    encSzs[1] = (int)sizeof(srvEnc);
    vals[2] = oct;
    valSzs[2] = (int)sizeof(oct);
    badVals[0] = twoElems;
    badSzs[0] = (int)sizeof(twoElems);
    badVals[1] = eoc;
    badSzs[1] = (int)sizeof(eoc);
    badVals[2] = highTag;
    badSzs[2] = (int)sizeof(highTag);
    badVals[3] = indef;
    badSzs[3] = (int)sizeof(indef);
    badVals[4] = badInner;
    badSzs[4] = (int)sizeof(badInner);
    /* 20 nested SEQUENCEs, deeper than SetOthername() walks */
    for (i = 0; i < (int)sizeof(deep) / 2; i++) {
        deep[2 * i] = 0x30;
        deep[2 * i + 1] = (byte)(sizeof(deep) - 2 - 2 * i);
    }
    badVals[5] = deep;
    badSzs[5] = (int)sizeof(deep);
    encs[2] = octEnc;
    encSzs[2] = (int)sizeof(octEnc);
    vals[3] = ctx32;
    valSzs[3] = (int)sizeof(ctx32);
    encs[3] = ctx32Enc;
    encSzs[3] = (int)sizeof(ctx32Enc);

    ExpectNotNull(x509 = wolfSSL_X509_load_certificate_file(
        "./certs/server-cert.pem", WOLFSSL_FILETYPE_PEM));
    ExpectNotNull(gns = sk_GENERAL_NAME_new(NULL));
    for (k = 0; k < 4; k++) {
        ExpectNotNull(gn = GENERAL_NAME_new());
        ExpectNotNull(oid = OBJ_txt2obj(oids[k], 1));
        ExpectNotNull(str = ASN1_STRING_type_new(types[k]));
        ExpectIntEQ(ASN1_STRING_set(str, vals[k], valSzs[k]), 1);
        ExpectNotNull(value = ASN1_TYPE_new());
        if (value != NULL) {
            ASN1_TYPE_set(value, types[k], str);
            str = NULL;
        }
        ExpectIntEQ(GENERAL_NAME_set0_othername(gn, oid, value), 1);
        if (EXPECT_SUCCESS()) {
            value = NULL;
        }
        ASN1_OBJECT_free(oid);
        oid = NULL;
        ExpectIntEQ(sk_GENERAL_NAME_push(gns, gn), k + 1);
        if (EXPECT_SUCCESS()) {
            gn = NULL;
        }
        ASN1_STRING_free(str);
        str = NULL;
        ASN1_TYPE_free(value);
        value = NULL;
    }
    ExpectNotNull(ext = X509V3_EXT_i2d(NID_subject_alt_name, 0, gns));
    ExpectIntEQ(X509_add_ext(x509, ext, -1), 1);

    ExpectIntEQ(load_file("./certs/server-key.der", &key, &keySz), 0);
    pt = key;
    ExpectNotNull(priv = d2i_PrivateKey(EVP_PKEY_RSA, NULL, &pt,
        (long)keySz));
    ExpectIntGT(X509_sign(x509, priv, EVP_sha256()), 0);
    ExpectNotNull(der = wolfSSL_X509_get_der(x509, &derSz));

    for (k = 0; k < 4; k++) {
        found = 0;
        for (i = 0; (der != NULL) && (i + encSzs[k] + valSzs[k] <= derSz);
                i++) {
            if (XMEMCMP(der + i, encs[k], (size_t)encSzs[k]) == 0) {
                ExpectBufEQ(der + i + encSzs[k], vals[k], valSzs[k]);
                found = 1;
                break;
            }
        }
        ExpectIntEQ(found, 1);
    }

    /* A SEQUENCE value must hold exactly one definite-length element, and a
     * DNS name before the bad entry is not added either. */
    for (entry = (x509 != NULL) ? x509->altNames : NULL; entry != NULL;
            entry = entry->next) {
        altCnt++;
    }
    ExpectNotNull(oid = OBJ_txt2obj(oids[0], 1));
    for (k = 0; k < 6; k++) {
        X509_EXTENSION_free(ext);
        ext = NULL;
        sk_GENERAL_NAME_pop_free(gns, GENERAL_NAME_free);
        gns = NULL;
        ExpectNotNull(gns = sk_GENERAL_NAME_new(NULL));
        ExpectNotNull(dns = GENERAL_NAME_new());
        ExpectNotNull(dnsStr = ASN1_STRING_type_new(V_ASN1_IA5STRING));
        ExpectIntEQ(ASN1_STRING_set(dnsStr, "dropped.example.com", -1), 1);
        if ((dns != NULL) && (dnsStr != NULL)) {
            GENERAL_NAME_set0_value(dns, GEN_DNS, dnsStr);
            dnsStr = NULL;
        }
        ExpectIntEQ(sk_GENERAL_NAME_push(gns, dns), 1);
        if (EXPECT_SUCCESS()) {
            dns = NULL;
        }
        ExpectNotNull(gn = GENERAL_NAME_new());
        ExpectNotNull(str = ASN1_STRING_type_new(V_ASN1_SEQUENCE));
        ExpectIntEQ(ASN1_STRING_set(str, badVals[k], badSzs[k]), 1);
        ExpectNotNull(value = ASN1_TYPE_new());
        if (value != NULL) {
            ASN1_TYPE_set(value, V_ASN1_SEQUENCE, str);
            str = NULL;
        }
        ExpectIntEQ(GENERAL_NAME_set0_othername(gn, oid, value), 1);
        if (EXPECT_SUCCESS()) {
            value = NULL;
        }
        ExpectIntEQ(sk_GENERAL_NAME_push(gns, gn), 2);
        if (EXPECT_SUCCESS()) {
            gn = NULL;
        }
        ExpectNotNull(ext = X509V3_EXT_i2d(NID_subject_alt_name, 0, gns));
        ExpectIntEQ(X509_add_ext(x509, ext, -1), 0);
        cnt = 0;
        for (entry = (x509 != NULL) ? x509->altNames : NULL; entry != NULL;
                entry = entry->next) {
            cnt++;
        }
        ExpectIntEQ(cnt, altCnt);
        ASN1_STRING_free(str);
        str = NULL;
        ASN1_TYPE_free(value);
        value = NULL;
    }

    /* A NULL value is not a supported otherName type. */
    X509_EXTENSION_free(ext);
    ext = NULL;
    sk_GENERAL_NAME_pop_free(gns, GENERAL_NAME_free);
    gns = NULL;
    ExpectNotNull(gns = sk_GENERAL_NAME_new(NULL));
    ExpectNotNull(gn = GENERAL_NAME_new());
    ExpectNotNull(value = ASN1_TYPE_new());
    if (value != NULL) {
        ASN1_TYPE_set(value, V_ASN1_NULL, NULL);
    }
    ExpectIntEQ(GENERAL_NAME_set0_othername(gn, oid, value), 1);
    if (EXPECT_SUCCESS()) {
        value = NULL;
    }
    ExpectIntEQ(sk_GENERAL_NAME_push(gns, gn), 1);
    if (EXPECT_SUCCESS()) {
        gn = NULL;
    }
    ExpectNull(ext = X509V3_EXT_i2d(NID_subject_alt_name, 0, gns));

    X509_EXTENSION_free(ext);
    sk_GENERAL_NAME_pop_free(gns, GENERAL_NAME_free);
    GENERAL_NAME_free(gn);
    GENERAL_NAME_free(dns);
    ASN1_STRING_free(dnsStr);
    ASN1_OBJECT_free(oid);
    ASN1_TYPE_free(value);
    ASN1_STRING_free(str);
    EVP_PKEY_free(priv);
    XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    X509_free(x509);
#endif
    return EXPECT_RESULT();
}
