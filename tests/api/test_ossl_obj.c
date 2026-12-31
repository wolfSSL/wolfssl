/* test_ossl_obj.c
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

#include <wolfssl/openssl/objects.h>
#include <wolfssl/openssl/evp.h>
#include <wolfssl/openssl/pkcs12.h>
#include <wolfssl/openssl/x509v3.h>
#include <tests/api/api.h>
#include <tests/api/test_ossl_obj.h>

#if defined(OPENSSL_EXTRA)
static void obj_name_t(const OBJ_NAME* nm, void* arg)
{
    (void)arg;
    (void)nm;

    AssertIntGT(nm->type, OBJ_NAME_TYPE_UNDEF);

#if !defined(NO_FILESYSTEM) && defined(DEBUG_WOLFSSL_VERBOSE)
    /* print to stderr */
    AssertNotNull(arg);

    BIO *bio = BIO_new(BIO_s_file());
    BIO_set_fp(bio, arg, BIO_NOCLOSE);
    BIO_printf(bio, "%s\n", nm);
    BIO_free(bio);
#endif
}

#endif
int test_OBJ_NAME_do_all(void)
{
    int res = TEST_SKIPPED;
#if defined(OPENSSL_EXTRA)

    OBJ_NAME_do_all(OBJ_NAME_TYPE_MD_METH, NULL, NULL);

    OBJ_NAME_do_all(OBJ_NAME_TYPE_CIPHER_METH, NULL, stderr);

    OBJ_NAME_do_all(OBJ_NAME_TYPE_MD_METH, obj_name_t, stderr);
    OBJ_NAME_do_all(OBJ_NAME_TYPE_PKEY_METH, obj_name_t, stderr);
    OBJ_NAME_do_all(OBJ_NAME_TYPE_COMP_METH, obj_name_t, stderr);
    OBJ_NAME_do_all(OBJ_NAME_TYPE_NUM, obj_name_t, stderr);
    OBJ_NAME_do_all(OBJ_NAME_TYPE_UNDEF, obj_name_t, stderr);
    OBJ_NAME_do_all(OBJ_NAME_TYPE_CIPHER_METH, obj_name_t, stderr);
    OBJ_NAME_do_all(-1, obj_name_t, stderr);

    res = TEST_SUCCESS;
#endif

    return res;
}

int test_wolfSSL_OBJ(void)
{
/* Password "wolfSSL test" is only 12 (96-bit) too short for testing in FIPS
 * mode
 */
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_SHA256) && !defined(NO_ASN) && \
    !defined(HAVE_FIPS) && !defined(NO_SHA) && defined(WOLFSSL_CERT_EXT) && \
    defined(WOLFSSL_CERT_GEN) && !defined(NO_BIO) && \
    !defined(NO_FILESYSTEM) && !defined(NO_STDIO_FILESYSTEM)
    ASN1_OBJECT *obj = NULL;
    ASN1_OBJECT *obj2 = NULL;
    char buf[50];

    XFILE fp = XBADFILE;
    X509 *x509 = NULL;
    X509_NAME *x509Name = NULL;
    X509_NAME_ENTRY *x509NameEntry = NULL;
    ASN1_OBJECT *asn1Name = NULL;
    int numNames = 0;
    BIO *bio = NULL;
    int nid;
    int i, j;
    const char *f[] = {
    #ifndef NO_RSA
        "./certs/ca-cert.der",
    #endif
    #ifdef HAVE_ECC
        "./certs/ca-ecc-cert.der",
        "./certs/ca-ecc384-cert.der",
    #endif
        NULL};
    ASN1_OBJECT *field_name_obj = NULL;
    int lastpos = -1;
    int tmp = -1;
    ASN1_STRING *asn1 = NULL;
    unsigned char *buf_dyn = NULL;

    ExpectIntEQ(OBJ_obj2txt(buf, (int)sizeof(buf), obj, 1),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectNotNull(obj = OBJ_nid2obj(NID_any_policy));
    ExpectIntEQ(OBJ_obj2nid(obj), NID_any_policy);
    ExpectIntEQ(OBJ_obj2txt(buf, (int)sizeof(buf), obj, 1), 11);
    ExpectIntGT(OBJ_obj2txt(buf, (int)sizeof(buf), obj, 0), 0);
    ASN1_OBJECT_free(obj);
    obj = NULL;

    ExpectNotNull(obj = OBJ_nid2obj(NID_sha256));
    ExpectIntEQ(OBJ_obj2nid(obj), NID_sha256);
    ExpectIntEQ(OBJ_obj2txt(buf, (int)sizeof(buf), obj, 1), 22);
#ifdef WOLFSSL_CERT_EXT
    ExpectIntEQ(OBJ_txt2nid(buf), NID_sha256);
#endif
    ExpectIntGT(OBJ_obj2txt(buf, (int)sizeof(buf), obj, 0), 0);
    ExpectNotNull(obj2 = OBJ_dup(obj));
    ExpectIntEQ(OBJ_cmp(obj, obj2), 0);
    ASN1_OBJECT_free(obj);
    obj = NULL;
    ASN1_OBJECT_free(obj2);
    obj2 = NULL;

    for (i = 0; f[i] != NULL; i++)
    {
        ExpectTrue((fp = XFOPEN(f[i], "rb")) != XBADFILE);
        ExpectNotNull(x509 = d2i_X509_fp(fp, NULL));
        if (fp != XBADFILE) {
            XFCLOSE(fp);
            fp = XBADFILE;
        }
        ExpectNotNull(x509Name = X509_get_issuer_name(x509));
        ExpectIntNE((numNames = X509_NAME_entry_count(x509Name)), 0);

        /* Get the Common Name by using OBJ_txt2obj */
        ExpectNotNull(field_name_obj = OBJ_txt2obj("CN", 0));
        ExpectIntEQ(X509_NAME_get_index_by_OBJ(NULL, NULL, 99),
            WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(X509_NAME_get_index_by_OBJ(x509Name, NULL, 99),
            WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(X509_NAME_get_index_by_OBJ(NULL, field_name_obj, 99),
            WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(X509_NAME_get_index_by_OBJ(x509Name, field_name_obj, 99),
            WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(X509_NAME_get_index_by_OBJ(x509Name, NULL, 0),
            WOLFSSL_FATAL_ERROR);
        do
        {
            lastpos = tmp;
            tmp = X509_NAME_get_index_by_OBJ(x509Name, field_name_obj, lastpos);
        } while (tmp > -1);
        ExpectIntNE(lastpos, -1);
        ASN1_OBJECT_free(field_name_obj);
        field_name_obj = NULL;
        ExpectNotNull(x509NameEntry = X509_NAME_get_entry(x509Name, lastpos));
        ExpectNotNull(asn1 = X509_NAME_ENTRY_get_data(x509NameEntry));
        ExpectIntGE(ASN1_STRING_to_UTF8(&buf_dyn, asn1), 0);
        /*
         * All Common Names should be www.wolfssl.com
         * This makes testing easier as we can test for the expected value.
         */
        ExpectStrEQ((char*)buf_dyn, "www.wolfssl.com");
        OPENSSL_free(buf_dyn);
        buf_dyn = NULL;
        bio = BIO_new(BIO_s_mem());
        ExpectTrue(bio != NULL);
        for (j = 0; j < numNames; j++)
        {
            ExpectNotNull(x509NameEntry = X509_NAME_get_entry(x509Name, j));
            ExpectNotNull(asn1Name = X509_NAME_ENTRY_get_object(x509NameEntry));
            ExpectTrue((nid = OBJ_obj2nid(asn1Name)) > 0);
        }
        BIO_free(bio);
        bio = NULL;
        X509_free(x509);
        x509 = NULL;

    }

#ifdef HAVE_PKCS12
    {
        PKCS12 *p12 = NULL;
        int boolRet;
        EVP_PKEY *pkey = NULL;
        const char *p12_f[] = {
            /* bundle uses AES-CBC 256 and PKCS7 key uses DES3 */
        #if !defined(NO_DES3) && defined(WOLFSSL_AES_256) && !defined(NO_RSA)
            "./certs/test-servercert.p12",
        #endif
            NULL
        };

        for (i = 0; p12_f[i] != NULL; i++)
        {
            ExpectTrue((fp = XFOPEN(p12_f[i], "rb")) != XBADFILE);
            ExpectNotNull(p12 = d2i_PKCS12_fp(fp, NULL));
            if (fp != XBADFILE) {
                XFCLOSE(fp);
                fp = XBADFILE;
            }
            ExpectTrue((boolRet = PKCS12_parse(p12, "wolfSSL test",
                                               &pkey, &x509, NULL)) > 0);
            wc_PKCS12_free(p12);
            p12 = NULL;
            EVP_PKEY_free(pkey);
            x509Name = X509_get_issuer_name(x509);
            ExpectNotNull(x509Name);
            ExpectIntNE((numNames = X509_NAME_entry_count(x509Name)), 0);
            ExpectTrue((bio = BIO_new(BIO_s_mem())) != NULL);
            for (j = 0; j < numNames; j++)
            {
                ExpectNotNull(x509NameEntry = X509_NAME_get_entry(x509Name, j));
                ExpectNotNull(asn1Name =
                        X509_NAME_ENTRY_get_object(x509NameEntry));
                ExpectTrue((nid = OBJ_obj2nid(asn1Name)) > 0);
            }
            BIO_free(bio);
            bio = NULL;
            X509_free(x509);
            x509 = NULL;
        }
    }
#endif /* HAVE_PKCS12 */
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_OBJ_cmp(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_SHA256)
    /* id-kp-cmcRA: 1.3.6.1.5.5.7.3.28 */
    static const unsigned char cmcRA[] = {
        0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x1c
    };
    /* 1.3.6.1.4.1.32473.6.8.43.6.1.5.5.7.3.28: its last ten arcs are the
     * bytes of cmcRA. */
    static const unsigned char embedded[] = {
        0x06, 0x12, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xfd, 0x59,
        0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x1c
    };
#if defined(OPENSSL_ALL) && !defined(NO_CERTS) && \
    defined(WOLFSSL_CERT_EXT) && defined(WOLFSSL_CERT_GEN)
    static const char* usages[] = {
        "1.3.6.1.5.5.7.3.2",                        /* clientAuth */
        "1.3.6.1.5.5.7.3.28",                       /* id-kp-cmcRA */
        "1.3.6.1.4.1.32473.6.8.43.6.1.5.5.7.3.28"   /* embedded */
    };
    X509* x509 = NULL;
    WOLFSSL_STACK* sk = NULL;
    WOLFSSL_STACK* eku = NULL;
    ASN1_OBJECT* usage = NULL;
    int i;
#endif
    /* Name attributes and their OIDs. */
    static const struct {
        int nid;
        const char* oid;
    } names[] = {
        { NID_commonName,             "2.5.4.3" },
    #ifndef WOLFSSL_CERT_REQ
        { NID_surname,                "2.5.4.4" },
    #endif
        { NID_serialNumber,           "2.5.4.5" },
        { NID_countryName,            "2.5.4.6" },
        { NID_localityName,           "2.5.4.7" },
        { NID_stateOrProvinceName,    "2.5.4.8" },
        { NID_streetAddress,          "2.5.4.9" },
        { NID_organizationName,       "2.5.4.10" },
        { NID_organizationalUnitName, "2.5.4.11" },
        { NID_title,                  "2.5.4.12" },
        { NID_description,            "2.5.4.13" },
        { NID_businessCategory,       "2.5.4.15" },
        { NID_postalCode,             "2.5.4.17" },
        { NID_x500UniqueIdentifier,   "2.5.4.45" },
        { NID_emailAddress,           "1.2.840.113549.1.9.1" },
        { NID_userId,                 "0.9.2342.19200300.100.1.1" },
        { NID_rfc822Mailbox,          "0.9.2342.19200300.100.1.3" },
        { NID_favouriteDrink,         "0.9.2342.19200300.100.1.5" },
        { NID_domainComponent,        "0.9.2342.19200300.100.1.25" },
        { NID_jurisdictionStateOrProvinceName, "1.3.6.1.4.1.311.60.2.1.2" },
        { NID_jurisdictionCountryName, "1.3.6.1.4.1.311.60.2.1.3" }
    };
    char buf[40];
    size_t j;
    const unsigned char* p;
    ASN1_OBJECT *obj = NULL;
    ASN1_OBJECT *obj2 = NULL;

    ExpectNotNull(obj = OBJ_nid2obj(NID_any_policy));
    ExpectNotNull(obj2 = OBJ_nid2obj(NID_sha256));

    ExpectIntEQ(OBJ_cmp(NULL, NULL), WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(OBJ_cmp(obj, NULL), WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(OBJ_cmp(NULL, obj2), WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(OBJ_cmp(obj, obj2), WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(OBJ_cmp(obj, obj), 0);
    ExpectIntEQ(OBJ_cmp(obj2, obj2), 0);

    ASN1_OBJECT_free(obj);
    obj = NULL;
    ASN1_OBJECT_free(obj2);
    obj2 = NULL;

    /* An extended key usage that contains the bytes of another OID is not
     * that OID. */
    p = cmcRA;
    ExpectNotNull(obj = d2i_ASN1_OBJECT(NULL, &p, (long)sizeof(cmcRA)));
    p = embedded;
    ExpectNotNull(obj2 = d2i_ASN1_OBJECT(NULL, &p, (long)sizeof(embedded)));
    if (obj2 != NULL) {
        obj2->type = EXT_KEY_USAGE_OID;
    }
    ExpectIntEQ(OBJ_cmp(obj, obj2), WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(OBJ_cmp(obj2, obj), WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ASN1_OBJECT_free(obj2);
    obj2 = NULL;

#if defined(OPENSSL_ALL) && !defined(NO_CERTS) && \
    defined(WOLFSSL_CERT_EXT) && defined(WOLFSSL_CERT_GEN)
    /* Look for id-kp-cmcRA in a certificate's extended key usages the way
     * libest does: only the real one matches. */
    ExpectNotNull(x509 = X509_new());
    ExpectNotNull(sk = wolfSSL_sk_new_asn1_obj());
    for (i = 0; EXPECT_SUCCESS() && (i < (int)XELEM_CNT(usages)); i++) {
        ExpectNotNull(usage = OBJ_txt2obj(usages[i], 1));
        ExpectIntEQ(wolfSSL_sk_ASN1_OBJECT_push(sk, usage), i + 1);
        if (EXPECT_FAIL()) {
            ASN1_OBJECT_free(usage);
        }
        usage = NULL;
    }
    ExpectIntEQ(X509_add1_ext_i2d(x509, NID_ext_key_usage, sk, 0,
        X509V3_ADD_DEFAULT), WOLFSSL_SUCCESS);
    ExpectNotNull(eku = (WOLFSSL_STACK*)X509_get_ext_d2i(x509,
        NID_ext_key_usage, NULL, NULL));
    ExpectIntEQ(sk_ASN1_OBJECT_num(eku), (int)XELEM_CNT(usages));
    for (i = 0; EXPECT_SUCCESS() && (i < sk_ASN1_OBJECT_num(eku)); i++) {
        ExpectIntEQ(OBJ_cmp((ASN1_OBJECT*)sk_ASN1_OBJECT_value(eku, i),
            obj) == 0, i == 1);
    }
    sk_ASN1_OBJECT_pop_free(eku, NULL);
    sk_ASN1_OBJECT_pop_free(sk, NULL);
    X509_free(x509);
#endif

    ASN1_OBJECT_free(obj);
    obj = NULL;

    /* Each name attribute's object encodes the attribute's OID. */
    for (j = 0; EXPECT_SUCCESS() && (j < XELEM_CNT(names)); j++) {
        ExpectNotNull(obj = OBJ_nid2obj(names[j].nid));
        ExpectIntEQ(OBJ_obj2txt(buf, (int)sizeof(buf), obj, 1),
            (int)XSTRLEN(names[j].oid));
        ExpectStrEQ(buf, names[j].oid);
    #if defined(WOLFSSL_CERT_EXT) && defined(WOLFSSL_CERT_GEN)
        ExpectNotNull(obj2 = OBJ_txt2obj(names[j].oid, 1));
        ExpectIntEQ(OBJ_cmp(obj, obj2), 0);
        ExpectIntEQ(OBJ_obj2nid(obj2), names[j].nid);
        ASN1_OBJECT_free(obj2);
        obj2 = NULL;
    #endif
        ASN1_OBJECT_free(obj);
        obj = NULL;
    }

    /* The organizational unit is not the common name. */
    ExpectNotNull(obj = OBJ_nid2obj(NID_commonName));
    ExpectNotNull(obj2 = OBJ_nid2obj(NID_organizationalUnitName));
    ExpectIntNE(OBJ_cmp(obj, obj2), 0);
    ASN1_OBJECT_free(obj2);
    ASN1_OBJECT_free(obj);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_OBJ_txt2nid(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL) || \
    defined(WOLFSSL_APACHE_HTTPD)
    int i;
    static const struct {
        const char* sn;
        const char* ln;
        const char* oid;
        int nid;
    } testVals[] = {
#ifdef WOLFSSL_APACHE_HTTPD
        { "tlsfeature", "TLS Feature", "1.3.6.1.5.5.7.1.24", NID_tlsfeature },
        { "id-on-dnsSRV", "SRVName", "1.3.6.1.5.5.7.8.7",
                                                             NID_id_on_dnsSRV },
        { "msUPN", "Microsoft User Principal Name",
                                         "1.3.6.1.4.1.311.20.2.3", NID_ms_upn },
#endif
        { NULL, NULL, NULL, NID_undef }
    };

    /* Invalid cases */
    ExpectIntEQ(OBJ_txt2nid(NULL), NID_undef);
    ExpectIntEQ(OBJ_txt2nid("Bad name"), NID_undef);

    /* Valid cases */
    for (i = 0; testVals[i].sn != NULL; i++) {
        ExpectIntEQ(OBJ_txt2nid(testVals[i].sn), testVals[i].nid);
        ExpectIntEQ(OBJ_txt2nid(testVals[i].ln), testVals[i].nid);
        ExpectIntEQ(OBJ_txt2nid(testVals[i].oid), testVals[i].nid);
    }

#ifdef WOLFSSL_CERT_EXT
    /* 2.5.29.19.1.1.1.1.1.1.1.1 has the same OID sum as 2.5.29.19 (basic
     * constraints) and must not be identified by sum alone */
    ExpectIntEQ(OBJ_txt2nid("2.5.29.19"), NID_basic_constraints);
    ExpectIntEQ(OBJ_txt2nid("2.5.29.19.1.1.1.1.1.1.1.1"), NID_undef);
    /* Same-length collision must also be rejected by comparing the bytes. */
    ExpectIntEQ(OBJ_txt2nid("1.3.6.1.5.5.7.1.1"), NID_info_access);
    ExpectIntEQ(OBJ_txt2nid("1.3.6.1.4.5.7.1.0"), NID_undef);
#endif
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_CERT_EXT) && \
    defined(WOLFSSL_CERT_GEN)
    {
        ASN1_OBJECT* obj = NULL;

        ExpectNotNull(obj = OBJ_txt2obj("2.5.29.19", 1));
        ExpectIntEQ(OBJ_obj2nid(obj), NID_basic_constraints);
        ASN1_OBJECT_free(obj);
        obj = NULL;

        ExpectNotNull(obj = OBJ_txt2obj("2.5.29.19.1.1.1.1.1.1.1.1", 1));
        ExpectIntNE(OBJ_obj2nid(obj), NID_basic_constraints);
        ASN1_OBJECT_free(obj);
    }
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_OBJ_txt2obj(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_APACHE_HTTPD) || (defined(OPENSSL_EXTRA) && \
        defined(WOLFSSL_CERT_EXT) && defined(WOLFSSL_CERT_GEN))
    int i;
    char buf[50];
    ASN1_OBJECT* obj = NULL;
    static const struct {
        const char* oidStr;
        const char* sn;
        const char* ln;
    } objs_list[] = {
    #if defined(WOLFSSL_APACHE_HTTPD)
        { "1.3.6.1.5.5.7.1.24", "tlsfeature", "TLS Feature" },
        { "1.3.6.1.5.5.7.8.7", "id-on-dnsSRV", "SRVName" },
    #endif
        { "2.5.29.19", "basicConstraints", "X509v3 Basic Constraints"},
        { NULL, NULL, NULL }
    };
    static const struct {
        const char* numeric;
        const char* name;
    } objs_named[] = {
        /* In dictionary but not in normal list. */
        { "1.3.6.1.5.5.7.3.8", "Time Stamping" },
        /* Made up OID. */
        { "1.3.5.7",           "1.3.5.7" },
        { NULL, NULL }
    };

    ExpectNull(obj = OBJ_txt2obj("Bad name", 0));
    ASN1_OBJECT_free(obj);
    obj = NULL;
    ExpectNull(obj = OBJ_txt2obj(NULL, 0));
    ASN1_OBJECT_free(obj);
    obj = NULL;

    for (i = 0; objs_list[i].oidStr != NULL; i++) {
        /* Test numerical value of oid (oidStr) */
        ExpectNotNull(obj = OBJ_txt2obj(objs_list[i].oidStr, 1));
        /* Convert object back to text to confirm oid is correct */
        wolfSSL_OBJ_obj2txt(buf, (int)sizeof(buf), obj, 1);
        ExpectIntEQ(XSTRNCMP(buf, objs_list[i].oidStr, (int)XSTRLEN(buf)), 0);
        ASN1_OBJECT_free(obj);
        obj = NULL;
       XMEMSET(buf, 0, sizeof(buf));

        /* Test short name (sn) */
        ExpectNull(obj = OBJ_txt2obj(objs_list[i].sn, 1));
        ExpectNotNull(obj = OBJ_txt2obj(objs_list[i].sn, 0));
        /* Convert object back to text to confirm oid is correct */
        wolfSSL_OBJ_obj2txt(buf, (int)sizeof(buf), obj, 1);
        ExpectIntEQ(XSTRNCMP(buf, objs_list[i].oidStr, (int)XSTRLEN(buf)), 0);
        ASN1_OBJECT_free(obj);
        obj = NULL;
        XMEMSET(buf, 0, sizeof(buf));

        /* Test long name (ln) - should fail when no_name = 1 */
        ExpectNull(obj = OBJ_txt2obj(objs_list[i].ln, 1));
        ExpectNotNull(obj = OBJ_txt2obj(objs_list[i].ln, 0));
        /* Convert object back to text to confirm oid is correct */
        wolfSSL_OBJ_obj2txt(buf, (int)sizeof(buf), obj, 1);
        ExpectIntEQ(XSTRNCMP(buf, objs_list[i].oidStr, (int)XSTRLEN(buf)), 0);
        ASN1_OBJECT_free(obj);
        obj = NULL;
        XMEMSET(buf, 0, sizeof(buf));
    }

    for (i = 0; objs_named[i].numeric != NULL; i++) {
        ExpectNotNull(obj = OBJ_txt2obj(objs_named[i].numeric, 1));
        ExpectIntEQ(wolfSSL_OBJ_obj2txt(buf, (int)sizeof(buf), obj, 0),
                (int)XSTRLEN(objs_named[i].name));
        ExpectIntEQ(XSTRNCMP(buf, objs_named[i].name, (int)XSTRLEN(buf)), 0);
        ExpectIntEQ(wolfSSL_OBJ_obj2txt(buf, (int)sizeof(buf), obj, 1),
                (int)XSTRLEN(objs_named[i].numeric));
        ExpectIntEQ(XSTRNCMP(buf, objs_named[i].numeric, (int)XSTRLEN(buf)), 0);
        ASN1_OBJECT_free(obj);
        obj = NULL;
    }

    /* Truncation of long name. */
    ExpectNotNull(obj = OBJ_nid2obj(NID_commonName));
    XMEMSET(buf, 0, sizeof(buf));
    ExpectIntEQ(wolfSSL_OBJ_obj2txt(buf, 12, obj, 0), 10);
    ExpectStrEQ(buf, "commonName");
    XMEMSET(buf, 0, sizeof(buf));
    ExpectIntEQ(wolfSSL_OBJ_obj2txt(buf, 11, obj, 0), 10);
    ExpectStrEQ(buf, "commonName");
    XMEMSET(buf, 0, sizeof(buf));
    ExpectIntEQ(wolfSSL_OBJ_obj2txt(buf, 10, obj, 0), 9);
    ExpectStrEQ(buf, "commonNam");
    XMEMSET(buf, 0, sizeof(buf));
    ExpectIntEQ(wolfSSL_OBJ_obj2txt(buf, 5, obj, 0), 4);
    ExpectStrEQ(buf, "comm");
    ASN1_OBJECT_free(obj);
    obj = NULL;
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_OBJ_ln(void)
{
    EXPECT_DECLS;
#ifdef OPENSSL_ALL
    const int nid_set[] = {
            NID_commonName,
            NID_serialNumber,
            NID_countryName,
            NID_localityName,
            NID_stateOrProvinceName,
            NID_organizationName,
            NID_organizationalUnitName,
            NID_domainComponent,
            NID_businessCategory,
            NID_jurisdictionCountryName,
            NID_jurisdictionStateOrProvinceName,
            NID_emailAddress
    };
    const char* ln_set[] = {
            "commonName",
            "serialNumber",
            "countryName",
            "localityName",
            "stateOrProvinceName",
            "organizationName",
            "organizationalUnitName",
            "domainComponent",
            "businessCategory",
            "jurisdictionCountryName",
            "jurisdictionStateOrProvinceName",
            "emailAddress",
    };
    size_t i = 0, maxIdx = sizeof(ln_set)/sizeof(char*);

    ExpectIntEQ(OBJ_ln2nid(NULL), NID_undef);

#ifdef HAVE_ECC
#if !defined(HAVE_FIPS) || (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION>2))
    {
        EC_builtin_curve r[27];
        size_t nCurves = sizeof(r) / sizeof(r[0]);
        nCurves = EC_get_builtin_curves(r, nCurves);

        for (i = 0; i < nCurves; i++) {
            /* skip ECC_CURVE_INVALID */
            if (r[i].nid != ECC_CURVE_INVALID) {
                ExpectIntEQ(OBJ_ln2nid(r[i].comment), r[i].nid);
                ExpectStrEQ(OBJ_nid2ln(r[i].nid), r[i].comment);
            }
        }
    }
#endif
#endif

    for (i = 0; i < maxIdx; i++) {
        ExpectIntEQ(OBJ_ln2nid(ln_set[i]), nid_set[i]);
        ExpectStrEQ(OBJ_nid2ln(nid_set[i]), ln_set[i]);
    }
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_OBJ_sn(void)
{
    EXPECT_DECLS;
#ifdef OPENSSL_ALL
    int i = 0, maxIdx = 7;
    const int nid_set[] = {NID_commonName,NID_countryName,NID_localityName,
                           NID_stateOrProvinceName,NID_organizationName,
                           NID_organizationalUnitName,NID_emailAddress};
    const char* sn_open_set[] = {"CN","C","L","ST","O","OU","emailAddress"};

    ExpectIntEQ(wolfSSL_OBJ_sn2nid(NULL), NID_undef);
    for (i = 0; i < maxIdx; i++) {
        ExpectIntEQ(wolfSSL_OBJ_sn2nid(sn_open_set[i]), nid_set[i]);
        ExpectStrEQ(wolfSSL_OBJ_nid2sn(nid_set[i]), sn_open_set[i]);
    }
#endif
    return EXPECT_RESULT();
}


int test_wolfSSL_OBJ_find_sigid_algs(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
    int dig = -1;
    int pkey = -1;

    /* Unsupported algorithm NID: returns 0 and leaves outputs untouched. */
    ExpectIntEQ(wolfSSL_OBJ_find_sigid_algs(WC_NID_undef, &dig, &pkey), 0);
    ExpectIntEQ(dig, -1);
    ExpectIntEQ(pkey, -1);

#ifndef NO_RSA
    ExpectIntEQ(wolfSSL_OBJ_find_sigid_algs(WC_NID_sha256WithRSAEncryption,
        &dig, &pkey), 1);
    ExpectIntEQ(dig, WC_NID_sha256);
    ExpectIntEQ(pkey, WC_NID_rsaEncryption);

    /* NULL out-params are tolerated. */
    ExpectIntEQ(wolfSSL_OBJ_find_sigid_algs(WC_NID_sha512WithRSAEncryption,
        NULL, NULL), 1);

#ifndef NO_MD5
    dig = -1; pkey = -1;
    ExpectIntEQ(wolfSSL_OBJ_find_sigid_algs(WC_NID_md5WithRSAEncryption,
        &dig, &pkey), 1);
    ExpectIntEQ(dig, WC_NID_md5);
    ExpectIntEQ(pkey, WC_NID_rsaEncryption);
#endif
#ifdef WC_RSA_PSS
    /* RSA-PSS reports digest 'undef' like OpenSSL. */
    dig = -1; pkey = -1;
    ExpectIntEQ(wolfSSL_OBJ_find_sigid_algs(WC_NID_rsassaPss, &dig, &pkey),
        1);
    ExpectIntEQ(dig, WC_NID_undef);
    ExpectIntEQ(pkey, WC_NID_rsassaPss);
#endif
#endif /* !NO_RSA */
#ifdef HAVE_ECC
    dig = -1; pkey = -1;
    ExpectIntEQ(wolfSSL_OBJ_find_sigid_algs(WC_NID_ecdsa_with_SHA384,
        &dig, &pkey), 1);
    ExpectIntEQ(dig, WC_NID_sha384);
    ExpectIntEQ(pkey, WC_NID_X9_62_id_ecPublicKey);
#endif
#ifdef HAVE_ED25519
    /* EdDSA reports digest 'undef' like OpenSSL. */
    dig = -1; pkey = -1;
    ExpectIntEQ(wolfSSL_OBJ_find_sigid_algs(WC_NID_ED25519, &dig, &pkey), 1);
    ExpectIntEQ(dig, WC_NID_undef);
    ExpectIntEQ(pkey, WC_NID_ED25519);
#endif
#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */
    return EXPECT_RESULT();
}

/* Each OBJECT IDENTIFIER encoding must give its own dotted text: an arc that
 * overflows 32 bits, a non-minimal arc and an unterminated arc are refused
 * rather than decoded to the text of another OID. */
int test_wolfSSL_OBJ_obj2txt_non_canonical(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_ASN)
    /* 2.5.29.19 (basicConstraints) */
    static const byte bc[] = { 0x06, 0x03, 0x55, 0x1d, 0x13 };
    /* 2.5.29.4294967295 - largest arc that fits */
    static const byte maxArc[] = {
        0x06, 0x07, 0x55, 0x1d, 0x8f, 0xff, 0xff, 0xff, 0x7f
    };
    /* 2.5.29.4294967315 - wraps to 19 in 32 bits */
    static const byte overflow[] = {
        0x06, 0x07, 0x55, 0x1d, 0x90, 0x80, 0x80, 0x80, 0x13
    };
    /* 2.5.29.19 with a leading 0x80 octet */
    static const byte padded[] = { 0x06, 0x04, 0x55, 0x1d, 0x80, 0x13 };
    /* 2.5.29.19 followed by an unterminated arc */
    static const byte unterminated[] = {
        0x06, 0x04, 0x55, 0x1d, 0x13, 0x81
    };
    /* 1.2 followed by sixteen .127 arcs: 67 characters of text */
    static const byte longText[] = {
        0x06, 0x11, 0x2a, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f,
        0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f
    };
    /* 1.3.6.1.5.5.7.3.1.1 - serverAuth with one more arc */
    static const byte saChild[] = {
        0x06, 0x09, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01, 0x01
    };
    const byte* bad[3];
    word32 badSz[3];
    char buf[80];
    ASN1_OBJECT* obj = NULL;
    const unsigned char* p;
    int i;

    p = bc;
    ExpectNotNull(obj = d2i_ASN1_OBJECT(NULL, &p, (long)sizeof(bc)));
    ExpectIntEQ(OBJ_obj2txt(buf, (int)sizeof(buf), obj, 1), 9);
    ExpectStrEQ(buf, "2.5.29.19");
    ASN1_OBJECT_free(obj);
    obj = NULL;

    p = maxArc;
    ExpectNotNull(obj = d2i_ASN1_OBJECT(NULL, &p, (long)sizeof(maxArc)));
    ExpectIntEQ(OBJ_obj2txt(buf, (int)sizeof(buf), obj, 1), 17);
    ExpectStrEQ(buf, "2.5.29.4294967295");
    ASN1_OBJECT_free(obj);
    obj = NULL;

    bad[0] = overflow;     badSz[0] = (word32)sizeof(overflow);
    bad[1] = padded;       badSz[1] = (word32)sizeof(padded);
    bad[2] = unterminated; badSz[2] = (word32)sizeof(unterminated);
    for (i = 0; i < 3; i++) {
        p = bad[i];
        obj = d2i_ASN1_OBJECT(NULL, &p, (long)badSz[i]);
        if (obj != NULL) {
            ExpectIntLE(OBJ_obj2txt(buf, (int)sizeof(buf), obj, 1), 0);
            ASN1_OBJECT_free(obj);
            obj = NULL;
        }
    }

    /* Text and NUL that exactly fit. One byte less truncates the copy but
     * returns the whole length, so the caller can tell. */
    p = bc;
    ExpectNotNull(obj = d2i_ASN1_OBJECT(NULL, &p, (long)sizeof(bc)));
    ExpectIntEQ(OBJ_obj2txt(buf, 10, obj, 1), 9);
    ExpectStrEQ(buf, "2.5.29.19");
    ExpectIntEQ(OBJ_obj2txt(buf, 9, obj, 1), 9);
    ExpectStrEQ(buf, "2.5.29.1");
    ASN1_OBJECT_free(obj);
    obj = NULL;

    /* Text longer than MAX_OID_STRING_SZ. */
    p = longText;
    ExpectNotNull(obj = d2i_ASN1_OBJECT(NULL, &p, (long)sizeof(longText)));
    ExpectIntEQ(OBJ_obj2txt(buf, (int)sizeof(buf), obj, 1), 67);
    ExpectIntEQ((int)XSTRLEN(buf), 67);
    ExpectIntEQ(XSTRNCMP(buf, "1.2.127.127.", 12), 0);
    ExpectIntEQ(OBJ_obj2txt(buf, 20, obj, 1), 67);
    ExpectIntEQ((int)XSTRLEN(buf), 19);
    ASN1_OBJECT_free(obj);
    obj = NULL;

    /* A truncated numeric string is not looked up as a name. */
    p = saChild;
    ExpectNotNull(obj = d2i_ASN1_OBJECT(NULL, &p, (long)sizeof(saChild)));
    ExpectIntEQ(OBJ_obj2txt(buf, 18, obj, 0), 17);
    ExpectStrEQ(buf, "1.3.6.1.5.5.7.3.1");
    ExpectIntEQ(OBJ_obj2txt(buf, (int)sizeof(buf), obj, 0), 19);
    ExpectStrEQ(buf, "1.3.6.1.5.5.7.3.1.1");
    ASN1_OBJECT_free(obj);
#endif
    return EXPECT_RESULT();
}

/* The first subidentifier holds the first two arcs and may be more than one
 * byte long. */
int test_wolfSSL_OBJ_obj2txt_first_arcs(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_ASN)
    static const struct {
        byte oid[8];
        word32 oidSz;
        const char* text;   /* NULL when the encoding is invalid */
    } vec[] = {
        { { 0x2a }, 1, "1.2" },
        { { 0x77 }, 1, "2.39" },
        { { 0x81, 0x00, 0x01 }, 3, "2.48.1" },
        { { 0x81, 0x34, 0x04, 0x06 }, 4, "2.100.4.6" },
        { { 0x81, 0x80, 0x01, 0x05 }, 4, "2.16305.5" },
        { { 0x8f, 0xff, 0xff, 0xff, 0x7f, 0x01 }, 6, "2.4294967215.1" },
        { { 0x90, 0x80, 0x80, 0x80, 0x00, 0x01 }, 6, NULL },
        { { 0x80, 0x2a, 0x01 }, 3, NULL },
        { { 0x81, 0x81 }, 2, NULL }
    };
    char buf[80];
    ASN1_OBJECT* obj = NULL;
    const unsigned char* p;
    size_t i;
#if defined(WOLFSSL_CERT_EXT) && defined(WOLFSSL_CERT_GEN)
    unsigned char der[10];
    unsigned char* pDer;
#endif

    for (i = 0; i < sizeof(vec) / sizeof(vec[0]); i++) {
        p = vec[i].oid;
        ExpectNotNull(obj = c2i_ASN1_OBJECT(NULL, &p, (long)vec[i].oidSz));
        if (vec[i].text != NULL) {
            ExpectIntEQ(OBJ_obj2txt(buf, (int)sizeof(buf), obj, 1),
                (int)XSTRLEN(vec[i].text));
            ExpectStrEQ(buf, vec[i].text);
        }
        else {
            ExpectIntLE(OBJ_obj2txt(buf, (int)sizeof(buf), obj, 1), 0);
        }
        ASN1_OBJECT_free(obj);
        obj = NULL;

#if defined(WOLFSSL_CERT_EXT) && defined(WOLFSSL_CERT_GEN)
        /* atoi() can't portably read an arc above INT_MAX */
        if ((vec[i].text != NULL) && (vec[i].oid[0] < 0x8f)) {
            pDer = der;
            ExpectNotNull(obj = OBJ_txt2obj(vec[i].text, 1));
            ExpectIntEQ(i2d_ASN1_OBJECT(obj, &pDer), (int)vec[i].oidSz + 2);
            ExpectIntEQ(XMEMCMP(der + 2, vec[i].oid, vec[i].oidSz), 0);
            ASN1_OBJECT_free(obj);
            obj = NULL;
        }
#endif
    }
#if defined(WOLFSSL_CERT_EXT) && defined(WOLFSSL_CERT_GEN)
    ExpectNull(OBJ_txt2obj("0.40.1", 1));
    ExpectNull(OBJ_txt2obj("1.40.1", 1));
    ExpectNull(OBJ_txt2obj("3.1.1", 1));
#endif
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && !defined(NO_ASN) && \
    defined(USE_WOLFSSL_MEMORY) && !defined(WOLFSSL_NO_MALLOC) && \
    !defined(WOLFSSL_STATIC_MEMORY) && !defined(WOLFSSL_DEBUG_MEMORY) && \
    !defined(XMALLOC_USER) && !defined(XMALLOC_OVERRIDE) && \
    !defined(HAVE_IO_POOL) && !defined(WOLFSSL_TELIT_M2MB) && \
    !defined(WOLFSSL_CHECK_MEM_ZERO) && !defined(WOLFSSL_MEMORY_LOG)
#define TEST_OBJ2TXT_NO_MALLOC

static void* obj2txtFailMalloc(size_t size)
{
    (void)size;
    return NULL;
}
#endif

/* Numeric text that fits the caller's buffer, or the internal one, is
 * decoded without allocating. */
int test_wolfSSL_OBJ_obj2txt_no_malloc(void)
{
    EXPECT_DECLS;
#if defined(TEST_OBJ2TXT_NO_MALLOC) && defined(USE_WOLFSSL_MEMORY)
    /* 1.3 followed by nineteen .1 arcs: 41 characters of text */
    static const byte oid[] = {
        0x06, 0x14, 0x2b, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
        0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01
    };
    char buf[42];
    ASN1_OBJECT* obj = NULL;
    const unsigned char* p = oid;
    wolfSSL_Malloc_cb prevM = NULL;
    wolfSSL_Free_cb prevF = NULL;
    wolfSSL_Realloc_cb prevR = NULL;
    int swapped = 0;
    int full = 0;
    int truncated = 0;

    ExpectNotNull(obj = d2i_ASN1_OBJECT(NULL, &p, (long)sizeof(oid)));
    ExpectIntEQ(wolfSSL_GetAllocators(&prevM, &prevF, &prevR), 0);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(wolfSSL_SetAllocators(obj2txtFailMalloc, prevF, prevR),
            0);
        swapped = EXPECT_SUCCESS();
    }
    if (swapped) {
        full = OBJ_obj2txt(buf, (int)sizeof(buf), obj, 1);
        truncated = OBJ_obj2txt(buf, (int)sizeof(buf) - 1, obj, 1);
        (void)wolfSSL_SetAllocators(prevM, prevF, prevR);
    }
    ExpectIntEQ(full, 41);
    ExpectIntEQ(truncated, 41);
    ExpectIntEQ((int)XSTRLEN(buf), 40);
    ASN1_OBJECT_free(obj);
#endif
    return EXPECT_RESULT();
}

/* An extension whose OID has no text form is not added as a custom
 * extension with an unset OID string. */
int test_wolfSSL_X509_add_ext_custom_bad_oid(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_ASN) && !defined(NO_CERTS) && \
    defined(WOLFSSL_CUSTOM_OID)
    /* 2.5.29 followed by an unterminated arc */
    static const byte badOid[] = { 0x55, 0x1d, 0x81 };
    /* 1.2 followed by sixteen .127 arcs: too long for the stored text */
    static const byte longOid[] = {
        0x2a, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f,
        0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f
    };
    static const byte val[] = { 0x05, 0x00 };
    const unsigned char* p = badOid;
    WOLFSSL_ASN1_OBJECT* obj = NULL;
    WOLFSSL_ASN1_STRING* data = NULL;
    WOLFSSL_X509_EXTENSION* ext = NULL;
    WOLFSSL_X509* x509 = NULL;

    ExpectNotNull(obj = wolfSSL_c2i_ASN1_OBJECT(NULL, &p,
        (long)sizeof(badOid)));
    ExpectNotNull(data = wolfSSL_ASN1_STRING_new());
    ExpectIntEQ(wolfSSL_ASN1_STRING_set(data, val, (int)sizeof(val)),
        WOLFSSL_SUCCESS);
    ExpectNotNull(ext = wolfSSL_X509_EXTENSION_create_by_OBJ(NULL, obj, 0,
        data));
    ExpectNotNull(x509 = wolfSSL_X509_new());

    ExpectIntEQ(wolfSSL_X509_add_ext(x509, ext, -1), WOLFSSL_FAILURE);
    wolfSSL_X509_EXTENSION_free(ext);
    ext = NULL;
    wolfSSL_ASN1_OBJECT_free(obj);
    obj = NULL;

    p = longOid;
    ExpectNotNull(obj = wolfSSL_c2i_ASN1_OBJECT(NULL, &p,
        (long)sizeof(longOid)));
    ExpectNotNull(ext = wolfSSL_X509_EXTENSION_create_by_OBJ(NULL, obj, 0,
        data));
    ExpectIntEQ(wolfSSL_X509_add_ext(x509, ext, -1), WOLFSSL_FAILURE);

    wolfSSL_X509_free(x509);
    wolfSSL_X509_EXTENSION_free(ext);
    wolfSSL_ASN1_STRING_free(data);
    wolfSSL_ASN1_OBJECT_free(obj);
#endif
    return EXPECT_RESULT();
}
