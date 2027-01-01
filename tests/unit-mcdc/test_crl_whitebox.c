/* test_crl_whitebox.c -- MC/DC white-box driver for src/crl.c
 *
 * Copyright (C) 2006-2026 wolfSSL Inc.
 *
 * This file is part of wolfSSL.
 *
 * wolfSSL is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * wolfSSL is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA
 */

/* WHY A WHITE-BOX FOR THIS FILE.
 *
 * src/crl.c measured 3 of 48 conditions at intake -- the lowest in the whole
 * campaign -- and the reason is driver reach, not difficulty. There is no `crl`
 * test group: CRL work lives inside the `certman` group, which runs 11 of its
 * 36 tests on the campaign option list because the rest are gated on the
 * OpenSSL compat layer that this option list deliberately excludes as a build
 * fact. So most of crl.c is never entered at all from tests/api.
 *
 * What remains is reachable only by calling the file's own helpers with
 * argument combinations the public API never produces: a revoked-cert lookup
 * with neither a serial nor a serial hash, a CertManager with a missing-CRL
 * callback installed but no CRL loaded, a serial that matches in length but
 * not in content. This driver does that directly.
 *
 * Rules, same as the other drivers in this directory:
 *   - main() ALWAYS returns 0; a non-zero exit discards the whole variant.
 *   - Every rejecting vector has its accepting partner in THIS binary.
 *   - Bail paths print, so a driver that covers nothing is distinguishable
 *     from a driver that had nothing to say.
 */

/* crl.c first and nothing before it: it includes settings.h, which picks up
 * user_settings.h under the campaign builds and options.h under the
 * --enable-all smoke build. Putting settings.h or options.h ahead of it breaks
 * the header order for one of the two. */
/* options.h FIRST, before any other wolfSSL header. Under the campaign's
 * --enable-usersettings builds it just defines WOLFSSL_USER_SETTINGS and
 * settings.h then reads user_settings.h; under the --enable-all smoke build it
 * is where every feature macro actually lives. Getting this wrong is silent in
 * the worst way: without it the smoke build compiled this driver with
 * WOLFSSL_CRL undefined, so it took the skip stub, exited 0, and was recorded
 * as a passing entry in smoke-expected.txt while testing nothing at all. */
#include <wolfssl/options.h>

#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    #include "mcdc_fault_mpint.h"
    #include "mcdc_fault_alloc.h"
#endif

#if defined(HAVE_CRL) && !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
#include <wolfssl/internal.h>
/* Inject only during the stored entry check in crl.c. The incoming
 * CRL is verified normally by the separately compiled ASN parser. */
static int wb_crl_verify_error;
#define VerifyCRL_Signature \
    (wb_crl_verify_error ? wb_crl_fail : VerifyCRL_Signature)
static int wb_crl_fail(SignatureCtx* ctx, const byte* tbs, word32 tbsSz,
    const byte* sig, word32 sigSz, word32 oid, const byte* params,
    int paramsSz, Signer* ca, void* heap)
{
    (void)ctx;
    (void)tbs;
    (void)tbsSz;
    (void)sig;
    (void)sigSz;
    (void)oid;
    (void)params;
    (void)paramsSz;
    (void)ca;
    (void)heap;
    return wb_crl_verify_error;
}
#endif

#include <src/crl.c>

#include <stdio.h>
#include <string.h>

#if defined(HAVE_CRL) && !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS)

static int g_checks;
#define WB_NOTE(what) do { g_checks++; (void)(what); } while (0)

/* ------------------------------------------------ CheckCertCRLCm :607 */
/* `if ((serial == NULL || serialSz == 0) && serialHash == NULL)`
 *
 * Three operands, so four vectors. The inner OR short-circuits, so operand 1
 * (serialSz == 0) is only reachable with a non-NULL serial, and operand 2
 * (serialHash == NULL) is only reachable when the inner OR is true.
 *
 *   serial=NULL  sz=n  hash=set  -> op0 true,  op2 false          (op2 pair)
 *   serial=NULL  sz=n  hash=NULL -> op0 true,  op2 true           (op0 pair)
 *   serial=set   sz=0  hash=NULL -> op0 false, op1 true, op2 true (op1 pair)
 *   serial=set   sz=n  hash=NULL -> op0 false, op1 false          (accepting)
 *
 * No public caller can ask for this: wolfSSL_CertManagerCheckCRL and the
 * internal CheckCertCRL both derive serial and serialSz from a DecodedCert
 * that always has both, so the guard is dead from outside and its operands
 * have no independence pair there. */
static void wb_check_cert_crl_ex(WOLFSSL_CERT_MANAGER* cm)
{
    byte serial[] = { 0x01, 0x02, 0x03 };
    byte hash[SIGNER_DIGEST_SIZE];
    byte issuerHash[SIGNER_DIGEST_SIZE];

    XMEMSET(hash, 0x11, sizeof(hash));
    XMEMSET(issuerHash, 0x22, sizeof(issuerHash));

    WB_NOTE(CheckCertCRLCm(cm->crl, issuerHash, NULL, (int)sizeof(serial),
                           hash, NULL, 0, NULL, cm, 1, NULL, 1));
    WB_NOTE(CheckCertCRLCm(cm->crl, issuerHash, NULL, (int)sizeof(serial),
                           NULL, NULL, 0, NULL, cm, 1, NULL, 1));
    WB_NOTE(CheckCertCRLCm(cm->crl, issuerHash, serial, 0,
                           NULL, NULL, 0, NULL, cm, 1, NULL, 1));
    WB_NOTE(CheckCertCRLCm(cm->crl, issuerHash, serial, (int)sizeof(serial),
                           NULL, NULL, 0, NULL, cm, 1, NULL, 1));
}


/* --------------------------------------------- CheckCertCRLCm :668, :686 */
/* `if (cm != NULL && cm->cbMissingCRL)` and
 * `if (cm != NULL && cm->crlCb && cm->crlCb(ret, crl, cm, cm->crlCbCtx))`
 *
 * Reached only when foundEntry == 0, i.e. no CRL matched -- the CRL_MISSING
 * path, which is where a caller is told the check could not be completed.
 *
 * An earlier version of this driver passed cm == NULL and cm != NULL with no
 * callbacks installed, and gained nothing. Both evaluations take the decision
 * FALSE -- once by short-circuit and once because the callback pointer is
 * NULL -- so operand 0 changed value without changing the outcome, which is
 * not an independence pair. MC/DC needs the DECISION to flip, so at least one
 * vector has to install the callback and drive the decision true.
 *
 * The full set, per decision:
 *   cm == NULL                        -> op0 false, decision false
 *   cm != NULL, callback NULL         -> op0 true, op1 false, decision false
 *   cm != NULL, callback installed    -> op0 true, op1 true, decision TRUE
 *
 * and for :686 a third operand, the callback's own return value, needs one
 * vector returning zero and one returning non-zero.
 *
 * No public caller can produce the cm == NULL case: every path into this
 * function comes from a CertManager. */

static int g_missingCalled;
static int g_crlCbCalled;
static int g_crlCbResult;

static void wb_missing_crl_cb(const char* url)
{
    g_missingCalled++;
    (void)url;
}

static int wb_crl_err_cb(int ret, WOLFSSL_CRL* crl, WOLFSSL_CERT_MANAGER* cm,
                         void* ctx)
{
    g_crlCbCalled++;
    (void)ret; (void)crl; (void)cm; (void)ctx;
    return g_crlCbResult;   /* drives operand 2 of the :686 chain */
}

static void wb_missing_crl_callbacks(WOLFSSL_CERT_MANAGER* cm)
{
    byte serial[] = { 0x0a, 0x0b };
    byte issuerHash[SIGNER_DIGEST_SIZE];
    const char* url = "http://crl.example.com/root.crl";

    XMEMSET(issuerHash, 0x33, sizeof(issuerHash));

    /* 1. cm NULL: operand 0 false for both decisions. */
    WB_NOTE(CheckCertCRLCm(cm->crl, issuerHash, serial, (int)sizeof(serial),
                           NULL, (const byte*)url, (int)XSTRLEN(url), NULL,
                           NULL, 1, NULL, 1));

    /* 2. real cm, no callbacks: operand 0 true, operand 1 false. */
    cm->cbMissingCRL = NULL;
    cm->crlCb = NULL;
    WB_NOTE(CheckCertCRLCm(cm->crl, issuerHash, serial, (int)sizeof(serial),
                           NULL, (const byte*)url, (int)XSTRLEN(url), NULL,
                           cm, 1, NULL, 1));

    /* 3. both callbacks installed, error cb returns 0: takes :668 TRUE (the
     * partner that gives operands 0 and 1 their pairs) and :686 to its third
     * operand, false. */
    cm->cbMissingCRL = wb_missing_crl_cb;
    cm->crlCb = wb_crl_err_cb;
    g_crlCbResult = 0;
    WB_NOTE(CheckCertCRLCm(cm->crl, issuerHash, serial, (int)sizeof(serial),
                           NULL, (const byte*)url, (int)XSTRLEN(url), NULL,
                           cm, 1, NULL, 1));

    /* 4. error cb returns non-zero: :686 operand 2 true, decision TRUE, which
     * is the override-the-CRL-error path. */
    g_crlCbResult = 1;
    WB_NOTE(CheckCertCRLCm(cm->crl, issuerHash, serial, (int)sizeof(serial),
                           NULL, (const byte*)url, (int)XSTRLEN(url), NULL,
                           cm, 1, NULL, 1));

    /* 5. a url longer than the 256-byte stack buffer takes the "CRL url too
     * long" arm of the copy guard inside the :668 body, which the short url
     * above leaves unexercised. */
    {
        char longUrl[300];
        XMEMSET(longUrl, 'u', sizeof(longUrl) - 1);
        longUrl[sizeof(longUrl) - 1] = '\0';
        WB_NOTE(CheckCertCRLCm(cm->crl, issuerHash, serial,
                               (int)sizeof(serial), NULL, (const byte*)longUrl,
                               (int)sizeof(longUrl) - 1, NULL, cm, 1, NULL, 1));
    }

    cm->cbMissingCRL = NULL;
    cm->crlCb = NULL;
}


/* ------------------------------- BufferLoadCRL :913 / BufferStoreCRL :1011,
 *                                 :1036, :1044, :1081, :1105, :1146 */
/* The load and store entry points are argument-validated with wide OR chains
 *
 *     if (crl == NULL || buff == NULL || sz <= 0)
 *     if (crl == NULL || inOutSz == NULL)
 *     if (ent == NULL || tbs == NULL || tbsSz == 0 || sig == NULL || sigSz == 0)
 *
 * and then branch on the encoding
 *
 *     if (ret == 0 && type == WOLFSSL_FILETYPE_ASN1)
 *     else if (ret == 0 && type == WOLFSSL_FILETYPE_PEM)
 *
 * Every in-tree caller passes a real CRL and a real type, so the rejecting
 * side of each operand is unreachable from outside, while the ACCEPTING side
 * needs a genuinely parsed CRL entry -- a hand-built one does not have
 * toBeSigned or signature populated, so it can only ever take the :1036 guard
 * true and would leave the whole store path uncovered.
 *
 * That is the lesson from the ocsp sibling: build the fixture with the real
 * loader and let the library own it, rather than assembling structs on the
 * stack and linking them into lists the library frees.
 *
 * Both encodings are driven because the type operand of :1081 and :1146 needs
 * a pair, and certs/crl carries both a DER and a PEM of the same CRL. */
static void wb_buffer_load_store(WOLFSSL_CERT_MANAGER* cm)
{
    static const char* kDer = "certs/crl/crl.der";
    byte  der[4096];
    long  n = 0;
    int   loaded = 0;
    XFILE f;

    /* ---- BufferLoadCRL :913, one vector per operand plus the partner ---- */
    f = XFOPEN(kDer, "rb");
    if (f != XBADFILE) {
        n = (long)XFREAD(der, 1, sizeof(der), f);
        XFCLOSE(f);
    }
    if (n <= 0) {
        /* Without the file the accepting partner does not exist, so the
         * rejecting vectors below would prove nothing. Say so rather than
         * report a pass. */
        printf("crl white-box: %s unreadable, load/store vectors skipped\n",
               kDer);
        return;
    }

    WB_NOTE(BufferLoadCRL(NULL, der, n, WOLFSSL_FILETYPE_ASN1, 0));
    WB_NOTE(BufferLoadCRL(cm->crl, NULL, n, WOLFSSL_FILETYPE_ASN1, 0));
    WB_NOTE(BufferLoadCRL(cm->crl, der, 0, WOLFSSL_FILETYPE_ASN1, 0));
    /* the accepting partner: a real DER CRL, which also populates crl->crlList
     * so the store path below has an entry with toBeSigned and signature. */
    if (BufferLoadCRL(cm->crl, der, n, WOLFSSL_FILETYPE_ASN1, 0)
            == WOLFSSL_SUCCESS) {
        loaded = 1;
    }
    g_checks += 4;

    /* ---- BufferStoreCRL :1011 argument guard ---- */
    {
        long outSz = (long)sizeof(der);
        WB_NOTE(BufferStoreCRL(NULL, der, &outSz, WOLFSSL_FILETYPE_ASN1));
        WB_NOTE(BufferStoreCRL(cm->crl, der, NULL, WOLFSSL_FILETYPE_ASN1));
    }

    if (!loaded) {
        printf("crl white-box: DER CRL did not load, store vectors skipped\n");
        return;
    }

    /* ---- :1036, :1081, :1146 with a real entry in the list ---- */
    {
        byte out[8192];
        long outSz;

        /* size query: buff NULL takes the ASN1 branch and the size-only arm */
        outSz = 0;
        WB_NOTE(BufferStoreCRL(cm->crl, NULL, &outSz, WOLFSSL_FILETYPE_ASN1));

        /* real DER store: :1081 both operands true */
        outSz = (long)sizeof(out);
        WB_NOTE(BufferStoreCRL(cm->crl, out, &outSz, WOLFSSL_FILETYPE_ASN1));

        /* undersized buffer: the BUFFER_E arm inside the ASN1 branch */
        outSz = 4;
        WB_NOTE(BufferStoreCRL(cm->crl, out, &outSz, WOLFSSL_FILETYPE_ASN1));

        /* PEM store: :1081 type operand false, :1146 both true */
        outSz = (long)sizeof(out);
        WB_NOTE(BufferStoreCRL(cm->crl, out, &outSz, WOLFSSL_FILETYPE_PEM));

        /* a type that is neither: :1146 type operand false too */
        outSz = (long)sizeof(out);
        WB_NOTE(BufferStoreCRL(cm->crl, out, &outSz, 0x7f));
    }
}


/* ------------------------------------------------------- CompareCRLnumber */
/* Two CRL_Entry pointers in, an ordering out; it reads nothing but the
 * crlNumber hex strings and stores nothing, so stack entries are correct here
 * -- unlike the list-linking fixtures below, where the library owns what it is
 * handed. A CRL loaded from a file always parses to a valid number, so the
 * mp_read_radix failure and the "the number went backwards" ordering have no
 * pair from the public path. */
static void wb_compare_crlnumber(void)
{
    CRL_Entry prev;
    CRL_Entry curr;
    size_t i;

    static const struct { const char* a; const char* b; const char* what; }
    rows[] = {
        { "01", "02", "prev < curr: the ordinary case" },
        { "02", "02", "equal: a replayed CRL" },
        { "02", "01", "prev > curr: a rollback" },
        { "0A", "0B", "multi-digit hex" },
        { "zz", "01", "prev not hex at all" },
        { "01", "zz", "curr not hex at all" },
        { "",   "01", "prev empty" },
    };

    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        XMEMSET(&prev, 0, sizeof(prev));
        XMEMSET(&curr, 0, sizeof(curr));
        XSTRNCPY((char*)prev.crlNumber, rows[i].a, sizeof(prev.crlNumber) - 1);
        XSTRNCPY((char*)curr.crlNumber, rows[i].b, sizeof(curr.crlNumber) - 1);
        WB_NOTE(CompareCRLnumber(&prev, &curr));
    }
}

/* ----------------------------------------------------- CompareCRLlastDate */
/* A CRL only reaches the date checks with a trusted signature, so a non-digit
 * or an unknown format has no public path. Each row checks the result too. */
static int wb_compare_crl_lastdate(void)
{
    CRL_Entry newEntry;
    CRL_Entry stored;
    size_t i;
    int failed = 0;

    static const struct {
        const char* a; byte fa; const char* b; byte fb; int expect;
    } rows[] = {
        /* UTCTime 49 is 2049 and 50 is 1950 */
        { "490101000000Z", ASN_UTC_TIME, "500101000000Z", ASN_UTC_TIME,
          MP_GT },
        { "500101000000Z", ASN_UTC_TIME, "490101000000Z", ASN_UTC_TIME,
          MP_LT },
        /* same instant in both formats: every digit compared */
        { "20400101000000Z", ASN_GENERALIZED_TIME, "400101000000Z",
          ASN_UTC_TIME, MP_EQ },
        { "400101000000Z", ASN_UTC_TIME, "20400101000001Z",
          ASN_GENERALIZED_TIME, MP_LT },
        /* '/' is below '0' and ':' is above '9' */
        { "4/0101000000Z", ASN_UTC_TIME, "400101000000Z", ASN_UTC_TIME,
          ASN_PARSE_E },
        { "400101000000Z", ASN_UTC_TIME, "4:0101000000Z", ASN_UTC_TIME,
          ASN_PARSE_E },
        { "400101000000Z", ASN_OTHER_TYPE, "400101000000Z", ASN_UTC_TIME,
          ASN_PARSE_E },
        { "400101000000Z", ASN_UTC_TIME, "400101000000Z", ASN_OTHER_TYPE,
          ASN_PARSE_E },
    };

    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        XMEMSET(&newEntry, 0, sizeof(newEntry));
        XMEMSET(&stored, 0, sizeof(stored));
        XMEMCPY(newEntry.lastDate, rows[i].a, XSTRLEN(rows[i].a));
        XMEMCPY(stored.lastDate, rows[i].b, XSTRLEN(rows[i].b));
        newEntry.lastDateFormat = rows[i].fa;
        stored.lastDateFormat = rows[i].fb;
        WB_NOTE(i);
        if (CompareCRLlastDate(&newEntry, &stored) != rows[i].expect) {
            printf("crl white-box: CompareCRLlastDate row %d wrong\n", (int)i);
            failed = 1;
        }
    }
    return failed;
}

#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
static int wb_compare_crlnumber_failures(void)
{
    CRL_Entry prev;
    CRL_Entry curr;
    int failed = 0;
    int allocation;
    int ret;

    XMEMSET(&prev, 0, sizeof(prev));
    XMEMSET(&curr, 0, sizeof(curr));
    XMEMCPY(prev.crlNumber, "01", 3);
    XMEMCPY(curr.crlNumber, "02", 3);
    if (CompareCRLnumber(&prev, &curr) != MP_LT)
        failed = 1;

    if (mcdc_fmi_init_available()) {
        for (allocation = 1; allocation <= 2; allocation++) {
            mcdc_fmi_arm_init_only(allocation);
            ret = CompareCRLnumber(&prev, &curr);
            mcdc_fmi_disarm();
            if (ret != WC_NO_ERR_TRACE(MP_INIT_E))
                failed = 1;
        }
    }
#if defined(WOLFSSL_SMALL_STACK) && defined(WOLFSSL_SP_MATH_ALL) && \
    !defined(MCDC_FA_UNAVAILABLE)
    mcdc_fa_install();
    for (allocation = 1; allocation <= 2; allocation++) {
        mcdc_fa_arm_only(allocation);
        ret = CompareCRLnumber(&prev, &curr);
        mcdc_fa_disarm();
        if (ret != WC_NO_ERR_TRACE(MEMORY_E))
            failed = 1;
    }
    mcdc_fa_restore();
#endif
    return failed;
}
#endif

/* ---------------------------------------------------------- CrlNumberToBin */
/* `if (len == 0 || sz > CRL_MAX_NUM_SZ)` -- crlNumber in a CRL_Entry is sized
 * for CRL_MAX_NUM_SZ bytes, so a longer one only comes from a direct call. */
#if defined(OPENSSL_EXTRA) && !defined(NO_ASN_TIME) && \
    defined(WOLFSSL_CERT_GEN)
static int wb_crl_number_to_bin(void)
{
    char hex[CRL_MAX_NUM_HEX_STR_SZ + 1];
    byte out[CRL_MAX_NUM_SZ];
    word32 outSz = 0;
    int failed = 0;

    XMEMSET(hex, '1', sizeof(hex));
    hex[sizeof(hex) - 1] = '\0';
    if (CrlNumberToBin(hex, out, &outSz) != WC_NO_ERR_TRACE(BAD_STATE_E))
        failed = 1;
    hex[sizeof(hex) - 2] = '\0';
    if (CrlNumberToBin(hex, out, &outSz) != WOLFSSL_SUCCESS ||
            outSz != CRL_MAX_NUM_SZ)
        failed = 1;
    if (CrlNumberToBin("", out, &outSz) != WC_NO_ERR_TRACE(BAD_STATE_E))
        failed = 1;
    return failed;
}
#endif

/* ------------------------------------------------------- FindRevokedSerial */
/* `if (rc->serialSz == serialSz && XMEMCMP(rc->serial, serial, serialSz) == 0)`
 * -- both operands need a pair, and the second is only reachable when the
 * first is true. A real revocation check compares a certificate's serial
 * against a parsed list, so "same length, different bytes" is the interesting
 * case and the one a caller cannot arrange. */
static void wb_find_revoked(void)
{
    RevokedCert rc;
    byte serial[4];
    size_t i;

    static const struct { int rcSz; byte rcByte; int qSz; byte qByte;
                          const char* what; } rows[] = {
        { 4, 0xAA, 4, 0xAA, "same length, same bytes: revoked" },
        { 4, 0xAA, 4, 0xBB, "same length, different bytes" },
        { 3, 0xAA, 4, 0xAA, "different length" },
        { 4, 0xAA, 0, 0xAA, "zero-length query" },
    };

    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        XMEMSET(&rc, 0, sizeof(rc));
        rc.serialSz = rows[i].rcSz;
        XMEMSET(rc.serialNumber, rows[i].rcByte, sizeof(rc.serialNumber) < 4 ?
                sizeof(rc.serialNumber) : 4);
        rc.next = NULL;
        XMEMSET(serial, rows[i].qByte, sizeof(serial));
        WB_NOTE(FindRevokedSerial(&rc, serial, rows[i].qSz, NULL, 1));
    }
}

/* ----------------------------------------------------------- BufferStoreCRL */
/* `if (ent == NULL || tbs == NULL || tbsSz == 0 || sig == NULL || sigSz == 0)`
 * -- five operands, and every one of them is false for any entry the parser
 * produced, because the parser rejects a CRL that is missing either field.
 * The entry is linked in by hand and unlinked before teardown: FreeCRL walks
 * and frees crlList, so a stack node left on the list is a use-after-return.
 * That mistake crashed an earlier fixture in this campaign. */
static void wb_buffer_store(WOLFSSL_CERT_MANAGER* cm)
{
    static byte tbs[8] = { 0x30, 0x06, 0, 0, 0, 0, 0, 0 };
    static byte sig[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    CRL_Entry ent;
    WOLFSSL_CRL crl;
    byte out[512];
    long outSz;
    size_t i;

    /* one row per operand of the guard, then the row where all five hold */
    static const struct { int haveTbs; int tbsSz; int haveSig; int sigSz;
                          const char* what; } rows[] = {
        { 0, 8, 1, 8, "no toBeSigned" },
        { 1, 0, 1, 8, "toBeSigned length zero" },
        { 1, 8, 0, 8, "no signature" },
        { 1, 8, 1, 0, "signature length zero" },
        { 1, 8, 1, 8, "complete: the accepting partner" },
    };

    if (InitCRL(&crl, cm) != 0) {
        printf("crl white-box: InitCRL failed, skipping BufferStoreCRL\n");
        return;
    }

    /* the empty list: `ent == NULL`, the first operand */
    outSz = (long)sizeof(out);
    WB_NOTE(BufferStoreCRL(&crl, out, &outSz, WOLFSSL_FILETYPE_ASN1));

    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        XMEMSET(&ent, 0, sizeof(ent));
        ent.toBeSigned  = rows[i].haveTbs ? tbs : NULL;
        ent.tbsSz       = rows[i].tbsSz;
        ent.signature   = rows[i].haveSig ? sig : NULL;
        ent.signatureSz = (word32)rows[i].sigSz;
        ent.signatureOID = CTC_SHA256wRSA;
        ent.next = NULL;
        crl.crlList = &ent;

        outSz = (long)sizeof(out);
        WB_NOTE(BufferStoreCRL(&crl, out, &outSz, WOLFSSL_FILETYPE_ASN1));
        /* and the PEM arm, which encodes the same entry differently */
        outSz = (long)sizeof(out);
        WB_NOTE(BufferStoreCRL(&crl, out, &outSz, WOLFSSL_FILETYPE_PEM));
        /* an unknown type, so neither arm is taken */
        outSz = (long)sizeof(out);
        WB_NOTE(BufferStoreCRL(&crl, out, &outSz, -1));
    }

    /* unlink before FreeCRL, or teardown frees a stack object */
    crl.crlList = NULL;
    FreeCRL(&crl, 0);
}

#if defined(WC_RSA_PSS) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
static int wb_store_crl_params(WOLFSSL_CERT_MANAGER* cm)
{
    byte tbs[] = { 0x30, 0x00 };
    byte sig[] = { 0x01 };
    byte params[] = { 0x30, 0x00 }; /* RSA-PSS defaults */
    static const int formats[] = {
        WOLFSSL_FILETYPE_ASN1,
#ifdef WOLFSSL_DER_TO_PEM
        WOLFSSL_FILETYPE_PEM,
#endif
    };
    WOLFSSL_CRL crl;
    CRL_Entry entry;
    byte out[256];
    long outSz;
    int failed = 0;
    size_t i;
    size_t j;

    if (InitCRL(&crl, cm) != 0)
        return 1;
    XMEMSET(&entry, 0, sizeof(entry));
    entry.toBeSigned = tbs;
    entry.tbsSz = sizeof(tbs);
    entry.signature = sig;
    entry.signatureSz = sizeof(sig);
    entry.signatureOID = CTC_RSASSAPSS;
    crl.crlList = &entry;

    /* Exercise pointer and length independently in each encoder. */
    for (i = 0; i < sizeof(formats) / sizeof(formats[0]); i++) {
        for (j = 0; j < 3; j++) {
            entry.sigParams = j == 0 ? NULL : params;
            entry.sigParamsSz = j == 1 ? 0 : sizeof(params);
            outSz = sizeof(out);
            if (BufferStoreCRL(&crl, out, &outSz, formats[i]) !=
                    WOLFSSL_SUCCESS || outSz <= 0) {
                failed = 1;
            }
        }
    }
    crl.crlList = NULL;
    FreeCRL(&crl, 0);
    return failed;
}
#endif

/* ----------------------------------------------------------------- LoadCRL */
/* `if (crl == NULL || path == NULL)`, and inside the directory walk the
 * ".der"/".pem" suffix test and the per-file load result. The public entry
 * points always pass a non-NULL pair, and the suffix test only has a false
 * case if the directory contains a file that is neither. */
static void wb_load_crl(WOLFSSL_CERT_MANAGER* cm)
{
    WOLFSSL_CRL crl;

    WB_NOTE(LoadCRL(NULL, "certs/crl", WOLFSSL_FILETYPE_PEM, 0));

    if (InitCRL(&crl, cm) != 0) {
        printf("crl white-box: InitCRL failed, skipping LoadCRL\n");
        return;
    }
    WB_NOTE(LoadCRL(&crl, NULL, WOLFSSL_FILETYPE_PEM, 0));
    /* certs/crl holds .pem, .der and .revoked files, so the suffix test gets
     * both outcomes from one directory. */
    WB_NOTE(LoadCRL(&crl, "certs/crl", WOLFSSL_FILETYPE_PEM, 0));
    WB_NOTE(LoadCRL(&crl, "certs/crl", WOLFSSL_FILETYPE_ASN1, 0));
    WB_NOTE(LoadCRL(&crl, "certs/crl/does-not-exist", WOLFSSL_FILETYPE_PEM, 0));
    FreeCRL(&crl, 0);
}


/* ------------------------------------------------------------- StoreCRL

 * `if (crl == NULL || path == NULL)` -- two operands, and every in-tree
 * caller reaches StoreCRL only after the CRL and the path have already been
 * validated by the public entry point above it, so neither operand ever takes
 * its true value. Called directly, both do.
 *
 * The accepting partner writes to a path under the build directory and
 * removes it again, so the vector leaves nothing behind. */
static void wb_store_crl(WOLFSSL_CERT_MANAGER* cm)
{
    WOLFSSL_CRL crl;
    const char* out = "test-store-crl.tmp";

    /* operand 0: no CRL object */
    WB_NOTE(StoreCRL(NULL, out, WOLFSSL_FILETYPE_ASN1));

    if (InitCRL(&crl, cm) != 0) {
        printf("crl white-box: InitCRL failed, skipping StoreCRL\n");
        return;
    }
    /* operand 1: a CRL object but no path */
    WB_NOTE(StoreCRL(&crl, NULL, WOLFSSL_FILETYPE_ASN1));
    /* both valid: the shared partner. The list is empty so the store itself
     * fails further down, which is fine -- the guard under test is above it. */
    WB_NOTE(StoreCRL(&crl, out, WOLFSSL_FILETYPE_ASN1));
    WB_NOTE(StoreCRL(&crl, out, WOLFSSL_FILETYPE_PEM));

    FreeCRL(&crl, 0);
    (void)remove(out);
}

#if !defined(NO_SKID) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
static int wb_select_crl_signer(WOLFSSL_CERT_MANAGER* cm)
{
    static const struct {
        byte useTable;
        byte useExtra;
        byte issuer;
        byte hasAkid;
        byte akid;
        int found;
    } cases[] = {
        { 1, 0, 1, 1, 0, 0 }, /* key ID matches but issuer name differs */
        { 1, 0, 0, 1, 0, 1 }, /* both match */
        { 1, 0, 0, 1, 1, 0 }, /* name alone cannot override a wrong AKID */
        { 1, 1, 0, 0, 0, 1 }, /* a table match takes precedence */
        { 0, 0, 0, 0, 0, 0 }, /* no extra signer */
        { 0, 1, 1, 1, 1, 0 }, /* extra signer has a different name */
        { 0, 1, 0, 0, 0, 1 }, /* no AKID required */
        { 0, 1, 0, 1, 0, 1 }, /* matching extra signer */
        { 0, 1, 0, 1, 1, 0 }  /* extra signer's key ID differs */
    };
    Signer tableSigner;
    Signer extraSigner;
    Signer* original = cm->caTable[0];
    CRL_Entry entry;
    int failed = 0;
    size_t i;

    XMEMSET(&tableSigner, 0, sizeof(tableSigner));
    XMEMSET(&extraSigner, 0, sizeof(extraSigner));
    tableSigner.keyUsage = KEYUSE_CRL_SIGN;
    extraSigner.keyUsage = KEYUSE_CRL_SIGN;

    /* An all-zero key ID hashes to bucket zero. Candidates are permitted to
     * sign CRLs but the entry has no signature, so a selected candidate
     * reaches ASN_PARSE_E. No selected candidate gives NO_SIGNER. */
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int expected = cases[i].found ? WC_NO_ERR_TRACE(ASN_PARSE_E) :
                                       WC_NO_ERR_TRACE(ASN_CRL_NO_SIGNER_E);
        int ret;

        XMEMSET(&entry, 0, sizeof(entry));
        entry.issuerHash[0] = cases[i].issuer;
        entry.extAuthKeyIdSet = cases[i].hasAkid;
        entry.extAuthKeyId[0] = cases[i].akid;
        cm->caTable[0] = cases[i].useTable ? &tableSigner : NULL;
        /* cacheResult stays 0. This case checks signer selection. */
        ret = VerifyCRLE(cm->crl, &entry, cm,
            cases[i].useExtra ? &extraSigner : NULL, 0);
        if (ret != expected) {
            printf("crl white-box: signer case %u returned %d\n",
                   (unsigned)i, ret);
            failed = 1;
        }
    }
    cm->caTable[0] = original;
    return failed;
}
#endif

#if !defined(NO_FILESYSTEM) && !defined(NO_RSA) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
static int wb_reject_unverified_crl(void)
{
    WOLFSSL_CERT_MANAGER* cm = NULL;
    static const char* oldPath = "certs/crl/crl_reason.pem";
    static const char* newPath = "certs/crl/crl.der";
    byte der[1024];
    long derSz;
    int failed = 1;
    XFILE file;

    file = XFOPEN(newPath, "rb");
    if (file == XBADFILE)
        goto done;
    derSz = (long)XFREAD(der, 1, sizeof(der), file);
    XFCLOSE(file);
    if (derSz <= 0 || (size_t)derSz == sizeof(der))
        goto done;
    cm = wolfSSL_CertManagerNew();
    if (cm == NULL ||
        wolfSSL_CertManagerLoadCA(cm, "certs/ca-cert.pem", NULL) !=
            WOLFSSL_SUCCESS ||
        wolfSSL_CertManagerLoadCRLFile(cm, oldPath, WOLFSSL_FILETYPE_PEM) !=
            WOLFSSL_SUCCESS ||
        wolfSSL_CertManagerLoadCRLFile(cm, oldPath, WOLFSSL_FILETYPE_PEM) !=
            WC_NO_ERR_TRACE(DUPE_ENTRY_E) ||
        wolfSSL_CertManagerUnloadCAs(cm) != WOLFSSL_SUCCESS) {
        goto done;
    }

    /* Both fixtures name the same issuer, and the incoming CRL has a higher
     * number. Removing the signer prevents that CRL from being verified. */
    if (BufferLoadCRL(cm->crl, der, derSz, WOLFSSL_FILETYPE_ASN1,
            NO_VERIFY) != WC_NO_ERR_TRACE(DUPE_ENTRY_E)) {
        goto done;
    }

    /* A higher-numbered unverified CRL can replace an unverified entry. */
    if (wolfSSL_CertManagerFreeCRL(cm) != WOLFSSL_SUCCESS ||
        wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK) != WOLFSSL_SUCCESS ||
        ProcessFile(NULL, oldPath, WOLFSSL_FILETYPE_PEM, CRL_TYPE, NULL, 0,
            cm->crl, NO_VERIFY) != WOLFSSL_SUCCESS ||
        cm->crl->crlList == NULL || cm->crl->crlList->verified != 0 ||
        BufferLoadCRL(cm->crl, der, derSz, WOLFSSL_FILETYPE_ASN1, NO_VERIFY) !=
            WOLFSSL_SUCCESS ||
        cm->crl->crlList == NULL || cm->crl->crlList->verified != 0 ||
        cm->crl->crlList->next != NULL ||
        BufferLoadCRL(cm->crl, der, derSz, WOLFSSL_FILETYPE_ASN1, NO_VERIFY) !=
            WC_NO_ERR_TRACE(DUPE_ENTRY_E)) {
        goto done;
    }
    /* An equal-number verified CRL must not evict the pending entry
     * on an operational failure during stored-entry verification. */
    if (wolfSSL_CertManagerLoadCA(cm, "certs/ca-cert.pem", NULL) !=
            WOLFSSL_SUCCESS)
        goto done;
    {
        static const int errors[] = { MP_MEM, BAD_MUTEX_E, MEMORY_E,
            WC_PENDING_E, BAD_STATE_E };
        CRL_Entry* pending = cm->crl->crlList;
        size_t i;

        for (i = 0; i < sizeof(errors) / sizeof(errors[0]); i++) {
            int ret;
            wb_crl_verify_error = errors[i];
            ret = BufferLoadCRL(cm->crl, der, derSz, WOLFSSL_FILETYPE_ASN1,
                VERIFY);
            wb_crl_verify_error = 0;
            if (ret != errors[i] || cm->crl->crlList != pending ||
                    pending->verified != 0)
                goto done;
        }
    }
    failed = 0;

done:
    if (cm != NULL)
        wolfSSL_CertManagerFree(cm);
    if (failed)
        puts("crl white-box: unverified replacement check failed");
    return failed;
}
#endif

/* ---------------------------------------------------------- main */

int main(void)
{
    WOLFSSL_CERT_MANAGER* cm = NULL;
    int failed = 0;

    if (wolfSSL_Init() != WOLFSSL_SUCCESS) {
        printf("crl white-box: wolfSSL_Init failed\n");
        goto done;
    }
    cm = wolfSSL_CertManagerNew();
    if (cm == NULL) {
        printf("crl white-box: CertManagerNew failed\n");
        goto done;
    }
    if (wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK)
            != WOLFSSL_SUCCESS) {
        printf("crl white-box: EnableCRL failed\n");
        goto done;
    }
    if (cm->crl == NULL) {
        printf("crl white-box: no CRL context after EnableCRL\n");
        goto done;
    }

    wb_check_cert_crl_ex(cm);
    wb_missing_crl_callbacks(cm);
    wb_buffer_load_store(cm);

    wb_compare_crlnumber();
    if (wb_compare_crl_lastdate())
        failed = 1;
#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (wb_compare_crlnumber_failures()) {
        puts("crl white-box: CRL number comparison failure cases failed");
        failed = 1;
    }
#endif
#if !defined(NO_SKID) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (wb_select_crl_signer(cm))
        failed = 1;
#endif
#if !defined(NO_FILESYSTEM) && !defined(NO_RSA) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (wb_reject_unverified_crl())
        failed = 1;
#endif
#if defined(OPENSSL_EXTRA) && !defined(NO_ASN_TIME) && \
    defined(WOLFSSL_CERT_GEN)
    if (wb_crl_number_to_bin()) {
        puts("crl white-box: CRL number conversion cases failed");
        failed = 1;
    }
#endif
    wb_find_revoked();
    wb_buffer_store(cm);
#if defined(WC_RSA_PSS) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (wb_store_crl_params(cm)) {
        puts("crl white-box: CRL signature parameters could not be stored");
        failed = 1;
    }
#endif
    wb_load_crl(cm);
    wb_store_crl(cm);

    printf("crl white-box: %d vectors driven\n", g_checks);
    /* Smoke checks the marker. The MC/DC runner keeps the profile. */
    printf("done (%s)\n", failed ? "with failures" : "ok");

done:
    if (cm != NULL)
        wolfSSL_CertManagerFree(cm);
    wolfSSL_Cleanup();
    return 0;
}

#else /* not (HAVE_CRL && certs && !WOLFCRYPT_ONLY) */

int main(void)
{
    printf("crl white-box: skipped (needs HAVE_CRL, certs, and not WOLFCRYPT_ONLY)\n");
    return 0;
}

#endif
