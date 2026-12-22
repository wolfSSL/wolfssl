/* Build the static certman tests with
 * CFLAGS="-include $PWD/tests/api/test_crl_date.h" to accept a test-only
 * nextUpdate format. Delegate all other dates to the usual validator. */
#ifndef TEST_CRL_DATE_H
#define TEST_CRL_DATE_H
#define USE_WOLF_VALIDDATE
#define XVALIDATE_DATE(d, f, t, l) \
    (((t) == ASN_AFTER && (f) == ASN_UTC_TIME && (l) >= 13 && \
      (d)[0] == '!') || wc_ValidateDate((d), (f), (t), (l)))
#endif
