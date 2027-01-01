# certs/test/cert-detail/

Hand-mutated DER/PEM fixtures for the certificate verify callback
detail feature (PR #12319), plus the correctly signed certificates and
CRLs the detail tests load.

The tests in `tests/api/test_certman.c` and `tests/api/test_asn.c`
check the expected wolfSSL error for each case. The fixtures include
certificates and CRLs with a modified DER field, signed inputs for
date checks, and certificate chains for TLS verification.

Both the default template parser and the original parser
(`--enable-asn=original`) run the shared cases. The empty serial in
`serial-empty.der` has a template-specific assertion guarded by
`WOLFSSL_ASN_TEMPLATE`.
