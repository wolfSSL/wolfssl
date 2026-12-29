# tests/unit-mcdc - white-box MC/DC supplements

This directory holds small, standalone white-box programs that raise **MC/DC**
(Modified Condition/Decision Coverage) on wolfcrypt/wolfssl source files by
reaching decisions that are **structurally unreachable from the public API**.

These are **not** part of the wolfSSL build and are **not** registered in
`tests/api`. They exist for the external ISO 26262 per-module coverage suite
in `iso26262/mcdc-per-module/`. Nothing here changes library behaviour.

## Local check

`mcdc-measure.sh` measures MC/DC locally the way the CI job does, for one
configuration and the tests you name:

    tests/unit-mcdc/mcdc-measure.sh -t "tests/unit.test --group aes" \
        -w tests/unit-mcdc/test_aes_whitebox.c wolfcrypt/src/aes.c

It builds the working tree with clang coverage instrumentation (cached per
configuration in `~/.cache/wolfssl-mcdc`), runs the tests and white-boxes and
prints the conditions not covered per file. `-h` lists the options.

Use `-W` with one or more `-w` arguments to run just those drivers. With
`-o DIR`, choose a new directory under an existing parent. After all tests
pass, the script saves the main test profile as `main.json` (unless using
`-W`) and each white-box profile as `<driver>.json`. Set `MCDC_JOBS` to
limit the number of parallel make jobs.

The signature wrapper propagates `MP_WOULDBLOCK` from RSA and ECC verification
only with nonblocking keys. Run the existing public tests on the C backend
with the low-memory RSA path required by nonblocking SP.

    tests/unit-mcdc/mcdc-measure.sh \
        -c '--enable-sp=yes,nonblock --disable-sp-asm --enable-rsa=nonblock --enable-ecc=nonblock CPPFLAGS=-DRSA_LOW_MEM' \
        -t 'tests/unit.test --no-wc --group signature' \
        -t wolfcrypt/test/testwolfcrypt \
        -w tests/unit-mcdc/test_signature_whitebox.c wolfcrypt/src/signature.c

Use `-c '--enable-staticmemory'` with `--group memory --group port` to run the
public fixed and shared IO pool tests. On x86-64 use `-c '--enable-intelasm'`
with `--group sha512` and `-w tests/unit-mcdc/test_sha512_whitebox.c` for the
multi-block transform error path.

## Why a separate module

The `tests/api` suite drives each source file through its *public* API. A handful
of decision conditions live in `WOLFSSL_LOCAL` (link-local) or file-`static`
helpers whose "impossible" operand combinations every public caller rejects
*before* the helper runs (e.g. a `size != 0` argument paired with a `NULL`
pointer, which every `wc_*` entry point turns into `BAD_FUNC_ARG`). Such a
condition's MC/DC independence pair can never be demonstrated from the API
without editing library source.

A white-box program compiles the `.c` file in directly (`#include`), so the
static/local helpers are in scope, and calls them with **both halves of each
MC/DC independence pair** in the same binary.

## How coverage is combined

llvm-cov computes MC/DC independence **per binary**. The suite's
`aggregate.sh` unions the "independence shown" bit **across binaries by source
`line:col`**. So each pair must be completed *within the white-box binary
itself* - it does not lean on the API tests to supply the other half. The
white-box result is unioned in as an extra `"<variant>_wb"` ledger row, one per
build variant, exactly like any other variant.

## Build contract

The external harness builds each file via `#include` with the **exact**
compile flags the instrumented library used for that translation unit (captured
from the real `libtool` command - struct layout and backend selection depend on
`-DHAVE___UINT128_T`, `user_settings.h`, `-DWOLFSSL_TEST_STATIC_BUILD`, ...), then
links against that variant's `libwolfssl.a` **with the file's own object
removed** (the white-box TU supplies the single, instrumented definition). The
binary is run, exported with `llvm-cov export`, and its `aes.c` MC/DC is unioned
by `line:col`. Any failure in this path is best-effort: it logs a skip and never
affects the API variant's own coverage row.

## Files

| file | target source | reaches |
|---|---|---|
| `test_aes_whitebox.c` | `wolfcrypt/src/aes.c` | `GHASH` / `GHASH_UPDATE` internal `ptr != NULL` guards (Class 1, 13 conds) and `_AesNew_common` cross-argument `BAD_FUNC_ARG` checks (Class 2, 6 conds) |
| `test_curve448_whitebox.c` | `wolfcrypt/src/curve448.c` | software backend errors in the generic and shared-secret APIs |
| `test_x509_whitebox.c` | `src/x509.c`, `src/ssl_api_cert.c` | PEM output slots, directory names, certificate and CRL extensions, peer chain state |
| `test_ssl_sess_whitebox.c` | `src/ssl_sess.c`, `src/ssl.c` | session helpers and cipher list validation |

For the `ssl_api` campaign, add the following arguments to
`mcdc-measure.sh` alongside the API tests. The driver includes `src/ssl.c`
so that both files use the same private helpers as the library.

```sh
-w tests/unit-mcdc/test_x509_whitebox.c src/x509.c src/ssl_api_cert.c
```

In the `curve448` campaign use `-w tests/unit-mcdc/test_curve448_whitebox.c`
with the Curve448 group and `wolfcrypt/test/testwolfcrypt`. The two drivers
above for X.509 and Curve448 need entries in the external campaign registry.
Include `src/ssl.c` among the measured files for the session driver to pick
up the cipher list cases.

The Curve25519 RNG lifecycle test requires a build with
`WOLFSSL_CURVE25519_BLINDING`, such as `--enable-all --disable-intelasm`.
The ChaCha20-Poly1305 fused error tests need an AVX-512 IFMA build and
matching CPU support. The additional domain matching cases run with
`CPPFLAGS=-DWOLFSSL_ALLOW_PARTIAL_WILDCARDS`.

### Additional configurations for AES, random number generation and fast math

Exercise the AES key callback and the cached DRBG hash state in separate
builds. The fast math case uses `WOLFSSL_PUBLIC_MP` for the public comparison
test and `--enable-lowresource` for the reduced ECC result capacity.
Run these commands from the repository root.

```sh
tests/unit-mcdc/mcdc-measure.sh \
    -c '--enable-all CPPFLAGS=-DWOLF_CRYPTO_CB_AES_SETKEY' \
    -t 'tests/unit.test --no-wc --group aes' -t wolfcrypt/test/testwolfcrypt \
    -w tests/unit-mcdc/test_aes_whitebox.c wolfcrypt/src/aes.c

tests/unit-mcdc/mcdc-measure.sh \
    -c '--enable-all --enable-smallstackcache CPPFLAGS=-DWC_RNG_AUTO_LOCK_DEFAULT_OFF' \
    -t 'tests/unit.test --no-wc --group random' -t wolfcrypt/test/testwolfcrypt \
    -w tests/unit-mcdc/test_random_whitebox.c \
    -w tests/unit-mcdc/test_random_fault_whitebox.c wolfcrypt/src/random.c

tests/unit-mcdc/mcdc-measure.sh \
    -c '--enable-fastmath --enable-lowresource --enable-keygen CPPFLAGS=-DWOLFSSL_PUBLIC_MP' \
    -t 'tests/unit.test --no-wc --group wolfmath' -t wolfcrypt/test/testwolfcrypt \
    -w tests/unit-mcdc/test_tfm_whitebox.c \
    -w tests/unit-mcdc/test_tfm_fault_whitebox.c wolfcrypt/src/tfm.c
```

## ASIL-D deviation review

[`deviations.json`](deviations.json) contains supplemental proposals for
weekly build 73 at the source commit recorded in `_meta.source_commit`.
Each entry identifies one uncovered operand by file and
`startLine:startColumn:endLine:endColumn:zeroBasedCondition`. The note
explains why the operand cannot independently change the decision.

Review each proposal against the source and the current union before
including it in the external campaign. Recheck both the key and its
justification after source changes. In particular, review the zero-valued
failure status in `X509CRLPrintExtensions` before accepting the related
entries. This file has no effect on measurements or the CI gate.

## Host SP coverage

Run the `sp-host-backends` matrix with `-DWOLFSSL_SP_INT_NEGATIVE` for
each x86-64, portable C32, and portable C64 variant to exercise the ECC
ordinate sign checks. Use the same flags in the library, API tests, and
white-box translation units because this flag changes the SP integer layout.

The `sp-math` matrix uses both single-digit and multi-digit odd moduli for
base-2 exponentiation. The allocation-failure driver includes both modulus
sizes in the same executable so MC/DC can pair the generic engine's
Montgomery and non-Montgomery paths.

## Adding a new white-box module

1. Create `test_<file>_whitebox.c` that `#include`s the target `.c` and, in
   `main()`, calls each unreachable helper with both halves of every targeted
   MC/DC pair. Keep every call memory-safe (short-circuits protect NULL derefs);
   surface setup failures as printed skips and **return 0** (a nonzero exit
   makes the harness discard the variant).
2. Register it with the external harness as this module's white-box source;
   its white-box step handles build, link and coverage export.
3. Re-measure the module and confirm the targeted `line:col` keys no longer
   appear among its uncovered conditions.

## ARM SP ECC range checks

The `sp-arm-lanes` campaign runs AArch64, ARM32, Thumb-2, and Cortex-M.
Include a build with `-DWOLFSSL_SP_INT_NEGATIVE` in each lane to measure
both sides of the signed-coordinate checks. Apply the flag to the library,
API tests, and white-box drivers because it changes the SP integer layout.
The three QEMU lanes run the ECC API group and the SP white-box drivers.
The Cortex-M firmware runs the wolfCrypt tests and the SP constructor
driver, with separate builds for the crafted and allocation-failure drivers.
