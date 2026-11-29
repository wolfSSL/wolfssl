# Wycheproof test vectors

These files run the [Project Wycheproof](https://github.com/C2SP/wycheproof)
test vectors against wolfCrypt. Wycheproof collects vectors for known
attacks and edge cases: invalid curve points, signature malleability,
Bleichenbacher-style padding oracles, counter overflows, boundary key and
nonce sizes, and many more.

The vectors are not part of this repository. The
[Wycheproof workflow](../../.github/workflows/wycheproof.yml) fetches them at a
pinned commit (`WYCHEPROOF_REF`) and runs them on every pull request, in an
assembly build and a `--disable-asm` build.

## Files

| File | Purpose |
|---|---|
| `wycheproof_driver.c` | Small C program linked with wolfSSL. It reads one operation per line on stdin (`AEAD AES-GCM D <key> <iv> ...`, hex arguments) and calls the public wolfCrypt API. |
| `wycheproof.py` | Reads the vector files, sends each test to the driver and checks the outcome. Python 3 standard library only. |
| `expected_failures.txt` | Known deviations, each with its reason and issue. |
| `run.sh` | Builds the driver against the current build tree and runs everything. |

## Running locally

```sh
git clone https://github.com/C2SP/wycheproof.git ../wycheproof

./autogen.sh
./configure CFLAGS="-DWOLFSSL_PUBLIC_MP" <WYCHEPROOF_CONFIG>
make -j
tests/wycheproof/run.sh ../wycheproof/testvectors_v1
```

`<WYCHEPROOF_CONFIG>` is the option list in the workflow. A smaller build
also works: algorithms that are not compiled in are reported as not run
rather than failed (the deviation list assumes the full build, though).

Useful runner options, after the vector directory:

- `-k 'ecdsa_*'`: only run the files matching a glob
- `-v`: list every failing test, and the files that are not run
- `--write-failures FILE`: write all current failures in the
  `expected_failures.txt` format, to review and merge by hand

## How results are judged

Every Wycheproof test has a `result`:

- `valid`: wolfCrypt must accept it **and** produce the expected output (for
  ciphers, both decryption and encryption are checked)
- `invalid`: wolfCrypt must reject it
- `acceptable`: either outcome passes; for example X25519 public keys on the
  twist, or ECDH with a compressed point

The run fails if a test fails and is not listed in `expected_failures.txt`,
and also if a listed test passes, so that the list does not go stale: when a
fix lands, remove its entry in the same pull request. An entry that only
holds for some builds starts with a tag, such as `[asm]`, and applies when
the runner is given `--tag asm`; CI passes the name of each build.

The driver calls only public APIs, as an application would. Where wolfCrypt
has no API for exactly what a vector tests, the driver uses the closest one
and says so in a comment:

- Camellia-CBC with PKCS#7 padding: the padding is done in the driver, as
  wolfCrypt only has the unpadded mode. AES-CBC padding goes through the EVP
  layer.
- DSA DER signatures are decoded with `wc_ecc_sig_to_rs`, as `wc_DsaVerify`
  takes raw `r || s`.
- RSA PKCS#1 v1.5 signatures are checked the way wolfSSL's TLS code checks
  them: `wc_RsaSSL_VerifyInline`, then a comparison with
  `wc_EncodeSignature` of the digest.

## What is not run

Whole files are skipped, with the reason printed at the end of the run, when
wolfCrypt does not implement the algorithm (AEGIS, ARIA, SEED, SM4, MORUS,
AES-GCM-SIV, AES-KWP, FF1, VMAC, BLS, Ristretto, binary curves, multi-prime
RSA, ...), or when the vector tests something outside the library:
JSON Web Keys, Bitcoin's low-S rule, and PBES2 with raw parameters (PBKDF2
and AES-CBC are tested on their own). HPKE encapsulation vectors need a
deterministic ephemeral key, which the API does not offer; decryption is
tested.

Inside the files that run, single tests are skipped when the build lacks
what they need, such as a curve (secp160r1/r2/k1 and secp224k1 are not
available with `FP_ECC`, which `--enable-all` turns on), RSA-PSS with
SHAKE, HPKE with ML-KEM or ChaCha20, or an XChaCha20 counter above 32 bits
(the API takes a `word32`).

## Updating the vectors

Move `WYCHEPROOF_REF` in the workflow to a newer Wycheproof commit. If new
vectors fail, the pull request that moves the pin shows them: fix the issue,
or add the tests to `expected_failures.txt` with the reason and an issue
link.
