# wolfSSL NXP Hardware Acceleration Ports

wolfSSL supports hardware acceleration on NXP DCP, LTC (KSDK), LPC55S69,
SE050, and the QorIQ SEC.

## NXP LPC55S69

The LPC55S69 is a general purpose edge computing device, with dual ARM
Cortex-M33 cores running up to 150 MHz, 640/320 KB internal flash/ram,
TrustZone-M, a DSP accelerator, and extensive cryptographic acceleration.

wolfSSL supports the following hardware acceleration on the LPC55S69:
- TRNG
- HashCrypt (Hash/AES Crypto Engine)
  - AES (128, 192, 256) encrypt/decrypt
    - AES-CBC, AES-ECB, AES-CTR, AES-OFB, AES-CFB
  - SHA-1, SHA-256
- CASPER (Asymmetric Crypto Accelerator)
  - RSA verify/encrypt/decrypt (up to 4096-bit, public key only)

### LPC55S69 Hardware Acceleration Caveats

The following caveats should be noted about the LPC55S69 hardware acceleration:
- AES-CTR mode fails when the counter wraps from all FF's to 0.  User should
ensure this never happens, by properly managing the iv/counter in use.
- RSA acceleration is only supported for public keys.  Private key operations
will use a fully software implementation.
- When the HashCrypt engine is in use for SHA-1 or SHA-256, it must not be
interrupted with another hash request or an AES request.  The hash must be
completed before another operation is requested.  Only one SHA stream exists
at a time, so `NO_WOLFSSL_SHA256_INTERLEAVE` is set and a `wc_Sha256Update()`
after a `wc_Sha256GetHash()` restarts the stream.
- SHA-224 is unavailable when HashCrypt SHA is enabled.
- Hardware access is serialized with the wolfCrypt crypto HW mutex, enabled
automatically.  A threaded build setting `WOLFSSL_CRYPT_HW_MUTEX` to 0 is
rejected at compile time; use `SINGLE_THREADED` instead.  Being a software
mutex it does not arbitrate between the two cores -- do not drive either
accelerator from both.

### wolfSSL LPC55S69 Hardware Acceleration Enable

To enable only the TRNG, define the following symbol:

**`WOLFSSL_NXP_RNG_1`**

To enable all LPC55S69 hardware acceleration, including the TRNG,
define the following symbol:

**`WOLFSSL_NXP_LPC55S6X`**

NOTE: Both can be defined with no problem.

### LPC55S69 Hardware PUF

To enable the hardware PUF (SRAM PUF) port, define the following symbol and
build `wolfcrypt/src/port/nxp/hwpuf_port.c` along with the MCUXpresso
`fsl_puf.c` driver:

**`WOLFSSL_NXP_HWPUF`**

This is not enabled by `WOLFSSL_NXP_LPC55S6X`. The API is declared in
`wolfssl/wolfcrypt/port/nxp/hwpuf_port.h`:

- Provisioning (once per device):
  `nxp_hwpuf_Init` -> `nxp_hwpuf_Enroll` (store the activation code) ->
  `nxp_hwpuf_Deinit` -> `nxp_hwpuf_Init` -> `nxp_hwpuf_Start` ->
  `nxp_hwpuf_GenerateKey` (store the key code(s))
- Normal boot:
  `nxp_hwpuf_Init` -> `nxp_hwpuf_Start` -> `nxp_hwpuf_GetKey`
- `nxp_hwpuf_Zeroize` wipes PUF state and deinitializes the PUF; call
  `nxp_hwpuf_Init` before further use (no separate `nxp_hwpuf_Deinit` needed).

Key index 0, which the PUF delivers only over the hardware bus to the AES
engine, is not supported: `nxp_hwpuf_GenerateKey()` and `nxp_hwpuf_GetKey()`
reject it. Use key indices 1 to 15.

## NXP SE050

For details on wolfSSL integration with NXP SE050,
see [README_SE050.md](./README_SE050.md).

## NXP QorIQ SEC

The SEC is the security engine on NXP's QorIQ PowerPC T-series parts. It
shares the CAAM descriptor architecture used by the i.MX parts, but this is a
separate, self-contained port under `wolfcrypt/src/port/nxp/`; it does not
build any of `wolfcrypt/src/port/caam/`.

### Supported hardware

Verified on real silicon:

| Part | Board | SEC | Era | CCSRBAR |
|---|---|---|---|---|
| T2080E rev 1.1 | Curtiss-Wright VPX3-152 | 5.2 | 6 | `0xEF000000` |
| T1040E rev 1.1 | NXP T1040D4RDB | 5.0 | 6 | `0xFE000000` |

Both place the SEC at `CCSRBAR + 0x300000` with four job rings at `+0x1000`,
`+0x2000`, `+0x3000` and `+0x4000`, and both declare `fsl,sec-v4.0`
compatibility, so one driver covers them. They differ only in instance counts
and PKHA version, which affect throughput rather than the programming model:

| | T2080 | T1040 |
|---|---|---|
| Job rings / DECOs | 4 / 4 | 4 / 2 |
| AESA / MDHA units | 4 / 4 | 2 / 2 |
| RNG / PKHA units | 1 / 1 | 1 / 1 |
| PKHA version | 2 | 1 |

Note the device trees for both parts declare `fsl,sec-era = <5>`, but the
`CCBVID` register reports era 6 on both. The driver trusts the register.

#### The "E" suffix matters

QorIQ parts ship in security-enabled and security-disabled orderable
variants. A part without the SEC has no engine to talk to. `wc_SecQoriqInit()`
checks this at run time from the SVR (bit `0x80000`) and returns
`NOT_COMPILED_IN` on a non-E part rather than touching the block. U-Boot
prints the same thing as a trailing `E` on the CPU name, for example
`CPU0: T2080E`.

### What is accelerated

| Algorithm | Status |
|---|---|
| AES-CBC, AES-CTR, AES-ECB (128/192/256) | Supported |
| AES-GCM, including AAD | Supported with a 12 byte IV and a full 16 byte tag; engine checks the tag on decrypt |
| ECDSA sign and verify | Supported on any prime curve wolfCrypt carries, up to 1023 bits |
| ECDH shared secret | Supported on the same curves |
| RSA public and private operations | Supported up to 4096 bit, private key form 1 (d and n) |
| Finite field DH key agreement | Supported on the fixed FFDHE groups, via the same modular exponentiation |
| SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, MD5 | Driver API only, see below |
| RNG4 | Supported, seeds the wolfCrypt DRBG |
| DES/3DES, HMAC, CMAC, XTS, CCM | Not implemented yet |

Everything not implemented returns `CRYPTOCB_UNAVAILABLE`, so wolfCrypt falls
back to software. An unimplemented algorithm is a performance question, never
a correctness one.

#### Public key passes the curve parameters explicitly

The i.MX CAAM parts let a descriptor name one of a handful of built-in curves
with a small index (ECDSEL) instead of carrying the domain parameters, and
wolfSSL's i.MX port uses that. **It does not work on the QorIQ parts tested
here.** Every flag position in bits 25:17 of the protocol block, combined with
every curve index 0 to 31, is refused with DECO error `0x82`. So is the
"message representative is already hashed" flag in the operation's PROTINFO,
which comes back as DECO error `0x81`.

This port therefore supplies the prime, order, base point and curve
coefficients in the descriptor. That costs four extra words and a small
conversion from wolfCrypt's parameter tables, and in exchange it works for
**any prime curve wolfCrypt carries** rather than the five the engine has
built in, Brainpool and the SECP-K1 curves included. The only ceiling is
the PKHA's 1023 bit width.

Two cases fall back to software because the engine cannot express them:

- A key with no public point loaded. wolfCrypt derives one during a software
  verify; the engine has no equivalent, and handing it zeros would produce a
  spurious "bad signature".
- A message representative that reduces to zero. ECDSA is degenerate there
  and the engine refuses it.

Signing draws its per-signature nonce from RNG4 inside the engine, so
`wc_SecQoriqEccSign()` instantiates the RNG if it is not already running.
A descriptor submitted without it fails with CCB error `0x54`, "RNG not
instantiated".

#### RSA and Diffie-Hellman

RSA reaches the callback at `wc_RsaFunction`, which is the raw exponentiation
with padding already applied or not yet stripped, so it maps straight onto the
engine's two RSA protocols. Private key operations use form 1, which takes `d`
and `n` directly; the CRT forms want the prime factors and buy speed this port
does not need to chase yet.

Offloading a private key operation bypasses wolfCrypt's own base blinding.
That blinding exists to protect the *software* modular exponentiation from
timing analysis, and the engine is not the code it defends, but a build that
would rather keep it can leave RSA in software with
`WOLFSSL_SEC_QORIQ_NO_RSA`.

Finite field Diffie-Hellman is that same modular exponentiation with the group
prime as the modulus, so DH offload comes and goes with the RSA half of the
port: a build without RSA (`NO_RSA`, or `WOLFSSL_SEC_QORIQ_NO_RSA`) keeps FFDHE
in software even though the PKHA itself could compute it. Reaching it needed a
new callback hook in wolfCrypt: `WC_PK_TYPE_DH` was in the enum but had no
entry in `wc_CryptoInfo`, no `wc_CryptoCb_Dh()` and no call site in `dh.c`, so
no port could offload DH at all. That hook is part of this work.

Only key agreement is routed, and only over the fixed FFDHE groups. That is
what TLS uses, and it is the whole intended scope: **DH parameter generation
is not supported and will not be**, on the engine or through the callback.
Key generation also stays in software, so the private exponent comes from the
caller's `WC_RNG` rather than from a device.

#### Hashing is not routed through the crypto callback

The driver implements single-shot hashing (`wc_SecQoriqSha256()` and friends)
but does not answer `WC_ALGO_TYPE_HASH`. wolfCrypt calls the device once per
`Update` and again for `Final`, which needs either the streaming descriptor
(class 2 context saved and restored around each call) or `WOLFSSL_HASH_KEEP`
so wolfCrypt accumulates the message and asks once. The hardware supports
streaming; the driver does not implement it yet. Until then hashing through
the normal wolfCrypt API stays in software.

#### RNG feeds the DRBG, it does not replace it

The router answers `WC_ALGO_TYPE_SEED` only. `WC_ALGO_TYPE_RNG` is
deliberately left unhandled so `wc_RNG_GenerateBlock()` keeps running
wolfCrypt's own DRBG, seeded from the SEC through `wc_GenerateSeed()`.
Answering RNG directly would hand callers raw engine output and take
wolfCrypt's DRBG, its reseeding policy and its health checks out of the path.

RNG4 powers up with no DRBG state handle instantiated, and neither U-Boot nor
wolfBoot does it on the boards tested (`RDSTA` reads 0). `wc_SecQoriqRngInit()`
performs the instantiation, retrying with a wider entropy sample (up to and
including the documented maximum delay) if the statistical checks reject the
attempt. It runs exactly once, inside `wc_SecQoriqInit()` before the crypto
callback is registered, because the status check and TRNG programming are not
atomic and must never race a second initialiser; if it fails, hardware
seeding is recorded unavailable and seeding stays with the platform source.

### Building

    ./configure --host=powerpc-linux-gnu CC=powerpc-linux-gnu-gcc \
                --enable-sec-qoriq=baremetal --enable-aesgcm

`--enable-sec-qoriq` selects the environment backend:

- `baremetal` (default) is a flat, identity mapped address space, which is how
  U-Boot and wolfBoot leave the e5500/e6500. DMA memory comes from a static
  pool. This is the tested path.
- `linux` maps the SEC through `/dev/mem`. The engine never DMAs through
  ordinary process pages (they can be migrated or copied-on-write behind any
  `/proc/self/pagemap` snapshot): every job's descriptor and data buffers
  are staged through one pinned, pre-faulted, contiguity-verified bounce
  arena (`SEC_QORIQ_ARENA_SZ`, default 128 KB), and pagemap is consulted
  only for that driver-owned memory, re-verified before each job. It
  initialises on a stock kernel but **does not offload anything on a typical
  36-bit part**; see "The Linux backend on a 36-bit part" below before using
  it.
- `sim` is a host-runnable model of the job ring used by the in-tree tests:
  it runs on any architecture, executes descriptors with wolfCrypt's own
  software crypto, and adds fault injection for the timeout, reset and
  status-decode paths. It exists for `make check` and development, never for
  production.

The same port builds through CMake with
`-DWOLFSSL_SEC_QORIQ=baremetal|linux|sim` (or `yes`, which selects
`baremetal`).

##### The Linux backend on a 36-bit part

Exercised on a T1040D4RDB running the board's stock Linux 3.12. Three things
have to be right before the engine is even reachable, and one of them is
currently a wall:

1. **Use the operating system's view of CCSR.** These parts have a 36-bit
   physical address space, so under Linux CCSR is at `0xF_FE000000`, not the
   `0xFE000000` that bare metal sees. Set `SEC_QORIQ_CCSRBAR_PHYS` (a 64-bit
   value, separate from `SEC_QORIQ_CCSRBAR`) and build with
   `-D_FILE_OFFSET_BITS=64` so `off_t` can carry the mmap offset. Getting this
   wrong maps ordinary DRAM, and `CONFIG_STRICT_DEVMEM` refuses it with
   "Program ... tried to access /dev/mem between fe0e0000->fe0e1000".
2. **Release the job ring from the kernel.** The in-tree `caam` driver claims
   all four rings at boot. Unbind the one this driver uses:
   `echo ffe301000.jr > /sys/bus/platform/drivers/caam_jr/unbind`.
3. **The 4 GB pointer limit stops the offload.** The driver runs the engine in
   32-bit descriptor pointer mode, so it refuses any buffer whose physical
   address does not fit in 32 bits. On a 4 GB board ordinary user pages sit
   well above that (measured: virtual `0x100b4f10` -> physical
   `0x1_EF9C2F10`), so every job is refused, the callback returns
   `CRYPTOCB_UNAVAILABLE`, and software quietly does the work.
   `wolfcrypt_test` therefore passes in full while offloading nothing, and the
   benchmark's HW and SW rows come out identical (RSA-2048 public 790.6 vs
   788.9 ops/s). Making this useful needs either 64-bit descriptor pointer
   mode (`MCFGR[PS]`), or DMA buffers below 4 GB. The second is reachable
   without a kernel driver: boot with `mem=` so Linux stops managing the top
   of DDR, then carve the arena out of that reserved range through
   `/dev/mem`. It is contiguous, it is below the limit, and being outside
   System RAM is also what lets `CONFIG_STRICT_DEVMEM` map it. That costs a
   boot argument rather than a code change, and is how the separate
   `--enable-caam=linux` backend reaches the same engine.

The fallback behaving silently is by design, but it does mean a Linux user has
no signal that nothing is being accelerated. Check the offload counters in
`SecQoriqDev` rather than assuming.

##### Bare metal chain-loaded from U-Boot

The same silent fallback bites on bare metal when the application is loaded by
something that has already brought the CAAM up. wolfBoot never touches the
engine, so an application it starts finds `MCFGR[PS]` at its reset value and
offloads normally. U-Boot does initialise the CAAM, and leaves it in 64-bit
pointer mode: on a T1040D4RDB, `MCFGR` reads `0x000122F1` at the U-Boot prompt.
`wc_SecQoriqInit()` refuses that rather than hand the engine descriptor
pointers it will read as 64-bit, and returns `NOT_COMPILED_IN` (-174), so
everything runs in software.

The distinction matters because the symptom is one line of output:
`QorIQ SEC: init failed (-174), software only` instead of
`QorIQ SEC: enabled`. The test suite passes either way. When measuring or
regression-testing, read the offload counters, and either start the
application from wolfBoot or clear `MCFGR[PS]` before entry.

Enabling the port forces `WOLF_CRYPTO_CB` on. A minimal build that wants to
call the driver API directly without the callback layer can define
`WOLFSSL_SEC_QORIQ_NO_CRYPTOCB`.

#### Configuration macros

| Macro | Default | Meaning |
|---|---|---|
| `SEC_QORIQ_CCSRBAR` | `0xFE000000` | Physical base of the CCSR window. Board and boot-loader specific: the CW VPX3-152 U-Boot relocates it to `0xEF000000`. |
| `SEC_QORIQ_CCSRBAR_PHYS` | `SEC_QORIQ_CCSRBAR` | The same window as the OS sees it, as a 64-bit value. Only the Linux backend uses it. On a 36-bit part CCSR is `0xF_FE000000`. |
| `SEC_QORIQ_JR_INDEX` | 0 | Which of the four job rings to claim. |
| `SEC_QORIQ_RING_SIZE` | 4 | Entries per ring. |
| `SEC_QORIQ_MIN_OFFLOAD_SZ` | 256 | Below this many bytes, AES-CBC/CTR/ECB go to software. See the benchmarks. |
| `SEC_QORIQ_DMA_POOL_SZ` | 8192 | Bare-metal static pool backing the job rings. |
| `SEC_QORIQ_ARENA_SZ` | 131072 | Linux pinned bounce arena. Bounds the largest job, since every descriptor and buffer is staged through it. |
| `WOLFSSL_SEC_QORIQ_DEVID` | `0x53454351` | devId used to select the engine. |
| `WOLFSSL_SEC_QORIQ_NO_PKHA` | undefined | Leave ECDSA and ECDH in software even on a part with a PKHA. |
| `WOLFSSL_SEC_QORIQ_NO_RSA` | undefined | Leave RSA in software, keeping wolfCrypt's base blinding. Also keeps FFDHE in software, which rides the same protocol. |
| `WOLFSSL_SEC_QORIQ_SWAP_REGS` | undefined | Reserved. Defining it is currently a compile error: it would swap MMIO access but not descriptor or ring words, so a little-endian host needs that added first. |

### Verification

`wolfcrypt_test()` passes in full with the engine enabled: **28 tests, zero
failures**, on the CW VPX3-152 (T2080E) bare metal under wolfBoot's test-app.
That run pushed **3,407,201 descriptors** through the job ring.

The port also exposes offload counters on `SecQoriqDev` (`jobCount`,
`cbHashCount` / `cbHashOffload`, `cbCipherCount` / `cbCipherOffload`,
`cbPkCount` / `cbPkOffload`, `cbSeedCount`) so a build can prove what actually
reached the engine rather than inferring it from timings. On the run above:
cipher 3,407,450 seen and 3,407,201 offloaded, hash 343,747 seen and **0
offloaded**, which is exactly what the identical SHA software/hardware rows
below should look like.

### Performance

#### wolfCrypt benchmark, software versus engine

`wolfcrypt/benchmark`, `BENCH_EMBEDDED` (1 KB buffers), on the CW VPX3-152
(T2080E, CPU 1200 MHz). wolfCrypt prints the software and hardware rows from
the same run, so these are directly comparable. MiB/s.

| Algorithm | Software | SEC | Speedup |
|---|---:|---:|---:|
| AES-128-CBC-enc | 21.96 | **122.83** | 5.6x |
| AES-128-CTR | 22.08 | **119.06** | 5.4x |
| AES-128-GCM-enc | 8.07 | **107.42** | 13.3x |
| AES-256-GCM-enc | 6.94 | **102.50** | 14.8x |
| AES-128-GCM-enc-no_AAD | 8.19 | **118.99** | 14.5x |
| AES-256-GCM-enc-no_AAD | 7.19 | **107.20** | 14.9x |
| SHA-256 | 36.83 | 36.31 | not offloaded |
| SHA-384 | 20.25 | 20.09 | not offloaded |

Public key, same run, in operations per second:

| Operation | Software | SEC | Speedup |
|---|---:|---:|---:|
| ECDSA P-256 verify | 49.39 | **591.98** | **12.0x** |
| ECDSA P-256 sign | 89.53 | **785.66** | **8.8x** |
| ECDHE P-256 agree | 100.18 | **803.40** | **8.0x** |

Verify gains the most, which is the right way round: it is the operation a
TLS client performs on every handshake and the slowest of the three in
software. At 1.69 ms against 20.2 ms, certificate chain validation stops being
the dominant cost of a connection on this silicon.

AES-GCM is the standout at 13-15x, and it is also the TLS 1.3 record cipher.
Software GHASH on this core has no carryless-multiply support and runs at a
flat 7-8 MiB/s no matter the key size, so the engine wins by a wide margin.
The SHA rows are unchanged because hashing is deliberately not routed; see
above.

These numbers were taken with `NO_ASM=1`. The PPC assembly cannot be enabled
in the same run because wolfSSL's PPC asm SHA-512/384 currently fails the
large streaming-input case in `wolfcrypt_test()` (`test.c:7069`), a
pre-existing issue unrelated to this port.

#### wolfCrypt benchmark on the T1040D4RDB

`wolfcrypt/benchmark`, 1 KB blocks, on the NXP T1040D4RDB (T1040E, e5500, 1400
MHz), built with the port's default configuration: SP math with PowerPC
assembly enabled. Both rows come from the same run. Offload was confirmed from
the driver counters (2,896,257 jobs submitted, cipher 100% offloaded), not
inferred from the timings.

| Algorithm | Software | SEC | Speedup |
|---|---:|---:|---:|
| AES-128-CBC-enc | 55.22 | **99.11** MiB/s | 1.8x |
| AES-256-CBC-enc | 40.06 | **97.88** MiB/s | 2.4x |
| AES-128-GCM-enc | 35.83 | **96.80** MiB/s | 2.7x |
| AES-256-GCM-enc | 29.19 | **93.07** MiB/s | **3.2x** |

Public key, same run, operations per second:

| Operation | Software | SEC | Speedup |
|---|---:|---:|---:|
| ECDHE P-256 agree | 479.24 | 499.33 | 1.0x |
| ECDSA P-256 verify | 422.21 | 355.79 | **0.8x** |
| ECDSA P-256 sign | 769.24 | 490.34 | **0.6x** |

Note the ECC rows: against SP math on a 1.4 GHz e5500, **the SEC does not win at
P-256**. It ties on ECDH and loses on sign, because software does the operation
in about 1.3 ms while a PKHA job costs what it costs regardless of operand
size. This differs from the T2080 table above, which was taken with `NO_ASM=1`
against a much slower software baseline. Offload is a per-operation decision,
not a per-chip one: on this part the win is bulk symmetric crypto.

RSA and DH are not built into this configuration, so they are not measured
here.

Reproducing this does not need TRACE32 or a NOR flash. Build the wolfBoot
bare-metal test app with `SEC_QORIQ=1 SEC_QORIQ_CCSRBAR=0xFE000000UL
WOLFCRYPT_BENCHMARK=1 CFLAGS_EXTRA=-DAPP_SKIP_WOLFBOOT_STATE`, then from the
board's U-Boot prompt `tftp 0x70000000 <image.bin>` and `go 0x70000000`.
**Clear the long-pointer bit first**: stock U-Boot leaves `MCFGR[PS]` set
(`md 0xFE300004` reads `0x000122f1`) and the driver then declines with
`NOT_COMPILED_IN`, printing "init failed (-174)". `mw 0xFE300004 0x000022f1`
clears it. Miss that step and the benchmark's HW rows silently equal its SW
rows.

#### Size sweep from the bring-up harness

A separate bare-metal harness measured the same operations across buffer
sizes to find where offloading starts to pay. Both sides ran in the same
binary over the same buffers, timed with the e6500 timebase, in KB/s.
`SEC/SW` above 1.00 means the engine wins.

Software here is the configuration wolfBoot ships on this board: PPC32
assembly for SHA, plain C for AES.

| Algorithm | Size | SEC | Software | SEC/SW |
|---|---:|---:|---:|---:|
| SHA-256 | 64 | 17568 | 20782 | 0.84x |
| SHA-256 | 256 | 63891 | 36286 | 1.76x |
| SHA-256 | 1400 | 218644 | 45021 | 4.85x |
| SHA-256 | 16384 | 440574 | 48021 | 9.17x |
| SHA-384 | 64 | 17459 | 7288 | 2.39x |
| SHA-384 | 256 | 58757 | 13123 | 4.47x |
| SHA-384 | 1400 | 194183 | 22217 | 8.74x |
| SHA-384 | 16384 | 368240 | 26954 | 13.66x |
| AES-128-CBC | 64 | 13720 | 22389 | 0.61x |
| AES-128-CBC | 256 | 49356 | 35612 | 1.38x |
| AES-128-CBC | 1392 | 165630 | 42376 | 3.90x |
| AES-128-CBC | 16384 | 322236 | 44089 | 7.30x |
| AES-128-GCM | 64 | 13269 | 5760 | 2.30x |
| AES-128-GCM | 256 | 47029 | 7528 | 6.24x |
| AES-128-GCM | 1400 | 161533 | 8169 | 19.77x |
| AES-128-GCM | 16384 | 320900 | 8335 | 38.50x |

There is a fixed per-job cost of roughly 3.5 microseconds: descriptor
construction, two cache flushes, the ring write, the MMIO kick and the
completion poll. That is why every SEC row at 64 bytes lands near 13-17.5
MB/s regardless of algorithm. Above about 1 KB it amortises away and the
engine reaches 320-440 MB/s.

Consequences worth knowing:

- **AES-GCM wins at every size**, including 64 bytes, because software GHASH
  on this core has no carryless-multiply support and runs at a flat 8 MB/s.
  This is also the TLS 1.3 record cipher, so it is the case that matters most.
- **SHA-384 wins at every size**, because the 64-bit SHA-512 core is expensive
  in 32-bit software.
- **SHA-256 and AES-CBC lose below roughly 128 bytes.** Both have fast
  software paths here. `SEC_QORIQ_MIN_OFFLOAD_SZ` keeps small AES buffers in
  software for this reason.

The driver currently uses one job ring, submits one descriptor at a time and
busy-waits for completion. The T2080 has four rings and four DECOs, so
batching or overlapping submissions would cut the effective per-job cost and
move the crossover down toward small-record sizes.

### Limitations

- Buffers must be physically contiguous. There is no scatter-gather support,
  so fragmented TLS records need to be linearised by the caller. The Linux
  backend verifies contiguity page by page and refuses a buffer that
  straddles non-adjacent frames rather than DMAing past the first one.
- A single command carries at most 64 KB. Hashing chains multiple FIFO loads
  to cover longer messages; AES does not, so the callback declines larger AES
  buffers and lets software take them.
- AES-GCM accepts only a 12 byte IV. The AESA derives J0 = IV || 0^31 || 1,
  which is the SP 800-38D construction for that length only; other lengths
  need J0 = GHASH(IV || pad || len(IV)), which the engine does not do.
- AES-GCM accepts only a full 16 byte tag. The engine performs the ICV
  comparison itself on decrypt and rejects a truncated tag, so shorter tags
  go to software. TLS always uses 16.
- Public key covers ECDSA, ECDH, RSA and finite-field DH agreement. Key
  generation stays in software for all of them, so that the caller's `WC_RNG`
  remains the source of the private key. RSA private-key operations use the
  plain private exponent `d`; the CRT form (`p`, `q`, `dP`, `dQ`, `qInv`) is
  not implemented, so a CRT key still exponentiates against the full modulus
  rather than taking the faster path.
- The domain parameters are converted from wolfCrypt's tables on every public
  key call. It is a few hundred bytes of byte-string work against a
  millisecond of engine time, so it does not show up in the measurements
  above, but caching them per curve is the obvious next saving.
- ECDSA sign uses the engine's internal per-signature nonce rather than the
  `WC_RNG` the caller passed, because the protocol descriptor generates it in
  hardware. Deterministic ECDSA (RFC 6979) and a nonce installed with
  `wc_ecc_sign_set_k()` therefore cannot be offloaded and fall back to
  software, so the configured nonce is honoured rather than silently
  replaced.
- A digest wider than the curve order is reduced to the leftmost order bits,
  as ECDSA prescribes, so SHA-384 or SHA-512 over P-256 offloads normally.
  The one shape declined is a curve whose order does not fill the fixed width
  block, because wolfCrypt finishes such a truncation with a sub-byte shift
  that this layout cannot express, and copying whole bytes instead would
  build a signature its own verifier rejects. No curve in common use is
  affected: P-256 and P-384 have byte aligned orders, and P-521 never
  truncates, no digest wolfCrypt carries being wider than its 521 bit order.
- The port is stack hungry on the public key paths, roughly 900 bytes on top
  of what wolfCrypt's own ECC frames need (a `MAX_ECC_BYTES * 9` domain
  parameter block plus a `MAX_ECC_BYTES * 4` scratch in the router). Bare
  metal targets should budget for it or build with `WOLFSSL_SMALL_STACK`,
  which moves both to the heap. Every driver call also carries a
  `SecQoriqDesc` on its stack, about 800 bytes now that it records the
  buffer table resolved at submission.
- 32-bit descriptor pointers only. All DMA buffers must live below 4 GB.
  `wc_SecQoriqInit()` refuses to run if the engine is already in 64-bit
  pointer mode, and buffer translation fails rather than truncating.
- AES-CBC/CTR/ECB require whole 16-byte blocks. Partial-block CTR, where
  wolfCrypt keeps leftover keystream, falls back to software.
- One job ring, polled, serialised on the wolfSSL hardware mutex. No
  interrupt support and no concurrent submission.
- Output buffers should not share a cache line with data another thread
  writes while a job is in flight. The driver flushes before submitting and
  invalidates afterwards, which is safe for its own accesses, but a
  concurrent writer to an adjacent object in the same line can still lose an
  update on a non-coherent path.
- Errors that can only occur before a descriptor is handed to the engine
  (argument and shape validation, an unmappable buffer, a missing
  capability) fall back to software through the crypto callback. `WC_HW_E`
  is a hard error by design: it can be raised after submission, when the
  engine may already have modified an in-place buffer or a chaining IV, and
  a silent software retry would compute over corrupted state. A dead engine
  still falls back cleanly for subsequent operations because the router's
  device checks decline before dispatch.
- Single-shot hashing is bounded by the 64-word descriptor at 30 FIFO loads,
  about 1.9 MB of message; larger inputs are refused with `BAD_FUNC_ARG`
  (`wc_SecQoriqHash` is only reachable through the direct driver API, the
  callback router never routes hashing).
- RNG4 instantiation runs exactly once, inside `wc_SecQoriqInit()` before
  the crypto callback is registered, because the RDSTA check and TRNG
  programming are not atomic. If every entropy delay up to the maximum is
  rejected, hardware seeding is recorded unavailable and seeding stays with
  the platform source; later RNG users only re-read RDSTA (side-effect free)
  in case another agent instantiated the handle.
- In-tree tests run against the simulated backend: `./configure
  --enable-sec-qoriq=sim && make check` (any host) exercises the job ring
  state machine with fault injection - submission, completion, timeout, the
  ring-reset / DMA-reset / poisoned-device escalation, status decoding,
  `jobCount` accounting - plus known answers for AES CBC (out-of-place and
  in-place), GCM including corrupted-tag rejection and plaintext scrubbing,
  multi-chunk hashing, RNG4 instantiation retry and exhaustion, and
  FFDHE-2048 agreement through the modexp protocol descriptor, each
  cross-checked against the software implementation. The `sec-qoriq.yml`
  workflow runs this plus PowerPC cross-compiles of both real backends on
  every PR.
- Real hardware remains the final gate: the port was validated with an
  external bare-metal known-answer harness covering hashing, AES CBC/CTR/ECB,
  GCM including a corrupted-tag rejection, RNG4, and ECDSA/ECDH cross-checked
  against the software implementation.

## NXP EdgeLock Secure Enclave (ELE)

For i.MX 8ULP / 93 / 95, where NXP replaced CAAM with the EdgeLock Secure
Enclave. Implemented as a crypto callback device; TRNG only so far.

```sh
./configure --enable-ele
cmake -B build -DWOLFSSL_ELE=yes
```

Either defines `WOLFSSL_NXP_ELE` and turns on crypto callbacks. Register the
device before use:

```c
wolfCrypt_Init();
wc_EleCryptoCb_RegisterDevice(WOLFSSL_NXP_ELE_DEVID);
wc_InitRng_ex(&rng, NULL, WOLFSSL_NXP_ELE_DEVID);
```

Registration is left to the application rather than done in `wolfCrypt_Init()`:
the hwrng node is root-only by default, so registering unconditionally would
fail every RNG call in an unprivileged process instead of using software. The
enclave id is not made the default `WC_USE_DEVID` either, since that id also
steers the one-shot hashes, curve25519 and `wc_rng_new()`;
`WOLFSSL_NXP_ELE_USE_DEVID` opts in, and only maps the id - nothing registers
the device on the application's behalf.

| Macro | Default | Purpose |
|---|---|---|
| `WOLFSSL_NXP_ELE` | off | Enable the port |
| `WOLFSSL_NXP_ELE_DEVID` | `0x454C45` | Crypto callback device id |
| `WOLFSSL_NXP_ELE_TRNG_DEVICE` | `/dev/hwrng` | Enclave TRNG character device |
| `WOLFSSL_NXP_ELE_TRNG_CURRENT` | `/sys/.../rng_current` | Where the active hwrng provider is named |
| `WOLFSSL_NXP_ELE_TRNG_NAME` | `ele-trng` | Provider name required of that node |
| `WOLFSSL_NXP_ELE_TRNG` | on | Build the TRNG support |
| `WOLFSSL_NXP_ELE_NO_TRNG` | off | Do not build the TRNG support |
| `WOLFSSL_NXP_ELE_NO_TRNG_CHECK` | off | Do not verify the active hwrng provider |
| `WOLFSSL_NXP_ELE_USE_DEVID` | off | Also make the enclave id the default `WC_USE_DEVID` |

Anything unimplemented returns `CRYPTOCB_UNAVAILABLE`, so wolfCrypt falls back
to software. The TRNG arrives through the Linux hwrng framework, so no NXP
userspace library is needed, but that node serves whichever provider
`rng_current` names: registration and every read require that name to be
`ele-trng` and return `WC_HW_E` otherwise, which
`WOLFSSL_NXP_ELE_NO_TRNG_CHECK` skips for a custom node. Registration also
opens the device, so an unprivileged process is refused up front rather than
handed a device whose every seed request fails. The TRNG needs a filesystem
and is left out under `NO_FILESYSTEM`. A host without the enclave can still
exercise the read path by building with `WOLFSSL_NXP_ELE_NO_TRNG_CHECK` and
`WOLFSSL_NXP_ELE_TRNG_DEVICE` pointed at a readable entropy source.

Hash, AES, HMAC/CMAC and public key need the enclave HSM interface
(`/dev/hsm0_ch0`), which requires NXP's `imx-secure-enclave` library and a
kernel carrying NXP's downstream `ele_mu` driver; the upstream `fsl-se` driver
rejects userspace SAB writes with `EINVAL`. The enclave exposes no post-quantum
algorithms, so ML-KEM and ML-DSA stay on the CPU.

## NXP EdgeLock (ELS + PKC)

`els_pkc_port.c` offloads wolfCrypt to the EdgeLock subsystem found on the
RW612 and the MCX N94x/N54x, through the crypto callback interface. The ELS
peripheral serves SHA-256, SHA-384, SHA-512, AES (ECB/CBC/CTR), AES-GCM, CMAC,
the DRBG, every P-256 ECDSA verify, and P-256 signing with a key that names a
slot; the PKC coprocessor serves RSA, X25519, and the rest of ECDSA, P-256
signing with ordinary key material included. Five key store operations cover
importing and exporting wrapped keys, deriving one key from another, deleting
a key, and reading back what a slot holds. Generating happens through
`wc_ecc_make_key()` instead. NXP rates the ELS DRBG at 128 bits of security
strength, which caps wolfCrypt's Hash-DRBG at 128 bits where it supplies the
seed.

Anything the hardware does not serve is declined with `CRYPTOCB_UNAVAILABLE`
and completed in software, so an unsupported algorithm or key size costs
performance, never correctness. A hardware failure is deliberately not
treated as a decline: it is reported, so a caller that ignores the return
cannot walk away with a confident bad result.

`wolfCrypt_Init()` brings the subsystem up and registers the callback, and
`wc_CryptoCb_DefaultDevID()` answers `WOLFSSL_ELS_PKC_DEVID`, so a context
created without an explicit device still reaches the hardware.
`WC_NO_DEFAULT_DEVID` turns that off and leaves routing to the caller.

Keys that live in the ELS key store are referenced rather than exported.
`wc_ElsPkc_EccUseSlot()`, `wc_ElsPkc_AesUseSlot()` and
`wc_ElsPkc_CmacUseSlot()` attach a slot reference to a key, so the private
key never leaves the hardware. They are the documented entry point:
`wc_ElsPkc_MakeKeyRef()` is the lower-level primitive they build on, and for
ECC the helper additionally pins the curve to P-256.

### Hardware behaviour worth knowing

**A rejected request resets the SoC, by default.** ELS answers an invalid key
permission or a failed unwrap by signalling the Intrusion and Tamper Response
Controller, which on its reset-on-tamper default drives a chip reset rather
than returning an error. The port validates every slot reference against the
hardware in software before issuing a command, and does not cancel an
operation already in flight, because
`mcuxClEls_Reset_Async(MCUXCLELS_RESET_CANCEL)` is itself a tamper event. An
integration that has retargeted the ITRC can define
`WOLFSSL_ELS_PKC_ALLOW_CANCEL`, and a late completion interrupt then cancels
and fails the operation instead of degrading to the vendor's synchronous
wait. Do not probe the hardware with deliberately malformed references.

**ELS is a system-wide peripheral, and the port's lock covers only wolfSSL.**
Every operation is an `_Async` call followed by
`mcuxClEls_WaitForOperation()`, serialized under one mutex. An application
calling `mcuxClEls` directly, or a second OS task, can drive the peripheral
behind wolfSSL's back, and an integration that mixes the two has to arbitrate
above both. Reaching the hardware through wolfPSA does not raise this: that
provider is itself a wolfCrypt caller, so it arrives through the same lock.

**Completion is interrupt-driven where a kernel is available**, with the
vendor busy-spin as the fallback before the interrupt is armed. Crypto calls
from an ISR work only in a single-threaded build, since the port's mutex
cannot be taken there otherwise. Tune
it with `WOLFSSL_ELS_PKC_TIMEOUT_MS`, `WOLFSSL_ELS_PKC_IRQ_PRIO`, and
`WOLFSSL_ELS_PKC_SPIN_US` - the last is how long a completion is spun for
before the thread sleeps, and zero never spins.

**Offload state lives in the caller's object.** A hash keeps its ELS state in
the same `wc_Sha256`/`wc_Sha512` fields the software implementation would
have used, and a CMAC in the `Cmac` ones, so nothing is allocated, a struct
copy duplicates a context correctly, and the port needs neither the copy nor
the free crypto-callback hook. It also means such a context has to be
finished before the last `wolfCrypt_Cleanup()`: with the device gone, wolfCrypt
carries on in software from the engine's state, and a hash returns a wrong
digest.

ELS takes a 32-byte ECDSA digest, so a longer one is truncated and a shorter
one zero-extended, as FIPS 186-4 6.4 does for a 256-bit order. A SHA-1 or
SHA-384 signature with a slot key therefore stays on ELS. ELS draws its own
nonce, so an RFC 6979 or set-k signature with a slot key fails with
`BAD_STATE_E`.

`wc_ecc_check_key()` on a slot key checks its public point, if it has one, in
software and that the slot holds a key of the referenced class. A signing slot
with a public point also signs and verifies a fixed digest, which shows the
two belong together; a key agreement slot cannot sign and gets the slot check
only.

`wolfSSL_CTX_check_private_key()` on a slot key loaded with
`wolfSSL_CTX_use_PrivateKey_Id()` runs the same signing test against the
certificate's public key. A key agreement slot always fails that check, since
nothing can show it matches the certificate.

**What the hardware declines**, so it runs in software instead: AES-192 (no
ELS key size), any trailing partial block, and an AES-GCM IV other than 12
bytes. A key in a slot has no software copy, so with one a partial block
fails with `BAD_LENGTH_E` and such an IV with `BAD_FUNC_ARG`.

**ECDH is not offloaded at all.** ELS deposits the agreed secret in a key
slot, which cannot be read back, while the wolfCrypt ECDH callback has to hand
a buffer to its caller - so the callback declines and software answers. A slot
key fails there with `ECC_BAD_ARG_E`, since its `ecc_key` holds only the
public point. An in-slot agreement would need `mcuxClEls_EccKeyExchange_Async`
exposed through a key store operation, which this port does not yet do, so a
slot generated as `WC_ELSPKC_KEY_ECC_DH` has no consumer here yet.

`wc_KeyStore_Derive()` drives the SP800-108 CMAC KDF only, as
`WC_KDF_TYPE_NONE`, from a `WC_ELSPKC_KEY_CKDF` source, in either of the two
sizes an ELS slot key can have - pass 16 or 32 bytes as `keySz`, or 0 for the
128-bit default. A 256-bit key spans the slot pair, so the reference must name
the first of two free slots, and a `WC_ELSPKC_KEY_ECC_SEED` target must be 256
bits, which 0 selects for it.

**The PKC uses the ELS DRBG where 128 bits are enough.** That is the ELS
DRBG's security strength on this part, and `mcuxClEcc_Sign` refuses P-384 and
P-521 with `RNG_ERROR` when given it - a failure that names the random source
rather than the curve. Signatures on curves over 256 bits and RSA-4096 private
operations therefore take a 256-bit CTR_DRBG, instantiated once and then kept.
Neither engine accepts a nonce from the caller, so an RFC 6979 or
`wc_ecc_sign_set_k()` signature stays in software. A plain
`wc_GenerateRandom()` is a different path and does reach the ELS DRBG
directly. The PKC workarea is a fixed hardware region shared by every PKC
consumer, which is why PKC work runs under the same lock as ELS.

**Key store permissions are per-purpose.** `uaes` and `ucmac` are separate
permission bits, so a slot holding both needs one reference per class, and
`wrpok` is set at creation and cannot be added later - a key not made
exportable can never leave. A generated key's public point is available only
at the moment of generation; the hardware will not hand it back afterwards.
An imported key whose container lacks the permission of the reference's
class is deleted again, and the import fails with `BAD_STATE_E`. Delete and
export refuse a reference whose class the slot's key does not carry, so a
stale reference cannot destroy a key that has since reused its slot.

**Differences on MCX N.** The port reads the PKC instance and its RAM
window from the els_pkc platform layer, so the same source serves both parts:
4 KB at `0x500B3000` on MCX N against 8 KB at `0x5015A000` on RW612, which
still holds the largest CLNS workarea the port asks for (RSA-4096 private,
3752 bytes). The MCX N ELS has no cipher state-in flag and always reads the
CTR counter from the IV buffer. Before every CKDF on MCX N the port writes
`SYSCON->ELS_KDF_MASK`, as NXP's PSA driver does, with the value that driver
uses (`0x07001FCF`; override with `WOLFSSL_ELS_PKC_KDF_MASK`), and
`wc_ElsPkc_DeriveDieKek()` uses the MCX N derivation constant from the same
driver. The two derivation rules below and the parent-copies-protection
behaviour were measured on RW612; the port enforces them on MCX N too, which
is the safe direction, but they have not been re-measured there.

**Two derivation rules the hardware enforces.** The ELS mixes the requested
property word into every CKDF, so the same parent and derivation data give a
different key when the protection bits or `wrpok` differ (`kactv` makes no
difference). A derived key therefore takes its privileged and secure bits from
its parent, as NXP's own recipes do, and a seeded key generation keeps the
seed's. And only the die unique key in slot 0 may parent a wrap-capable KWK:
deriving one from any other key trips the tamper controller, so
`wc_KeyStore_Derive()` refuses it with `BAD_STATE_E`. An unwrap-only KWK
(`WC_KEYSTORE_ATTR_UNWRAP_ONLY`) derives from any `WC_ELSPKC_KEY_CKDF` source.

**EdgeLock 2GO.** Keys provisioned through NXP's EdgeLock 2GO service descend
from `NXP_DIE_EL2GOOEM_MK_SK`. On RW612 the boot ROM leaves it in slots 4 and
5 only when secure boot is enabled (RW61x user manual UM11865, section 12.11,
table 99). On MCX N nothing leaves it resident: NXP's driver derives it from
slot 0 in two CKDF steps, the second with derivation data hashed from the
CMPA root key table hash and the lifecycle state, so an application has to
reproduce that chain first (see `mcuxClPsaDriver_Oracle_KeyRecipes.h` for
`mcxn` in the els_pkc PSA driver). The port carries no EdgeLock 2GO code. An application derives the import
keys from that slot with `wc_KeyStore_Derive()`, checks each secure object's
CMAC with a slot bound through `wc_ElsPkc_CmacUseSlot()`, and unwraps the key
container with `wc_KeyStore_ImportWrapped()`; since the port copies the
parent's protection bits, the keys come out identical to those of NXP's RW61x
driver. A P-256 key arrives as a `WC_ELSPKC_KEY_ECC_SEED` holding the private
scalar, and `wc_ElsPkc_EccKeyGenFromSeed()` turns it into a key pair in the
same slots and returns the public point; the ELS marks the result
wrap-exportable by itself. If loading that point fails, the seed is already
consumed and the pair stays in the slots without it. The derivation data and
the secure object format are in NXP's EdgeLock 2GO agent,
https://github.com/NXP/el2go-agent.

### Vendor library

The port depends on NXP's CLNS library, `els_pkc`, which ships as an
MCUXpresso SDK component and is published at
<https://github.com/NXP/els_pkc>. wolfSSL neither builds nor vendors it: the
port calls into CLNS and the application links it, the same arrangement the
SE050 port uses. A library built with this port therefore carries unresolved
`mcuxCl*` references by design.

`els_pkc` is under NXP's proprietary `LA_OPT_Online Code Hosting` license,
not an open source license, and its clause 3.7 forbids subjecting it to a
license requiring source disclosure. Fetch it at build time; do not copy it
into a wolfSSL tree.

### Building

- **Zephyr.** The wolfSSL Zephyr module compiles the port like every other
  wolfCrypt port and turns it on with `CONFIG_WOLFSSL_ELS_PKC=y`, alongside
  `CONFIG_MCUX_ELS_PKC=y` for the vendor headers. When a settings file is
  supplied through `CONFIG_WOLFSSL_SETTINGS_FILE`, the feature Kconfigs do
  not apply and `WOLFSSL_ELS_PKC` has to be defined in that file instead.
  RW6XX only: the els_pkc Zephyr glue exports its platform layer for no other
  SoC series, so MCX N builds go through the MCUXpresso SDK for now.
- **MCUXpresso SDK / autoconf.** `--with-els-pkc=PATH` and
  `--with-mcux-sdk=PATH`, plus `--with-els-pkc-platform=mcxn` for MCX N. See
  [IDE/MCUEXPRESSO/RW612](../../../IDE/MCUEXPRESSO/RW612) for the worked
  setup, the compiler flags that matter, a known-good `user_settings.h`, and
  the run-time API, and
  [IDE/MCUEXPRESSO/MCXN947](../../../../IDE/MCUEXPRESSO/MCXN947) for what
  differs on MCX N.

Everything in the port is gated on `WOLFSSL_ELS_PKC`. Without that macro the
file compiles to an empty translation unit and reaches no vendor header,
which is why it can sit in the build unconditionally. It also means a
mis-wired build succeeds with the port silently absent, so verify by symbol
rather than by object file:

```sh
nm src/.libs/libwolfssl.a | grep wc_ElsPkc
```

## Support

For questions please email support@wolfssl.com
