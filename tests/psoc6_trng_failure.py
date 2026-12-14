"""Exercise the PSoC 6 PDL seed implementation against a mocked TRNG."""

import pathlib
import subprocess
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "wolfcrypt/src/port/cypress/psoc6_crypto.c").read_text()
END = SOURCE.index("#endif /* PSOC6_CRYPTO_TRNG */")
START = SOURCE.rindex("#if defined(PSOC6_CRYPTO_TRNG)\n", 0, END)
IMPLEMENTATION = SOURCE[START:END].split("\n", 1)[1]

HARNESS = r"""
#include <stdint.h>
#include <string.h>
typedef uint8_t byte;
typedef uint32_t word32;
typedef struct { int unused; } CRYPTO_Type;
typedef enum { CY_CRYPTO_SUCCESS = 0, CY_CRYPTO_TRNG_UNHEALTHY = 1 }
    cy_en_crypto_status_t;
typedef enum { CY_CRYPTO_TRMON_BS_DAS = 0, CY_CRYPTO_TRMON_BS_RED,
    CY_CRYPTO_TRMON_BS_TR } cy_en_crypto_trng_bs_sel_t;
typedef struct {
    uint8_t reducedClockDiv;
    cy_en_crypto_trng_bs_sel_t monBitStreamSelect;
    uint8_t monCutoffCount8;
    uint16_t monCutoffCount16;
    uint16_t monWindowSize;
} cy_stc_crypto_trng_config_t;
#define RNG_FAILURE_E -199
#define BAD_FUNC_ARG -173
#define LOCK_FAIL -1000
#define XMEMCPY memcpy
static word32 min(word32 a, word32 b) { return a < b ? a : b; }
static void ForceZero(void* p, word32 n) { memset(p, 0, n); }

static const cy_stc_crypto_trng_config_t cy_trngDefaultConfig =
    { 0, CY_CRYPTO_TRMON_BS_TR, 0, 0, 0 };
static CRYPTO_Type crypto_block;
static CRYPTO_Type* crypto_base = &crypto_block;

static int lock_result, locks, unlocks, inits, deinits, reads;
static int rc_enables, ap_enables;
static int never_ready, start_fail_at, read_fail_at;
static cy_stc_crypto_trng_config_t last_cfg;

static int wolfSSL_CryptHwMutexLock(void)
{ if (lock_result != 0) return lock_result; ++locks; return 0; }
static int wolfSSL_CryptHwMutexUnLock(void) { ++unlocks; return 0; }
static int Cy_Crypto_Core_IsEnabled(CRYPTO_Type* b) { (void)b; return 1; }
static void Cy_Crypto_Core_Enable(CRYPTO_Type* b) { (void)b; }
static void Cy_Crypto_Core_Trng_Init(CRYPTO_Type* b,
    const cy_stc_crypto_trng_config_t* cfg)
{ (void)b; last_cfg = *cfg; ++inits; }
static void Cy_Crypto_Core_Trng_MonEnableRcTest(CRYPTO_Type* b)
{ (void)b; ++rc_enables; }
static void Cy_Crypto_Core_Trng_MonEnableApTest(CRYPTO_Type* b)
{ (void)b; ++ap_enables; }
static int Cy_Crypto_Core_Trng_IsInitialized(CRYPTO_Type* b)
{ (void)b; return !never_ready; }
static cy_en_crypto_status_t Cy_Crypto_Core_Trng_Start(CRYPTO_Type* b,
    uint32_t bits)
{
    (void)b; (void)bits;
    return (start_fail_at != 0 && reads + 1 == start_fail_at) ?
        CY_CRYPTO_TRNG_UNHEALTHY : CY_CRYPTO_SUCCESS;
}
static cy_en_crypto_status_t Cy_Crypto_Core_Trng_ReadData(CRYPTO_Type* b,
    uint32_t* data)
{
    (void)b;
    ++reads;
    *data = 0x5a5a5a00U | (uint32_t)reads;
    return (read_fail_at != 0 && reads == read_fail_at) ?
        CY_CRYPTO_TRNG_UNHEALTHY : CY_CRYPTO_SUCCESS;
}
static void Cy_Crypto_Core_Trng_DeInit(CRYPTO_Type* b) { (void)b; ++deinits; }
"""

MAIN = r"""
static void reset(void)
{
    lock_result = locks = unlocks = inits = deinits = reads = 0;
    rc_enables = ap_enables = 0;
    never_ready = start_fail_at = read_fail_at = 0;
}

static int all(const byte* p, word32 n, byte v)
{
    word32 i;
    for (i = 0; i < n; i++) {
        if (p[i] != v) return 0;
    }
    return 1;
}

int main(void)
{
    byte out[12];
    const word32 warmup = PSOC6_TRNG_STARTUP_WORDS;

    reset();
    if (wc_Psoc6_GenerateSeed(NULL, 4) != BAD_FUNC_ARG) return 1;
    if (locks != 0 || inits != 0) return 2;

    reset();
    lock_result = LOCK_FAIL;
    memset(out, 0xa5, sizeof(out));
    if (wc_Psoc6_GenerateSeed(out, sizeof(out)) != LOCK_FAIL) return 3;
    if (inits != 0 || unlocks != 0) return 4;

    /* Success with a size that is not a multiple of a word */
    reset();
    memset(out, 0xa5, sizeof(out));
    if (wc_Psoc6_GenerateSeed(out, 7) != 0) return 10;
    if (reads != (int)warmup + 2) return 11;
    if (out[0] != (byte)(warmup + 1) || out[4] != (byte)(warmup + 2)) return 12;
    if (!all(out + 7, sizeof(out) - 7, 0xa5)) return 13;
    if (last_cfg.monBitStreamSelect != CY_CRYPTO_TRMON_BS_RED) return 14;
    if (last_cfg.reducedClockDiv != PSOC6_TRNG_REDUCED_DIV) return 15;
    if (last_cfg.monCutoffCount8 != PSOC6_TRNG_RC_CUTOFF) return 16;
    if (last_cfg.monCutoffCount16 != PSOC6_TRNG_AP_CUTOFF) return 17;
    if (deinits != 1 || locks != 1 || unlocks != 1) return 18;
    if (last_cfg.monWindowSize != PSOC6_TRNG_AP_WINDOW - 1U) return 19;
    if (rc_enables != 1 || ap_enables != 1) return 9;

    /* Oscillators never report ready */
    reset();
    never_ready = 1;
    memset(out, 0xa5, sizeof(out));
    if (wc_Psoc6_GenerateSeed(out, sizeof(out)) != RNG_FAILURE_E) return 20;
    if (reads != 0 || !all(out, sizeof(out), 0)) return 21;
    if (deinits != 1 || unlocks != 1) return 22;

    /* Health test failure during the start-up window */
    reset();
    read_fail_at = 3;
    memset(out, 0xa5, sizeof(out));
    if (wc_Psoc6_GenerateSeed(out, sizeof(out)) != RNG_FAILURE_E) return 30;
    if (reads != 3 || !all(out, sizeof(out), 0)) return 31;
    if (deinits != 1 || unlocks != 1) return 32;

    /* Health test failure after part of the output was written */
    reset();
    read_fail_at = (int)warmup + 3;
    memset(out, 0xa5, sizeof(out));
    if (wc_Psoc6_GenerateSeed(out, sizeof(out)) != RNG_FAILURE_E) return 40;
    if (!all(out, sizeof(out), 0)) return 41;
    if (deinits != 1 || unlocks != 1) return 42;

    /* Start failure after part of the output was written */
    reset();
    start_fail_at = (int)warmup + 2;
    memset(out, 0xa5, sizeof(out));
    if (wc_Psoc6_GenerateSeed(out, sizeof(out)) != RNG_FAILURE_E) return 50;
    if (!all(out, sizeof(out), 0)) return 51;
    if (deinits != 1 || unlocks != 1) return 52;

    return 0;
}
"""


class Psoc6TrngFailure(unittest.TestCase):
    def test_seed_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            source = pathlib.Path(directory) / "trng.c"
            binary = pathlib.Path(directory) / "trng"
            source.write_text(HARNESS + IMPLEMENTATION + MAIN)
            compile_result = subprocess.run(
                ["cc", "-std=c99", "-Wall", "-Wextra", "-Werror", str(source),
                 "-o", str(binary)], capture_output=True, text=True, check=False,
            )
            self.assertEqual(compile_result.returncode, 0, compile_result.stderr)
            result = subprocess.run([str(binary)], capture_output=True,
                                    text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_header_before_seed_selection(self):
        random_c = (ROOT / "wolfcrypt/src/random.c").read_text()
        include = random_c.index(
            "#include <wolfssl/wolfcrypt/port/cypress/psoc6_crypto.h>")
        selection = random_c.index("#elif defined(PSOC6_CRYPTO_TRNG)\n")
        self.assertLess(include, selection)


if __name__ == "__main__":
    unittest.main()
