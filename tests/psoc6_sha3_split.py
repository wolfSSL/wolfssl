"""Exercise the PSoC 6 SHA-3 update split against a mocked PDL."""

import pathlib
import re
import subprocess
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "wolfcrypt/src/port/cypress/psoc6_crypto.c").read_text()
START = SOURCE.index("int wc_Psoc6_Sha3_Update(")
END = SOURCE.index("\n}\n", START) + 3
IMPLEMENTATION = SOURCE[START:END]
RB_LOWER = re.search(r"#define PSOC6_CRYPTO_SHA3_RB_LOWER\s+(\w+)",
                     SOURCE).group(1)

HARNESS = r"""
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
typedef uint8_t byte;
typedef uint32_t word32;
typedef struct { int unused; } CRYPTO_Type;
enum { CY_CRYPTO_MODE_SHA3_224 = 1, CY_CRYPTO_MODE_SHA3_256,
    CY_CRYPTO_MODE_SHA3_384, CY_CRYPTO_MODE_SHA3_512 };
#define WC_SHA3_128_COUNT 21
#define WC_SHA3_224_COUNT 18
#define WC_SHA3_256_COUNT 17
#define WC_SHA3_384_COUNT 13
#define WC_SHA3_512_COUNT 9
#define BITS_IN_BYTE 8
#define CY_CRYPTO_SHA3_224_BLOCK_SIZE 144
#define CY_CRYPTO_SHA3_256_BLOCK_SIZE 136
#define CY_CRYPTO_SHA3_384_BLOCK_SIZE 104
#define CY_CRYPTO_SHA3_512_BLOCK_SIZE 72
#define CY_CRYPTO_SHA224_DIGEST_SIZE 28
#define CY_CRYPTO_SHA256_DIGEST_SIZE 32
#define CY_CRYPTO_SHA384_DIGEST_SIZE 48
#define CY_CRYPTO_SHA512_DIGEST_SIZE 64
#define BAD_FUNC_ARG -173
#define PSOC6_CRYPTO_SHA3_RB_LOWER RB_LOWER_VALUE
typedef struct {
    uint32_t mode;
    uint32_t blockSize;
    uint32_t digestSize;
    uint32_t blockIdx;
} cy_stc_crypto_sha_state_t;
typedef struct {
    cy_stc_crypto_sha_state_t hash_state;
    bool init_done;
} wc_Sha3;

static CRYPTO_Type crypto_block;
static CRYPTO_Type* crypto_base = &crypto_block;

#define MAX_CALLS 8
static int calls, fail_at;
static const byte* call_data[MAX_CALLS];
static word32 call_len[MAX_CALLS];

static int Cy_Crypto_Core_Sha_Update(CRYPTO_Type* b,
    cy_stc_crypto_sha_state_t* st, const byte* data, word32 len)
{
    (void)b;
    if (calls < MAX_CALLS) {
        call_data[calls] = data;
        call_len[calls] = len;
    }
    if (++calls == fail_at) {
        return -5;
    }
    st->blockIdx = (st->blockIdx + len) % st->blockSize;
    return 0;
}
"""

MAIN = r"""
static byte msg[512];

/* Initialise through the real code path, then reach block index idx */
static void setup(wc_Sha3* s, byte p, word32 idx)
{
    memset(s, 0, sizeof(*s));
    if (wc_Psoc6_Sha3_Update(s, msg, idx, p) != 0) {
        memset(s, 0, sizeof(*s));
    }
    calls = fail_at = 0;
}

static int one_call(const byte* d, word32 len)
{
    return calls == 1 && call_data[0] == d && call_len[0] == len;
}

int main(void)
{
    wc_Sha3 s;
    word32 lower = PSOC6_CRYPTO_SHA3_RB_LOWER;
    word32 idx = 100;
    word32 part = lower - idx;
    word32 rest;

    /* Update crossing the boundary without filling the block is split */
    setup(&s, WC_SHA3_256_COUNT, idx);
    if (s.hash_state.blockIdx != idx || !s.init_done) return 1;
    if (wc_Psoc6_Sha3_Update(&s, msg, part + 2, WC_SHA3_256_COUNT) != 0)
        return 2;
    if (calls != 2) return 3;
    if (call_data[0] != msg || call_len[0] != part) return 4;
    if (call_data[1] != msg + part || call_len[1] != 2) return 5;
    if (s.hash_state.blockIdx != lower + 2) return 6;

    /* Longest update that stays inside the block is split */
    rest = CY_CRYPTO_SHA3_256_BLOCK_SIZE - idx;
    setup(&s, WC_SHA3_256_COUNT, idx);
    if (wc_Psoc6_Sha3_Update(&s, msg, rest - 1, WC_SHA3_256_COUNT) != 0)
        return 10;
    if (calls != 2 || call_len[0] != part || call_len[1] != rest - 1 - part)
        return 11;

    /* Update ending exactly on the boundary is not split */
    setup(&s, WC_SHA3_256_COUNT, idx);
    if (wc_Psoc6_Sha3_Update(&s, msg, part, WC_SHA3_256_COUNT) != 0)
        return 20;
    if (!one_call(msg, part)) return 21;

    /* Update that fills the block is not split */
    setup(&s, WC_SHA3_256_COUNT, idx);
    if (wc_Psoc6_Sha3_Update(&s, msg, rest, WC_SHA3_256_COUNT) != 0)
        return 30;
    if (!one_call(msg, rest)) return 31;
    setup(&s, WC_SHA3_256_COUNT, idx);
    if (wc_Psoc6_Sha3_Update(&s, msg, rest + 40, WC_SHA3_256_COUNT) != 0)
        return 32;
    if (!one_call(msg, rest + 40)) return 33;

    /* Update starting at the block start or past the boundary is not split */
    setup(&s, WC_SHA3_256_COUNT, 0);
    if (wc_Psoc6_Sha3_Update(&s, msg, lower + 2, WC_SHA3_256_COUNT) != 0)
        return 40;
    if (!one_call(msg, lower + 2)) return 41;
    setup(&s, WC_SHA3_256_COUNT, lower + 1);
    if (wc_Psoc6_Sha3_Update(&s, msg, 3, WC_SHA3_256_COUNT) != 0) return 42;
    if (!one_call(msg, 3)) return 43;

    /* Rates at or below the boundary never split */
    setup(&s, WC_SHA3_384_COUNT, 50);
    if (wc_Psoc6_Sha3_Update(&s, msg, 53, WC_SHA3_384_COUNT) != 0) return 50;
    if (!one_call(msg, 53)) return 51;

    /* A failing first split call returns its error and stops */
    setup(&s, WC_SHA3_256_COUNT, idx);
    fail_at = 1;
    if (wc_Psoc6_Sha3_Update(&s, msg, part + 2, WC_SHA3_256_COUNT) != -5)
        return 60;
    if (calls != 1) return 61;

    /* A failing second split call returns its error */
    setup(&s, WC_SHA3_256_COUNT, idx);
    fail_at = 2;
    if (wc_Psoc6_Sha3_Update(&s, msg, part + 2, WC_SHA3_256_COUNT) != -5)
        return 62;
    if (calls != 2) return 63;

    return 0;
}
"""


class Psoc6Sha3Split(unittest.TestCase):
    def test_update_split(self):
        with tempfile.TemporaryDirectory() as directory:
            source = pathlib.Path(directory) / "sha3.c"
            binary = pathlib.Path(directory) / "sha3"
            source.write_text(HARNESS.replace("RB_LOWER_VALUE", RB_LOWER) +
                              IMPLEMENTATION + MAIN)
            compile_result = subprocess.run(
                ["cc", "-std=c99", "-Wall", "-Wextra", "-Werror", str(source),
                 "-o", str(binary)], capture_output=True, text=True, check=False,
            )
            self.assertEqual(compile_result.returncode, 0, compile_result.stderr)
            result = subprocess.run([str(binary)], capture_output=True,
                                    text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
