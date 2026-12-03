/* test_ossl_rand.c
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

/* the same guard as the fork test below */
#if defined(OPENSSL_EXTRA) && defined(HAVE_GETPID) && !defined(__MINGW64__) && \
    !defined(__MINGW32__)
#include <unistd.h>
#include <sys/wait.h>
#endif

#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#include <wolfssl/ssl.h>
#include <wolfssl/internal.h>
#ifdef OPENSSL_EXTRA
    #include <wolfssl/openssl/rand.h>
    #include <wolfssl/openssl/bn.h>
#endif
#include <tests/api/api.h>
#include <tests/api/test_ossl_rand.h>


#if defined(OPENSSL_EXTRA) && !defined(WOLFSSL_NO_OPENSSL_RAND_CB)
static int stub_rand_seed(const void *buf, int num)
{
    (void)buf;
    (void)num;

    return 123;
}

static int stub_rand_bytes(unsigned char *buf, int num)
{
    (void)buf;
    (void)num;

    return 456;
}

static byte* was_stub_rand_cleanup_called(void)
{
    static byte was_called = 0;

    return &was_called;
}

static void stub_rand_cleanup(void)
{
    byte* was_called = was_stub_rand_cleanup_called();

    *was_called = 1;

    return;
}

static byte* was_stub_rand_add_called(void)
{
    static byte was_called = 0;

    return &was_called;
}

static int stub_rand_add(const void *buf, int num, double entropy)
{
    byte* was_called = was_stub_rand_add_called();

    (void)buf;
    (void)num;
    (void)entropy;

    *was_called = 1;

    return 0;
}

static int stub_rand_pseudo_bytes(unsigned char *buf, int num)
{
    (void)buf;
    (void)num;

    return 9876;
}

static int stub_rand_status(void)
{
    return 5432;
}
#endif /* OPENSSL_EXTRA && !WOLFSSL_NO_OPENSSL_RAND_CB */

int test_wolfSSL_RAND_set_rand_method(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(WOLFSSL_NO_OPENSSL_RAND_CB)
    RAND_METHOD rand_methods = {NULL, NULL, NULL, NULL, NULL, NULL};
    unsigned char* buf = NULL;
    int num = 0;
    double entropy = 0;
    int ret;
    byte* was_cleanup_called = was_stub_rand_cleanup_called();
    byte* was_add_called = was_stub_rand_add_called();

    ExpectNotNull(buf = (byte*)XMALLOC(32 * sizeof(byte), NULL,
        DYNAMIC_TYPE_TMP_BUFFER));

    ExpectIntNE(wolfSSL_RAND_status(), 5432);
    ExpectIntEQ(*was_cleanup_called, 0);
    wolfssl_rand_cleanup();
    ExpectIntEQ(*was_cleanup_called, 0);


    rand_methods.seed = &stub_rand_seed;
    rand_methods.bytes = &stub_rand_bytes;
    rand_methods.cleanup = &stub_rand_cleanup;
    rand_methods.add = &stub_rand_add;
    rand_methods.pseudorand = &stub_rand_pseudo_bytes;
    rand_methods.status = &stub_rand_status;

    ExpectIntEQ(RAND_set_rand_method(&rand_methods), WOLFSSL_SUCCESS);
    ExpectIntEQ(RAND_seed(buf, num), 123);
    ExpectIntEQ(RAND_bytes(buf, num), 456);
    ExpectIntEQ(RAND_pseudo_bytes(buf, num), 9876);
    ExpectIntEQ(RAND_status(), 5432);

    ExpectIntEQ(*was_add_called, 0);
    /* The function pointer for RAND_add returns int, but RAND_add itself
     * returns void. */
    RAND_add(buf, num, entropy);
    ExpectIntEQ(*was_add_called, 1);
    was_add_called = 0;
    ExpectIntEQ(*was_cleanup_called, 0);
    /* RAND_cleanup() does nothing: the method is still in place. */
    RAND_cleanup();
    ExpectIntEQ(*was_cleanup_called, 0);
    ExpectIntEQ(RAND_status(), 5432);
    wolfssl_rand_cleanup();
    ExpectIntEQ(*was_cleanup_called, 1);
    *was_cleanup_called = 0;


    ret = RAND_set_rand_method(NULL);
    ExpectIntEQ(ret, WOLFSSL_SUCCESS);
    ExpectIntNE(RAND_status(), 5432);
    ExpectIntEQ(*was_cleanup_called, 0);
    wolfssl_rand_cleanup();
    ExpectIntEQ(*was_cleanup_called, 0);

    RAND_set_rand_method(NULL);

    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif /* OPENSSL_EXTRA && !WOLFSSL_NO_OPENSSL_RAND_CB */
    return EXPECT_RESULT();
}

int test_wolfSSL_RAND_bytes(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA)
    const int size1 = RNG_MAX_BLOCK_LEN;        /* in bytes */
    const int size2 = RNG_MAX_BLOCK_LEN + 1;    /* in bytes */
    const int size3 = RNG_MAX_BLOCK_LEN * 2;    /* in bytes */
    const int size4 = RNG_MAX_BLOCK_LEN * 4;    /* in bytes */
    int  max_bufsize;
    byte *my_buf = NULL;
#if defined(OPENSSL_EXTRA) && defined(HAVE_GETPID) && !defined(__MINGW64__) && \
    !defined(__MINGW32__)
    byte seed[16] = {0};
    byte randbuf[8] = {0};
    int pipefds[2] = {0};
    pid_t pid = 0;
    int piped;
#endif

    /* sanity check */
    ExpectIntEQ(RAND_bytes(NULL, 16), 0);
    ExpectIntEQ(RAND_bytes(NULL, 0), 0);

    max_bufsize = size4;

    ExpectNotNull(my_buf = (byte*)XMALLOC(max_bufsize * sizeof(byte), HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));

    ExpectIntEQ(RAND_bytes(my_buf, 0), 1);
    ExpectIntEQ(RAND_bytes(my_buf, -1), 0);

    ExpectNotNull(XMEMSET(my_buf, 0, max_bufsize));
    ExpectIntEQ(RAND_bytes(my_buf, size1), 1);
    ExpectIntEQ(RAND_bytes(my_buf, size2), 1);
    ExpectIntEQ(RAND_bytes(my_buf, size3), 1);
    ExpectIntEQ(RAND_bytes(my_buf, size4), 1);
    ExpectIntEQ(RAND_priv_bytes(my_buf, size1), 1);
    ExpectIntEQ(RAND_priv_bytes(NULL, 16), 0);
    XFREE(my_buf, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);

#if defined(OPENSSL_EXTRA) && defined(HAVE_GETPID) && !defined(__MINGW64__) && \
    !defined(__MINGW32__)
    XMEMSET(seed, 0, sizeof(seed));
    wolfssl_rand_cleanup();

    /* No global methods set. */
    ExpectIntEQ(RAND_seed(seed, sizeof(seed)), 1);

    piped = (pipe(pipefds) == 0);
    ExpectIntEQ(piped, 1);
    pid = piped ? fork() : -1;
    ExpectIntGE(pid, 0);
    if (pid == 0) {
        ssize_t n_written = 0;
        int ok;

        /* Child process. */
        close(pipefds[0]);
        ok = (RAND_bytes(randbuf, sizeof(randbuf)) == 1);
        n_written = write(pipefds[1], randbuf, sizeof(randbuf));
        close(pipefds[1]);
        /* Free the child's copy of the global RNG, inherited from the
         * pre-fork RAND_seed() -- _exit() cleans up nothing, and valgrind
         * tracks the child. */
        wolfssl_rand_cleanup();
    #ifndef NO_SESSION_CACHE
        /* Likewise the child's copy of the session cache: entries left by
         * earlier tests can hold dynamically allocated tickets. */
        wolfSSL_CTX_flush_sessions(NULL, -1);
    #endif
        /* Must terminate via _exit() to avoid provoking LSAN via the atexit
         * handlers. */
        _exit((ok && n_written == sizeof(randbuf)) ? 0 : 1);
    }
    else if (pid > 0) {
        /* Parent process. */
        byte childrand[8] = {0};
        int waitstatus = 0;
        int reaped;

        close(pipefds[1]);
        ExpectIntEQ(RAND_bytes(randbuf, sizeof(randbuf)), 1);
        ExpectIntEQ(read(pipefds[0], childrand, sizeof(childrand)),
            sizeof(childrand));
    #if defined(WOLFSSL_NO_GETPID)
        /* Nothing reseeds the child: the handlers need getpid() too, so
         * without it neither the pid check nor the handlers are there. */
        ExpectBufEQ(randbuf, childrand, sizeof(randbuf));
    #else
        ExpectBufNE(randbuf, childrand, sizeof(randbuf));
    #endif
        close(pipefds[0]);
        /* reap first, whatever happened above; then judge it */
        reaped = (waitpid(pid, &waitstatus, 0) == pid);
        ExpectIntEQ(reaped && WIFEXITED(waitstatus) &&
                    WEXITSTATUS(waitstatus) == 0, 1);
    }
    else if (piped) {
        close(pipefds[0]);
        close(pipefds[1]);
    }
    wolfssl_rand_cleanup();
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_RAND_pseudo_bytes(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA)
    /* use small sizes: wc_PRF() rehashes the whole seed for each output block */
    const int size1 = 32;    /* in bytes */
    const int size2 = 64;    /* in bytes */
    byte *my_buf = NULL;
#if defined(HAVE_GETPID) && !defined(__MINGW64__) && !defined(__MINGW32__)
    const byte canary = 0x5A;
    byte* cbuf = NULL;
    pid_t pid = 0;
    int status = 0;
    int ok = 0;
    int reaped;
#endif

    ExpectIntEQ(RAND_pseudo_bytes(NULL, 16), 0);

    ExpectNotNull(my_buf = (byte*)XMALLOC(size2 * sizeof(byte), HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(XMEMSET(my_buf, 0, size2));

    ExpectIntEQ(RAND_pseudo_bytes(my_buf, 0), 1);
    ExpectIntEQ(RAND_pseudo_bytes(my_buf, size1), 1);
    ExpectIntEQ(RAND_pseudo_bytes(my_buf, size2), 1);
#if !defined(HAVE_GETPID) || defined(__MINGW64__) || defined(__MINGW32__)
    /* No fork() here, so check the negative length directly. */
    ExpectIntEQ(RAND_pseudo_bytes(my_buf, -1), 0);
#endif

    XFREE(my_buf, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);

#if defined(HAVE_GETPID) && !defined(__MINGW64__) && !defined(__MINGW32__)
    /* Negative length runs in a child so an unfixed build crashes only the
     * child; a canary byte past the buffer catches bounded overruns. */
    pid = fork();
    ExpectIntGE(pid, 0);
    if (pid == 0) {
        cbuf = (byte*)XMALLOC((size_t)size1 + 1, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER);
        if (cbuf != NULL) {
            XMEMSET(cbuf, 0, (size_t)size1);
            cbuf[size1] = canary;
            ok = (RAND_pseudo_bytes(cbuf, -1) == 0) &&
                 (cbuf[size1] == canary);
            XFREE(cbuf, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        }
        /* _exit() skips atexit handlers, so free inherited state first. */
        wolfssl_rand_cleanup();
    #ifndef NO_SESSION_CACHE
        wolfSSL_CTX_flush_sessions(NULL, -1);
    #endif
        _exit(ok ? 0 : 1);
    }
    else if (pid > 0) {
        /* reap first, whatever happened above; then judge it */
        reaped = (waitpid(pid, &status, 0) == pid);
        ExpectIntEQ(reaped && WIFEXITED(status) &&
                    WEXITSTATUS(status) == 0, 1);
    }
#endif /* HAVE_GETPID && !MINGW */
#endif /* OPENSSL_EXTRA */
    return EXPECT_RESULT();
}

int test_wolfSSL_RAND_load_file(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM) && \
    defined(HAVE_HASHDRBG)
    /* NULL fname must fail. */
    ExpectIntEQ(RAND_load_file(NULL, 32), -1);

    /* A non-existent path must fail. */
    ExpectIntEQ(RAND_load_file("/no/such/file/wolfssl_rand_load_file_test",
        32), -1);

#if defined(__linux__) || defined(__FreeBSD__)
    /* Reading from the OS entropy source returns the requested byte count. */
    ExpectIntEQ(RAND_load_file("/dev/urandom", 32), 32);

    /* len < 0 caps at the implementation default (1 MB, matching OpenSSL's
     * RAND_LOAD_BUF_SIZE). */
    ExpectIntEQ(RAND_load_file("/dev/urandom", -1), 1L << 20);

    /* len == 0 short-circuits to 0. */
    ExpectIntEQ(RAND_load_file("/dev/urandom", 0), 0);
#endif

    wolfssl_rand_cleanup();
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_RAND(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA)
    byte seed[16];

    XMEMSET(seed, 0, sizeof(seed));

    /* No global methods set. */
    ExpectIntEQ(RAND_seed(seed, sizeof(seed)), 1);
    ExpectIntEQ(RAND_poll(), 1);
    wolfssl_rand_cleanup();

    ExpectIntEQ(RAND_egd(NULL), -1);
#ifndef NO_FILESYSTEM
    {
        char fname[100];

        ExpectNotNull(RAND_file_name(fname, (sizeof(fname) - 1)));
        ExpectIntEQ(RAND_write_file(NULL), 0);
    }
#endif
#endif
    return EXPECT_RESULT();
}


#if defined(OPENSSL_EXTRA) && !defined(OPENSSL_EXTRA_NO_BN) && \
    !defined(SINGLE_THREADED)
#define RAND_THREADS        4
#define RAND_THREAD_ROUNDS  64
#define RAND_THREAD_SZ      32

typedef struct RandThreadData {
    byte (*out)[RAND_THREAD_SZ];
    int ok;
} RandThreadData;

static THREAD_RETURN WOLFSSL_THREAD test_RAND_thread(void* arg)
{
    RandThreadData* data = (RandThreadData*)arg;
    BIGNUM* bn = BN_new();
    int ok = (bn != NULL);
    int i;

    for (i = 0; ok && (i < RAND_THREAD_ROUNDS); i++) {
        ok = (RAND_bytes(data->out[i], RAND_THREAD_SZ) == 1) &&
             (BN_rand(bn, 256, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY) == 1) &&
             (RAND_status() == 1);
        if (ok && ((i % 16) == 0)) {
            ok = (RAND_poll() == 1);
        }
    }
    BN_free(bn);
    data->ok = ok;
    WOLFSSL_RETURN_FROM_THREAD(0);
}
#endif

/* Threads sharing the global RNG all succeed and never get the same bytes. */
int test_wolfSSL_RAND_threads(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(OPENSSL_EXTRA_NO_BN) && \
    !defined(SINGLE_THREADED)
    static byte out[RAND_THREADS * RAND_THREAD_ROUNDS][RAND_THREAD_SZ];
    RandThreadData data[RAND_THREADS];
    THREAD_TYPE threads[RAND_THREADS];
    byte seed[16];
    int total = RAND_THREADS * RAND_THREAD_ROUNDS;
    int started = 0;
    int i;
    int j;

    XMEMSET(seed, 0, sizeof(seed));
    XMEMSET(out, 0, sizeof(out));
    XMEMSET(data, 0, sizeof(data));

    /* Create the global RNG before any thread uses it. */
    ExpectIntEQ(RAND_seed(seed, sizeof(seed)), 1);

    while ((started < RAND_THREADS) && EXPECT_SUCCESS()) {
        data[started].out = &out[started * RAND_THREAD_ROUNDS];
        ExpectIntEQ(wolfSSL_NewThread(&threads[started], test_RAND_thread,
            &data[started]), 0);
        if (EXPECT_SUCCESS()) {
            started++;
        }
    }
    for (i = 0; i < started; i++) {
        ExpectIntEQ(wolfSSL_JoinThread(threads[i]), 0);
    }
    for (i = 0; i < started; i++) {
        ExpectIntEQ(data[i].ok, 1);
    }
    for (i = 0; EXPECT_SUCCESS() && (i < total); i++) {
        for (j = i + 1; j < total; j++) {
            ExpectBufNE(out[i], out[j], RAND_THREAD_SZ);
        }
    }

    wolfssl_rand_cleanup();
#endif
    return EXPECT_RESULT();
}

#if defined(WC_RNG_SEED_CB) && defined(OPENSSL_EXTRA)
static int wc_DummyGenerateSeed(OS_Seed* os, byte* output, word32 sz)
{
    word32 i;
    for (i = 0; i < sz; i++ )
        output[i] = (byte)i;

    (void)os;

    return 0;
}
#endif /* WC_RNG_SEED_CB */


int test_wolfSSL_RAND_poll(void)
{
    EXPECT_DECLS;

#if defined(OPENSSL_EXTRA)
     byte seed[16];
    byte rand1[16];
#ifdef WC_RNG_SEED_CB
    byte rand2[16];
#endif

    XMEMSET(seed, 0, sizeof(seed));
    ExpectIntEQ(RAND_seed(seed, sizeof(seed)), 1);
    ExpectIntEQ(RAND_poll(), 1);
    ExpectIntEQ(RAND_bytes(rand1, 16), 1);
    wolfssl_rand_cleanup();

#ifdef WC_RNG_SEED_CB
    /* Test with custom seed and poll */
    wc_SetSeed_Cb(wc_DummyGenerateSeed);

    ExpectIntEQ(RAND_seed(seed, sizeof(seed)), 1);
    ExpectIntEQ(RAND_bytes(rand1, 16), 1);
    wolfssl_rand_cleanup();

    /* test that the same value is generated twice with dummy seed function */
    ExpectIntEQ(RAND_seed(seed, sizeof(seed)), 1);
    ExpectIntEQ(RAND_bytes(rand2, 16), 1);
    ExpectIntEQ(XMEMCMP(rand1, rand2, 16), 0);
    wolfssl_rand_cleanup();

    /* test that doing a poll is reseeding RNG */
    ExpectIntEQ(RAND_seed(seed, sizeof(seed)), 1);
    ExpectIntEQ(RAND_poll(), 1);
    ExpectIntEQ(RAND_bytes(rand2, 16), 1);
    ExpectIntNE(XMEMCMP(rand1, rand2, 16), 0);

    /* reset the seed function used */
    wc_SetSeed_Cb(WC_GENERATE_SEED_DEFAULT);
#endif
    wolfssl_rand_cleanup();

    ExpectIntEQ(RAND_egd(NULL), -1);
#endif

    return EXPECT_RESULT();
}

