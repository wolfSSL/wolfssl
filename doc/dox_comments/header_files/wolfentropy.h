/*!
    \ingroup wolfEntropy
    \brief Gets raw entropy without DRBG processing.

    For SP 800-90B assessment only, not for seeding.  Output is not
    conditioned and is not gated on the startup health test, so samples can
    be collected from a source that fails it.  Creates the mutex and SHA-3
    object on first use.

    \return 0 On success
    \return BAD_FUNC_ARG If raw is NULL or cnt is not positive
    \return BAD_MUTEX_E Unable to lock mutex
    \return Negative Other failure (setup, noise collection, thread)

    \param raw Buffer for entropy
    \param cnt Bytes to retrieve

    \note Thread safety: Safe to call from multiple threads. Not safe in builds
    without atomic operation support (WOLFSSL_NO_ATOMICS).

    _Example_
    \code
    byte raw[32];
    int ret = wc_Entropy_GetRawEntropy(raw, sizeof(raw));
    \endcode

    \sa wc_Entropy_GetRawEntropy64
    \sa wc_Entropy_Get
    \sa wc_Entropy_Status
    \sa wc_Entropy_GetVersion
*/
int wc_Entropy_GetRawEntropy(unsigned char* raw, int cnt);

/*!
    \ingroup wolfEntropy
    \brief Gets full-width raw noise samples for SP 800-90B assessment.

    Same collection path as wc_Entropy_GetRawEntropy(), but each sample is
    the complete 64-bit time delta rather than its 8 least-significant bits.
    Samples are raw and unconditioned, and are not passed through the health
    tests. They are stored in host byte order; serialize explicitly (for
    example to little-endian) before writing assessment files.

    Only available when the time source is a free-running 64-bit counter
    (x86 rdtsc, aarch64 CNTVCT_EL0, 32-bit Arm CNTVCT, Apple or Windows).
    Other time sources return NOT_COMPILED_IN: those that wrap early, such as
    POSIX tv_nsec or a 32-bit custom counter, and the counter thread, whose
    reads are not coherent on 32-bit CPUs. A custom
    CUSTOM_ENTROPY_TIMEHIRES that is a free-running 64-bit counter can opt in
    by defining WOLFSSL_ENTROPY_TIMEHIRES_64BIT.

    raw[0] spans the interval since the previous sample taken by any caller,
    so it is not representative of a single measurement. Discard it, or
    collect in large contiguous blocks, when assessing.

    \return 0 On success
    \return BAD_FUNC_ARG If raw is NULL or cnt is not positive
    \return NOT_COMPILED_IN If the time source is not a free-running 64-bit
    counter
    \return BAD_MUTEX_E If the entropy mutex cannot be locked
    \return negative On initialization or hash failure (for example when the
    FIPS module is not operational), or if the counter thread cannot start

    \param raw Buffer for samples
    \param cnt Number of 64-bit samples to retrieve (not bytes)

    _Example_
    \code
    word64 raw[1024];
    int ret = wc_Entropy_GetRawEntropy64(raw, 1024);
    \endcode

    \sa wc_Entropy_GetRawEntropy
    \sa wc_Entropy_Get
*/
int wc_Entropy_GetRawEntropy64(word64* raw, int cnt);

/*!
    \ingroup wolfEntropy
    \brief Gets processed entropy with specified bits.

    Creates mutex and SHA-3 state on first use; runs the startup health test
    if none has passed since the last reset (returns failure directly without
    retrying).

    If len is 0, writes nothing and samples no noise (entropy may be NULL),
    but still performs setup/startup testing and reports standing state.
    Calls that run no test occupy no failure-window slot.

    \return 0 On success
    \return BAD_FUNC_ARG If bits <= 0 or > MAX_ENTROPY_BITS, or entropy is
    NULL with len > 0
    \return BAD_MUTEX_E When unable to lock mutex
    \return ENTROPY_RT_E, ENTROPY_APT_E Intermittent health test failure
    (retryable)
    \return ENTROPY_RT_PERMANENT_E, ENTROPY_APT_PERMANENT_E Persistent failure
    latched (SP800-90B 4.3 req 2; out of service).  Only in builds that
    define ENTROPY_PERMANENT_FAIL_LATCH - see wc_Entropy_Status()
    \return Negative Other failure: SHA-3 setup, update or final error,
    INTERRUPTED_E from a caught signal, or counter-thread creation failure

    \param bits Entropy bits required (1 to MAX_ENTROPY_BITS)
    \param entropy Buffer for entropy (may be NULL if len is 0)
    \param len Buffer size in bytes; if 0, primes the source and reports
    its state without sampling

    \note Thread safety: Safe to call from multiple threads. Not safe in builds
    without atomic operation support (WOLFSSL_NO_ATOMICS).

    _Example_
    \code
    byte entropy[32];
    int ret = wc_Entropy_Get(256, entropy, sizeof(entropy));
    \endcode

    \sa wc_Entropy_GetRawEntropy
    \sa wc_Entropy_GetRawEntropy64
    \sa wc_Entropy_Status
    \sa wc_Entropy_GetVersion

    \par Supplying your own counter
    The entropy source samples a high resolution counter for timing jitter.
    CUSTOM_ENTROPY_TIMEHIRES overrides which counter it uses.  It is a build
    time macro, not a runtime callback: define it to the name of a function
    returning word64.  Requires HAVE_ENTROPY_MEMUSE (--enable-wolfEntropy).

    Without it, wolfentropy.c picks a counter in this order: a per platform
    hardware counter if it has one for the target, otherwise a counter thread
    when ENTROPY_MEMUSE_THREAD is set, otherwise the build fails.  A custom
    counter is checked before all of those and always wins, so on a platform
    with no hardware counter it means the counter thread is not used at all,
    and setting ENTROPY_MEMUSE_THREAD as well changes nothing.

    The counter needs resolution, not accuracy.  It only has to advance
    quickly, and need not be monotonic or related to wall clock time.

    \code
    // Replacing a hardware counter, on a platform that already has one.
    // Build with -DCUSTOM_ENTROPY_TIMEHIRES=my_cycle_counter
    word64 my_cycle_counter(void)
    {
        return (word64)board_read_cycle_count();
    }

    // Avoiding the counter thread, on a platform that has no hardware
    // counter and would otherwise spin one up.
    // Build with -DCUSTOM_ENTROPY_TIMEHIRES=my_tick
    word64 my_tick(void)
    {
        return (word64)my_rtos_tick_count();
    }
    \endcode
*/
int wc_Entropy_Get(int bits, unsigned char* entropy, word32 len);

/*!
    \ingroup wolfEntropy
    \brief Tests entropy source on demand.

    Creates the mutex and SHA-3 object on first use.

    Runs startup health test (SP800-90B 4.3 req 5). On ENTROPY_MEMUSE_THREADED
    builds, starts counter thread for the test duration. Does not update the
    persistent failure window or clear latched state.

    \return  0 on success - this does not clear a latched failure.
    \return  ENTROPY_RT_E or ENTROPY_APT_E on health test failure.
    \return  BAD_MUTEX_E when unable to lock mutex.
    \return  MEMORY_E when the counter thread could not be created, or when
    the SHA-3 object cannot be allocated; the pthread ports may instead
    report pthread_detach()'s positive errno, which
    wolfSSL_NewThreadNoJoin() passes through.
    \return  Negative Other failure: SHA-3 setup or health-test internal
    error.

    \note Thread safety: Safe to call from multiple threads. Not safe in builds
    without atomic operation support (WOLFSSL_NO_ATOMICS).

    _Example_
    \code
    int ret = wc_Entropy_OnDemandTest();
    \endcode

    \sa wc_Entropy_Get
    \sa wc_Entropy_Status
    \sa wc_Entropy_GetVersion
*/
int wc_Entropy_OnDemandTest(void);

/*!
    \ingroup wolfEntropy
    \brief Reports whether the entropy source has latched a permanent
    health-test failure.

    SP800-90B 4.3 req 2 persistent-failure latch: triggers when
    ENTROPY_FAIL_CUTOFF attempts fail within a sliding window of
    ENTROPY_FAIL_WINDOW attempts. Once latched, wc_Entropy_Get() produces no
    output until the source is reconstructed (full wolfCrypt_Cleanup() and
    wolfCrypt_Init()).

    Requires ENTROPY_PERMANENT_FAIL_LATCH (auto-enabled by
    ENTROPY_MEMUSE_FORCE_FAILURE unless ENTROPY_NO_PERMANENT_FAIL_LATCH is
    defined); otherwise no window is kept and permanent codes are never
    returned.

    Read-only: samples nothing, runs no health test, and leaves the failure
    window untouched.  Reports WC_INIT_E if uninitialized or if no startup
    health test has passed (e.g., after wc_Entropy_GetRawEntropy() only or a
    health-test reset).

    \return 0 A startup health test has passed and nothing is latched
    \return WC_INIT_E The source is not initialized, or is initialized but
    no startup health test has passed yet
    \return ENTROPY_RT_PERMANENT_E Repetition test triggered cutoff latch
    \return ENTROPY_APT_PERMANENT_E Adaptive proportion test triggered the
    cutoff latch
    \return BAD_MUTEX_E When unable to lock mutex

    \note Thread safety: Safe to call from multiple threads. Not safe in builds
    without atomic operation support (WOLFSSL_NO_ATOMICS).

    _Example_
    \code
    int ret = wc_Entropy_Status();
    if ((ret == ENTROPY_RT_PERMANENT_E) || (ret == ENTROPY_APT_PERMANENT_E)) {
        /* Source out of service: log fault and re-init */
    }
    \endcode

    \sa wc_Entropy_OnDemandTest
    \sa wc_Entropy_Get
*/
int wc_Entropy_Status(void);

/*!
    \ingroup wolfEntropy
    \brief Tells you which version of wolfEntropy you are running.

    Handy for logs and reports.  The string belongs to wolfSSL: read
    it, do not change or free it.

    \return "wolfEntropy vX.Y.Zt" Version string.  Never NULL.

    _Example_
    \code
    printf("entropy source: %s\n", wc_Entropy_GetVersion());
    \endcode

    \sa wc_Entropy_Get
    \sa wc_Entropy_GetRawEntropy
    \sa wc_Entropy_OnDemandTest
    \sa wc_Entropy_Status
*/
const char* wc_Entropy_GetVersion(void);
