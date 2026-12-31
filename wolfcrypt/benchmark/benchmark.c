/* benchmark.c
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


/* wolfCrypt benchmark */

/* Some common, optional build settings:
 * these can also be set in wolfssl/options.h or user_settings.h
 * -------------------------------------------------------------
 * make the binary always use CSV format:
 * WOLFSSL_BENCHMARK_FIXED_CSV
 *
 * choose to use the same units, regardless of scale. pick 1:
 * WOLFSSL_BENCHMARK_FIXED_UNITS_GB
 * WOLFSSL_BENCHMARK_FIXED_UNITS_MB
 * WOLFSSL_BENCHMARK_FIXED_UNITS_KB
 * WOLFSSL_BENCHMARK_FIXED_UNITS_B
 *
 * when the output should be in machine-parseable format:
 * GENERATE_MACHINE_PARSEABLE_REPORT
 *
 * use microseconds as the unit of time:
 * BENCH_MICROSECOND
 *
 * display mean, max, min and sd of operation durations:
 * MULTI_VALUE_STATISTICS
 *
 * Enable tracking of the stats into an allocated linked list:
 * (use -print to display results):
 * WC_BENCH_TRACK_STATS
 *
 * set the default devId for cryptocb to the value instead of INVALID_DEVID
 * WC_USE_DEVID=0x1234
 *
 * Turn on benchmark timing debugging (CPU Cycles, RTOS ticks, etc)
 * DEBUG_WOLFSSL_BENCHMARK_TIMING
 *
 * Turn on timer debugging (used when CPU cycles not available)
 * WOLFSSL_BENCHMARK_TIMER_DEBUG
 */

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#if !defined(WOLFSSL_USER_SETTINGS) && !defined(WOLFSSL_NO_OPTIONS_H)
    #include <wolfssl/options.h>
#endif
#include <wolfssl/wolfcrypt/settings.h> /* also picks up user_settings.h */

/* Macro to disable benchmark */
#ifndef NO_CRYPT_BENCHMARK

#undef WC_ALLOC_DO_ON_FAILURE
#define WC_ALLOC_DO_ON_FAILURE() do { printf("out of memory at benchmark.c L %d\n", __LINE__); ret = MEMORY_E; goto exit; } while (0)

#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/wolfcrypt/wc_port.h>
#include <wolfssl/wolfcrypt/wolfmath.h>
#include <wolfssl/wolfcrypt/memory.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#if defined(WOLFSSL_SHA3) && defined(V5_NONFIPS_SHAKE)
    #include <wolfssl/wolfcrypt/shake.h>
#endif
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/version.h>
#include <wolfssl/wolfcrypt/wc_compat.h>

#if defined(_MSC_VER) && defined(_M_ARM64)
    /* MSVC has no inline asm on ARM64. Pull in the system register intrinsics
     * (_ReadStatusReg, __isb) the AArch64 cycle counter below uses. */
    #include <intrin.h>
#endif

#ifdef WOLFSSL_LINUXKM
    /* remap current_time() -- collides with a function in kernel linux/fs.h */
    #define current_time benchmark_current_time
#endif /* WOLFSSL_LINUXKM */

#ifdef HAVE_CHACHA
    #include <wolfssl/wolfcrypt/chacha.h>
#endif
#ifdef HAVE_POLY1305
    #include <wolfssl/wolfcrypt/poly1305.h>
#endif
#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
    #include <wolfssl/wolfcrypt/chacha20_poly1305.h>
#endif
#ifndef NO_AES
    #include <wolfssl/wolfcrypt/aes.h>
#endif
#ifdef HAVE_CAMELLIA
    #include <wolfssl/wolfcrypt/camellia.h>
#endif
#ifdef WOLFSSL_SM4
    #include <wolfssl/wolfcrypt/sm4.h>
#endif
#ifndef NO_MD5
    #include <wolfssl/wolfcrypt/md5.h>
#endif
#ifndef NO_SHA
    #include <wolfssl/wolfcrypt/sha.h>
#endif
#ifndef NO_SHA256
    #include <wolfssl/wolfcrypt/sha256.h>
#endif
#if defined(WOLFSSL_SHA512) || defined(WOLFSSL_SHA384)
    #include <wolfssl/wolfcrypt/sha512.h>
#endif
#ifdef WOLFSSL_SHA3
    #include <wolfssl/wolfcrypt/sha3.h>
#endif
#ifdef WOLFSSL_SM3
     #include <wolfssl/wolfcrypt/sm3.h>
#endif
#ifndef NO_RSA
    #include <wolfssl/wolfcrypt/rsa.h>
#endif
#ifdef WOLFSSL_RIPEMD
    #include <wolfssl/wolfcrypt/ripemd.h>
#endif
#ifdef WOLFSSL_CMAC
    #include <wolfssl/wolfcrypt/cmac.h>
#endif
#ifndef NO_DH
    #include <wolfssl/wolfcrypt/dh.h>
#endif
#ifndef NO_DES3
    #include <wolfssl/wolfcrypt/des3.h>
#endif
#ifndef NO_RC4
    #include <wolfssl/wolfcrypt/arc4.h>
#endif
#ifndef NO_HMAC
    #include <wolfssl/wolfcrypt/hmac.h>
#endif
#ifdef WOLFSSL_SIPHASH
    #include <wolfssl/wolfcrypt/siphash.h>
#endif
  #include <wolfssl/wolfcrypt/kdf.h>
#ifndef NO_PWDBASED
    #include <wolfssl/wolfcrypt/pwdbased.h>
#endif
#ifdef HAVE_ECC
    #include <wolfssl/wolfcrypt/ecc.h>
#endif
/* bench_ecc() needs the digest size limits from hash.h, so include it here. */
#include <wolfssl/wolfcrypt/hash.h>
#ifdef WOLFSSL_SM2
    #include <wolfssl/wolfcrypt/sm2.h>
#endif
#ifdef HAVE_CURVE25519
    #include <wolfssl/wolfcrypt/curve25519.h>
#endif
#ifdef HAVE_ED25519
    #include <wolfssl/wolfcrypt/ed25519.h>
#endif
#ifdef HAVE_CURVE448
    #include <wolfssl/wolfcrypt/curve448.h>
#endif
#ifdef HAVE_ED448
    #include <wolfssl/wolfcrypt/ed448.h>
#endif
#ifdef WOLFSSL_HAVE_MLKEM
    #include <wolfssl/wolfcrypt/wc_mlkem.h>
#endif
#ifdef WOLFSSL_HAVE_FRODOKEM
    #include <wolfssl/wolfcrypt/wc_frodokem.h>
#endif
#ifdef WOLFSSL_HAVE_HQC
    #include <wolfssl/wolfcrypt/wc_hqc.h>
#endif
#if defined(WOLFSSL_HAVE_LMS)
    #include <wolfssl/wolfcrypt/wc_lms.h>
#endif
#if defined(WOLFSSL_HAVE_XMSS)
    #include <wolfssl/wolfcrypt/wc_xmss.h>
#endif
#if defined(WOLFSSL_HAVE_SLHDSA)
    #include <wolfssl/wolfcrypt/wc_slhdsa.h>
#endif
#ifdef WOLFCRYPT_HAVE_ECCSI
    #include <wolfssl/wolfcrypt/eccsi.h>
#endif
#ifdef WOLFCRYPT_HAVE_SAKKE
    #include <wolfssl/wolfcrypt/sakke.h>
#endif

#if defined(HAVE_FALCON)
    #include <wolfssl/wolfcrypt/falcon.h>
#endif
#if defined(WOLFSSL_HAVE_MLDSA)
    #include <wolfssl/wolfcrypt/wc_mldsa.h>
#endif

#ifdef WOLF_CRYPTO_CB
    #include <wolfssl/wolfcrypt/cryptocb.h>
    #ifdef HAVE_INTEL_QA_SYNC
        #include <wolfssl/wolfcrypt/port/intel/quickassist_sync.h>
    #endif
    #ifdef HAVE_CAVIUM_OCTEON_SYNC
        #include <wolfssl/wolfcrypt/port/cavium/cavium_octeon_sync.h>
    #endif
    #ifdef HAVE_RENESAS_SYNC
        #include <wolfssl/wolfcrypt/port/renesas/renesas_sync.h>
    #endif
    #if defined(WOLFSSL_MAX3266X) || defined(WOLFSSL_MAX3266X_OLD)
        #include <wolfssl/wolfcrypt/port/maxim/max3266x-cryptocb.h>
    #endif
    #ifdef WOLFSSL_MPFS_ATHENA
        #include <wolfssl/wolfcrypt/port/microchip/mpfs_athena.h>
    #endif
    #ifdef WOLFSSL_NRF54L_CRACEN
        #include <wolfssl/wolfcrypt/port/nordic/cracen_cryptocb.h>
    #endif
#endif

#ifdef WOLFSSL_TI_AM64X_R5
    #include <wolfssl/wolfcrypt/port/ti/ti-sa2ul_r5_port.h>
#endif

#ifdef WOLFSSL_ASYNC_CRYPT
    #include <wolfssl/wolfcrypt/async.h>
#endif

#include <wolfssl/wolfcrypt/cpuid.h>

#ifdef USE_FLAT_BENCHMARK_H
    #include "benchmark.h"
#else
    #include "wolfcrypt/benchmark/benchmark.h"
#endif

/* define the max length for each string of metric reported */
#ifndef WC_BENCH_MAX_LINE_LEN
#define WC_BENCH_MAX_LINE_LEN 150
#endif

/* default units per second. See WOLFSSL_BENCHMARK_FIXED_UNITS_* to change */
#define WOLFSSL_FIXED_UNIT "MB" /* may be re-set by fixed units */
#define MILLION_VALUE 1000000.0

#ifdef BENCH_MICROSECOND
    #define WOLFSSL_FIXED_TIME_UNIT "μs"
    #define WOLFSSL_BENCHMARK_FIXED_UNITS_KB
#else
    #define WOLFSSL_FIXED_TIME_UNIT "s"
#endif

#if defined(WOLFSSL_TRACK_MEMORY_VERBOSE) && !defined(WOLFSSL_STATIC_MEMORY)
    #define WC_BENCH_HEAP_TRACKING
#endif

#if defined(HAVE_STACK_SIZE_VERBOSE)
    #define WC_BENCH_STACK_TRACKING
#endif

#if (defined(WC_BENCH_HEAP_TRACKING) || defined(WC_BENCH_STACK_TRACKING)) && \
    (WC_BENCH_MAX_LINE_LEN < 240)
    #undef WC_BENCH_MAX_LINE_LEN
    #define WC_BENCH_MAX_LINE_LEN 240
#endif

#if defined(WC_BENCH_HEAP_TRACKING) || defined(WC_BENCH_STACK_TRACKING)
    #include <wolfssl/wolfcrypt/mem_track.h>
#endif

#ifdef WC_BENCH_STACK_TRACKING
static long bench_last_stack_bytes;
#define BENCH_LAST_STACK_BYTES bench_last_stack_bytes
#else
#define BENCH_LAST_STACK_BYTES 0
#endif

#ifdef WC_BENCH_HEAP_TRACKING
static long bench_heap_baseline_allocs;
static long bench_heap_baseline_bytes;

static WC_INLINE void bench_heap_checkpoint_prepare(void)
{
    (void)wolfCrypt_heap_peakAllocs_checkpoint();
    bench_heap_baseline_allocs = wolfCrypt_heap_peakAllocs_checkpoint();
    (void)wolfCrypt_heap_peakBytes_checkpoint();
    bench_heap_baseline_bytes  = wolfCrypt_heap_peakBytes_checkpoint();
}

static WC_INLINE void bench_heap_checkpoint_measure(long* allocs,
                                                    long* bytes)
{
    long peak_allocs = wolfCrypt_heap_peakAllocs_checkpoint();
    long peak_bytes  = wolfCrypt_heap_peakBytes_checkpoint();

    if (allocs != NULL) {
        long relative = peak_allocs - bench_heap_baseline_allocs;
        *allocs = (relative > 0) ? relative : 0;
    }
    if (bytes != NULL) {
        long relative = peak_bytes - bench_heap_baseline_bytes;
        *bytes = (relative > 0) ? relative : 0;
    }

    bench_heap_baseline_allocs = wolfCrypt_heap_peakAllocs_checkpoint();
    bench_heap_baseline_bytes  = wolfCrypt_heap_peakBytes_checkpoint();
}
#else
static WC_INLINE void bench_heap_checkpoint_prepare(void) {}
static WC_INLINE void bench_heap_checkpoint_measure(long* allocs,
                                                    long* bytes)
{
    if (allocs != NULL)
        *allocs = 0;
    if (bytes != NULL)
        *bytes = 0;
}
#endif

#ifdef WC_BENCH_STACK_TRACKING
static WC_INLINE void bench_stack_checkpoint_prepare(void)
{
    (void)StackSizeHWMReset();
    bench_last_stack_bytes = (long)StackSizeHWM_OffsetCorrected();
}

static WC_INLINE long bench_stack_checkpoint_measure(void)
{
    long used = (long)StackSizeHWM_OffsetCorrected();

    used -= bench_last_stack_bytes;
    if (used < 0)
        used = 0;
    (void)StackSizeHWMReset();
    bench_last_stack_bytes = used;
    return used;
}
#else
static WC_INLINE void bench_stack_checkpoint_prepare(void) {}
static WC_INLINE long bench_stack_checkpoint_measure(void)
{
    return 0;
}
#endif

#if defined(WC_BENCH_HEAP_TRACKING) || defined(WC_BENCH_STACK_TRACKING)
static int bench_stats_resources_prepared;
#ifdef WC_BENCH_HEAP_TRACKING
static long bench_stats_heap_setup_allocs;
static long bench_stats_heap_setup_bytes;
#endif
#ifdef WC_BENCH_STACK_TRACKING
static long bench_stats_stack_setup_bytes;
#endif

static WC_INLINE void bench_stats_reset_setup_offsets(void)
{
#ifdef WC_BENCH_HEAP_TRACKING
    bench_stats_heap_setup_allocs = 0;
    bench_stats_heap_setup_bytes  = 0;
#endif
#ifdef WC_BENCH_STACK_TRACKING
    bench_stats_stack_setup_bytes = 0;
#endif
}
#endif

static WC_INLINE void bench_stats_prepare(void)
{
    bench_heap_checkpoint_prepare();
    bench_stack_checkpoint_prepare();
#if defined(WC_BENCH_HEAP_TRACKING) || defined(WC_BENCH_STACK_TRACKING)
    bench_stats_reset_setup_offsets();
    bench_stats_resources_prepared = 1;
#endif
}

#if defined(WC_BENCH_HEAP_TRACKING) || defined(WC_BENCH_STACK_TRACKING)
static WC_INLINE void bench_append_memory_info(char* buffer, size_t size,
    int asCsv, long heapAllocs, long heapBytes, long stackBytes)
{
    size_t len;

    if (heapAllocs < 0)
        heapAllocs = 0;
    if (heapBytes < 0)
        heapBytes = 0;
    if (stackBytes < 0)
        stackBytes = 0;

    len = XSTRLEN(buffer);
    if (len == 0)
        return;

    if (buffer[len - 1] == '\n') {
        buffer[--len] = '\0';
    }

    if (asCsv) {
        if (len > 0 && buffer[len - 1] == '\n') {
            buffer[--len] = '\0';
        }
        if (len > 0 && buffer[len - 1] == ',') {
            buffer[--len] = '\0';
        }
        XSNPRINTF(buffer + len, size - len, ",%ld,%ld,%ld\n",
            heapBytes, heapAllocs, stackBytes);
        return;
    }
    else {
        int first = 1;
        XSNPRINTF(buffer + len, size - len, " [");
        len = XSTRLEN(buffer);
        XSNPRINTF(buffer + len, size - len,
            "%sheap %ld bytes (%ld allocs)",
            first ? "" : ", ", heapBytes, heapAllocs);
        first = 0;
        len = XSTRLEN(buffer);
        XSNPRINTF(buffer + len, size - len,
            "%sstack %ld bytes", first ? "" : ", ", stackBytes);
        len = XSTRLEN(buffer);
        XSNPRINTF(buffer + len, size - len, "]");
        len = XSTRLEN(buffer);
    }

    len = XSTRLEN(buffer);
    if (len == 0 || buffer[len - 1] != '\n') {
        if (len + 1 < size) {
            buffer[len++] = '\n';
            buffer[len] = '\0';
        }
    }
}
#else
static WC_INLINE void bench_append_memory_info(char* buffer, size_t size,
    int asCsv, long heapAllocs, long heapBytes, long stackBytes)
{
    (void)buffer;
    (void)size;
    (void)asCsv;
    (void)heapAllocs;
    (void)heapBytes;
    (void)stackBytes;
}
#endif

#ifdef MULTI_VALUE_STATISTICS
    #define STATS_CLAUSE_SEPARATOR ""
    #define DECLARE_MULTI_VALUE_STATS_VARS() double max = 0, min = 0, sum = 0,\
                                         squareSum = 0, prev = 0, delta;\
                                         int    runs = 0;
    #define RECORD_MULTI_VALUE_STATS()  if (runs == 0) {\
                                            delta = current_time(0) - start;\
                                            min = delta;\
                                            max = delta;\
                                        }\
                                        else {\
                                            delta = current_time(0) - prev;\
                                        }\
                                        if (max < delta)\
                                            max = delta;\
                                        else if (min > delta)\
                                            min = delta;\
                                        sum += delta;\
                                        squareSum += delta * delta;\
                                        runs++;\
                                        prev = current_time(0)
    #define RESET_MULTI_VALUE_STATS_VARS()   prev = 0;\
                                        runs = 0;\
                                        sum  = 0;\
                                        squareSum = 0
#else
    #define STATS_CLAUSE_SEPARATOR "\n"
    #define DECLARE_MULTI_VALUE_STATS_VARS()
    #define RECORD_MULTI_VALUE_STATS()  WC_DO_NOTHING
    #define RESET_MULTI_VALUE_STATS_VARS()   WC_DO_NOTHING
#endif

#ifdef WOLFSSL_NO_FLOAT_FMT
    #define FLT_FMT "%0ld,%09lu"
    #define FLT_FMT_PREC "%0ld.%0*lu"
    #define FLT_FMT_PREC2 FLT_FMT_PREC
    #define FLT_FMT_ARGS(x) (long)(x), ((x) < 0) ?                        \
        (unsigned long)(-(((x) - (double)(long)(x)) * 1000000000.0)) :    \
        (unsigned long)(((x) - (double)(long)(x)) * 1000000000.0)
    static const double pow_10_array[] = { 0.0, 1.0, 10.0, 100.0, 1000.0, \
                                           10000.0, 100000.0, 1000000.0,  \
                                           10000000.0, 100000000.0,       \
                                           1000000000.0 };
    #define FLT_FMT_PREC_ARGS(p, x) \
            (long)(x), \
                p, \
            (x) >= 0.0 ?                                                  \
                (unsigned long int)((((x) - (double)(long)(x)) *          \
                                     pow_10_array[(p)+1]) + 0.5) :        \
                (unsigned long int)((((-(x)) - (double)((long)-(x))) *    \
                                     pow_10_array[(p)+1]) + 0.5)
    #define FLT_FMT_PREC2_ARGS(w, p, x) FLT_FMT_PREC_ARGS(p, x)
#else
    #define FLT_FMT "%f"
    #define FLT_FMT_PREC "%.*f"
    #define FLT_FMT_PREC2 "%*.*f"
    #define FLT_FMT_ARGS(x) x
    #define FLT_FMT_PREC_ARGS(p, x) p, x
    #define FLT_FMT_PREC2_ARGS(w, p, x) w, p, x
#endif /* WOLFSSL_NO_FLOAT_FMT */

#ifdef WOLFSSL_ESPIDF
    #include <wolfssl/wolfcrypt/port/Espressif/esp32-crypt.h>

    /* Benchmark uses 64 bit integer formatting support. When new nanolib is
     * enabled, all if the values in report are blank. */
    #ifdef CONFIG_NEWLIB_NANO_FORMAT
        #if CONFIG_NEWLIB_NANO_FORMAT == 1
            #error "Nano newlib formatting must not be enabled for benchmark"
        #endif
    #endif
    #if ESP_IDF_VERSION_MAJOR >= 5
        #define TFMT "%lu"
    #else
        #define TFMT "%d"
    #endif

    #ifdef configTICK_RATE_HZ
        /* Define CPU clock cycles per tick of FreeRTOS clock
         *   CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ is typically a value like 240
         *   configTICK_RATE_HZ is typically 100 or 1000.
         **/
        #if defined(CONFIG_IDF_TARGET_ESP8266)
            #ifndef CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ
                #define CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ \
                        CONFIG_ESP8266_DEFAULT_CPU_FREQ_MHZ
            #endif
            #ifndef CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ
                #define CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ configCPU_CLOCK_HZ
            #endif
        #endif
        #ifndef CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ
            /* This section is for pre-v5 ESP-IDF */
            #if defined(CONFIG_ESP32_DEFAULT_CPU_FREQ_MHZ)
                #define CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ \
                        CONFIG_ESP32_DEFAULT_CPU_FREQ_MHZ
            #elif defined(CONFIG_ESP32C2_DEFAULT_CPU_FREQ_MHZ)
                #define CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ \
                        CONFIG_ESP32C2_DEFAULT_CPU_FREQ_MHZ
            #elif defined(CONFIG_ESP32S2_DEFAULT_CPU_FREQ_MHZ)
                #define CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ \
                        CONFIG_ESP32S2_DEFAULT_CPU_FREQ_MHZ
            #elif defined(CONFIG_ESP32S3_DEFAULT_CPU_FREQ_MHZ)
                #define CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ \
                        CONFIG_ESP32S3_DEFAULT_CPU_FREQ_MHZ
            #elif defined(CONFIG_ESP32H2_DEFAULT_CPU_FREQ_MHZ)
                #define CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ \
                        CONFIG_ESP32H2_DEFAULT_CPU_FREQ_MHZ
            #else
                /* TODO unsupported */
            #endif /* older CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ */
        #endif
        #define CPU_TICK_CYCLES (                               \
              (CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ * MILLION_VALUE) \
              / configTICK_RATE_HZ                              \
            )
    #endif /* WOLFSSL_ESPIDF configTICK_RATE_HZ */

    #if defined(CONFIG_IDF_TARGET_ESP32C2)
        #include "driver/gptimer.h"
        static gptimer_handle_t esp_gptimer = NULL;
        static gptimer_config_t esp_timer_config = {
                            .clk_src = GPTIMER_CLK_SRC_DEFAULT,
                            .direction = GPTIMER_COUNT_UP,
                            .resolution_hz = CONFIG_XTAL_FREQ * 100000,
                         };
    #elif defined(CONFIG_IDF_TARGET_ESP32C3) || \
          defined(CONFIG_IDF_TARGET_ESP32C5) || \
          defined(CONFIG_IDF_TARGET_ESP32C6)
        #include <esp_cpu.h>
        #if ESP_IDF_VERSION_MAJOR >= 5
            #include <driver/gptimer.h>
        #endif
        #ifdef WOLFSSL_BENCHMARK_TIMER_DEBUG
            #define RESOLUTION_SCALE 100
            /* CONFIG_XTAL_FREQ = 40, CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ = 160  */
            static gptimer_handle_t esp_gptimer = NULL;
            static gptimer_config_t esp_timer_config = {
                .clk_src = GPTIMER_CLK_SRC_DEFAULT,
                .direction = GPTIMER_COUNT_UP,
                /* CONFIG_XTAL_FREQ = 40,
                 * CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ = 160  */
                .resolution_hz = CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ *
                                 (MILLION_VALUE / RESOLUTION_SCALE),
                };
        #endif /* WOLFSSL_BENCHMARK_TIMER_DEBUG */

    #elif defined(CONFIG_IDF_TARGET_ESP32) || \
          defined(CONFIG_IDF_TARGET_ESP32S2) || \
          defined(CONFIG_IDF_TARGET_ESP32S3)
        #include <xtensa/hal.h>
    #elif defined(CONFIG_IDF_TARGET_ESP8266)
        /* no CPU HAL for ESP8266, we'll use RTOS tick calc estimates */
        #include <FreeRTOS.h>
        #include <esp_system.h>
        #include <esp_timer.h>
        #include <xtensa/hal.h>
    #elif defined(CONFIG_IDF_TARGET_ESP32H2)
        /* TODO add ESP32-H2 benchmark support */
    #else
        /* Other platform */
    #endif
    #include <esp_log.h>
#endif /* WOLFSSL_ESPIDF */

#if defined(HAVE_PTHREAD) ||                                          \
    (!defined(NO_CRYPT_BENCHMARK) && !defined(NO_STDIO_FILESYSTEM) && \
     !defined(NO_ERROR_STRINGS) && !defined(NO_MAIN_DRIVER) &&        \
     !defined(BENCH_EMBEDDED))
    #include <errno.h>
    #if !defined(WOLFSSL_ZEPHYR) && !defined(_WIN32)
        #include <unistd.h>
    #endif
#endif

#if defined(WOLFSSL_ZEPHYR) || defined(NO_STDIO_FILESYSTEM) || !defined(XFFLUSH)
    /* fflush in Zephyr doesn't work on stdout and stderr. Use
    * CONFIG_LOG_MODE_IMMEDIATE compilation option instead. */
    #undef  XFFLUSH
    #define XFFLUSH(...) WC_DO_NOTHING
#endif

/* only for stack size check */
#include <wolfssl/wolfcrypt/mem_track.h>

#if defined(WOLFSSL_ASYNC_CRYPT) && !defined(WC_NO_ASYNC_THREADING)
    #define WC_ENABLE_BENCH_THREADING
#endif
/* enable tracking of stats for threaded benchmark */
#if defined(WC_ENABLE_BENCH_THREADING) && !defined(WC_BENCH_TRACK_STATS)
    #define WC_BENCH_TRACK_STATS
#endif

/* The IV sweep builds its row labels into shared buffers at run time, which
 * several benchmark threads would write at once. Refuse the pair for now. */
#if defined(WC_BENCH_AES_IV_SWEEP) && defined(WC_ENABLE_BENCH_THREADING)
    #error "WC_BENCH_AES_IV_SWEEP cannot be used with threaded benchmarks"
#endif

#ifdef GENERATE_MACHINE_PARSEABLE_REPORT
    static const char info_prefix[] = "###, ";
    static const char err_prefix[] = "!!!, ";
#else
    static const char info_prefix[] = "";
    static const char err_prefix[] = "";
#endif


/* printf mappings */
#ifdef FREESCALE_MQX
    #include <mqx.h>
    /* see wc_port.h for fio.h and nio.h includes */
#elif defined(FREESCALE_KSDK_1_3)
    #include "fsl_debug_console.h"
    #include "fsl_os_abstraction.h"

    #undef printf
    #define printf PRINTF
#elif defined(WOLFSSL_DEOS)
    #include <deos.h>
    #include <printx.h>
    #undef printf
    #define printf printx
#elif defined(MICRIUM)
    #if (OS_VERSION < 50000)
        #include <bsp_ser.h>
        void BSP_Ser_Printf (CPU_CHAR* format, ...);
        #undef printf
        #define printf BSP_Ser_Printf
    #endif
#elif defined(WOLFSSL_ZEPHYR)
    #include <stdio.h>
    #include <stdarg.h>
    #define BENCH_EMBEDDED
    #define printf printfk
    static int printfk(const char *fmt, ...)
    {
        int ret;
        char line[WC_BENCH_MAX_LINE_LEN];
        va_list ap;

        va_start(ap, fmt);

        ret = vsnprintf(line, sizeof(line), fmt, ap);
        line[sizeof(line)-1] = '\0';
        printk("%s", line);

        va_end(ap);

        return ret;
    }

#elif defined(WOLFSSL_TELIT_M2MB)
    #include <stdarg.h>
    #include <stdio.h>
    #include <string.h>
    #include "m2m_log.h" /* for M2M_LOG_INFO - not standard API */
    /* remap printf */
    #undef printf
    #define printf M2M_LOG_INFO
    /* OS requires occasional sleep() */
    #ifndef TEST_SLEEP_MS
        #define TEST_SLEEP_MS 50
    #endif
    #define TEST_SLEEP() m2mb_os_taskSleep(M2MB_OS_MS2TICKS(TEST_SLEEP_MS))
    /* don't use file system for these tests, since ./certs dir isn't loaded */
    #undef  NO_FILESYSTEM
    #define NO_FILESYSTEM

/* ANDROID_V454 (for android studio) displays information in a textview
 * and redirects printf to the textview output instead of using
 * __android_log_print() */
#elif defined(ANDROID) && !defined(ANDROID_V454)
    #ifdef XMALLOC_USER
        #include <stdlib.h>  /* we're using malloc / free direct here */
    #endif
    #ifndef STRING_USER
        #include <stdio.h>
    #endif
    #include <android/log.h>

    #define printf(...)       \
             __android_log_print(ANDROID_LOG_DEBUG, "[WOLFCRYPT]", __VA_ARGS__)
    #define fprintf(fp, ...)  \
             __android_log_print(ANDROID_LOG_DEBUG, "[WOLFCRYPT]", __VA_ARGS__)

#elif defined(TI_MCU_PLUS_SDK)
    #include "kernel/nortos/dpl/common/printf.h"
    #define printf printf_

#else
    #if defined(XMALLOC_USER) || defined(FREESCALE_MQX)
        /* MQX classic needs for EXIT_FAILURE */
        #include <stdlib.h>  /* we're using malloc / free direct here */
    #endif

    #if !defined(STRING_USER) && !defined(NO_STDIO_FILESYSTEM)
        #include <string.h>
        #include <stdio.h>
    #endif

    /* enable way for customer to override test/bench printf */
    #ifdef XPRINTF
        #undef  printf
        #define printf XPRINTF
    #elif defined(NETOS)
        int dc_log_printf(char* format, ...);
        #undef printf
        #define printf dc_log_printf
    #endif
#endif

#ifdef HAVE_ASCON
    #include <wolfssl/wolfcrypt/ascon.h>
#endif
#ifdef HAVE_ARGON2
    #include <wolfssl/wolfcrypt/argon2.h>
#endif

#ifdef HAVE_FIPS
    #include <wolfssl/wolfcrypt/fips_test.h>

    static void myFipsCb(int ok, int err, const char* hash)
    {
        printf("%sin my Fips callback, ok = %d, err = %d\n",
               ok ? info_prefix : err_prefix, ok, err);
        printf("%smessage = %s\n", ok ? info_prefix : err_prefix,
               wc_GetErrorString(err));
        printf("%shash = %s\n", ok ? info_prefix : err_prefix, hash);

        if (err == WC_NO_ERR_TRACE(IN_CORE_FIPS_E)) {
            printf("%sIn core integrity hash check failure, copy above hash\n",
                   err_prefix);
            printf("%sinto verifyCore[] in fips_test.c and rebuild\n",
                   err_prefix);
        }
    }
#endif

#ifdef WOLFSSL_STATIC_MEMORY
    static WOLFSSL_HEAP_HINT* HEAP_HINT;
#else
    #define HEAP_HINT NULL
#endif /* WOLFSSL_STATIC_MEMORY */

#ifndef EXIT_FAILURE
#define EXIT_FAILURE 1
#endif

#undef LIBCALL_CHECK_RET
#if defined(NO_STDIO_FILESYSTEM) || defined(NO_ERROR_STRINGS) || \
    defined(NO_MAIN_DRIVER) || defined(BENCH_EMBEDDED)
#define LIBCALL_CHECK_RET(...) (void)(__VA_ARGS__)
#else
#define LIBCALL_CHECK_RET(...) do {                           \
        int _libcall_ret = (__VA_ARGS__);                     \
        if (_libcall_ret < 0) {                               \
            printf("%s%s L%d error %d for \"%s\"\n",          \
                    err_prefix, __FILE__, __LINE__,           \
                    errno, #__VA_ARGS__);                     \
            XFFLUSH(stdout);                                  \
            _exit(1);                                         \
        }                                                     \
    } while(0)
#endif

#undef THREAD_CHECK_RET
#define THREAD_CHECK_RET(...) do {                                   \
        int _thread_ret = (__VA_ARGS__);                             \
        if (_thread_ret != 0) {                                      \
            errno = _thread_ret;                                     \
            printf("%s%s L%d error %d for \"%s\"\n",                 \
                   err_prefix, __FILE__, __LINE__,                   \
                   _thread_ret, #__VA_ARGS__);                       \
            XFFLUSH(stdout);                                         \
            _exit(1);                                                \
        }                                                            \
    } while(0)

/* optional macro to add sleep between tests */
#ifndef TEST_SLEEP
    #define TEST_SLEEP() WC_RELAX_LONG_LOOP()
#endif

#define TEST_STRING    "Everyone gets Friday off."
#define TEST_STRING_SZ 25

/* Bit values for each algorithm that is able to be benchmarked.
 * Common grouping of algorithms also.
 * Each algorithm has a unique value for its type e.g. cipher.
 */
/* Cipher algorithms. */
#define BENCH_AES_CBC            0x00000001
#define BENCH_AES_GCM            0x00000002
#define BENCH_AES_GMAC           0x00400000
#define BENCH_AES_ECB            0x00000004
#define BENCH_AES_XTS            0x00000008
#define BENCH_AES_CTR            0x00000010
#define BENCH_AES_CCM            0x00000020
#define BENCH_CAMELLIA           0x00000100
#define BENCH_ARC4               0x00000200
#define BENCH_CHACHA20           0x00001000
#define BENCH_CHACHA20_POLY1305  0x00002000
#define BENCH_DES                0x00004000
#define BENCH_AES_CFB            0x00010000
#define BENCH_AES_OFB            0x00020000
#define BENCH_AES_SIV            0x00040000
#define BENCH_SM4_CBC            0x00080000
#define BENCH_SM4_GCM            0x00100000
#define BENCH_SM4_CCM            0x00200000
#define BENCH_SM4                (BENCH_SM4_CBC | BENCH_SM4_GCM | BENCH_SM4_CCM)
#define BENCH_AESGCM_SIV         0x00800000
/* Digest algorithms. */
#define BENCH_MD5                0x00000001
#define BENCH_POLY1305           0x00000002
#define BENCH_SHA                0x00000004
#define BENCH_SHA224             0x00000010
#define BENCH_SHA256             0x00000020
#define BENCH_SHA384             0x00000040
#define BENCH_SHA512             0x00000080
#define BENCH_SHA2               (BENCH_SHA224 | BENCH_SHA256 | \
                                  BENCH_SHA384 | BENCH_SHA512)
#define BENCH_SHA3_224           0x00000100
#define BENCH_SHA3_256           0x00000200
#define BENCH_SHA3_384           0x00000400
#define BENCH_SHA3_512           0x00000800
#define BENCH_SHA3               (BENCH_SHA3_224 | BENCH_SHA3_256 | \
                                  BENCH_SHA3_384 | BENCH_SHA3_512)
#define BENCH_SHAKE128           0x00001000
#define BENCH_SHAKE256           0x00002000
#define BENCH_SHAKE              (BENCH_SHAKE128 | BENCH_SHAKE256)
#define BENCH_RIPEMD             0x00004000
#define BENCH_BLAKE2B            0x00008000
#define BENCH_BLAKE2S            0x00010000
#define BENCH_SM3                0x00020000
#define BENCH_ASCON_HASH256      0x00040000
#define BENCH_ASCON_AEAD128      0x00080000
#define BENCH_CSHAKE128          0x00100000
#define BENCH_CSHAKE256          0x00200000
#define BENCH_CSHAKE             (BENCH_CSHAKE128 | BENCH_CSHAKE256)

/* MAC algorithms. */
#define BENCH_CMAC               0x00000001
#define BENCH_HMAC_MD5           0x00000002
#define BENCH_HMAC_SHA           0x00000004
#define BENCH_HMAC_SHA224        0x00000010
#define BENCH_HMAC_SHA256        0x00000020
#define BENCH_HMAC_SHA384        0x00000040
#define BENCH_HMAC_SHA512        0x00000080
#define BENCH_HMAC_SHA3_256      0x00000400
#define BENCH_HMAC_SHA3_384      0x00000800
#define BENCH_HMAC_SHA3_512      0x00001000
#define BENCH_HMAC               (BENCH_HMAC_MD5    | BENCH_HMAC_SHA    | \
                                  BENCH_HMAC_SHA224 | BENCH_HMAC_SHA256 | \
                                  BENCH_HMAC_SHA384 | BENCH_HMAC_SHA512 | \
                                  BENCH_HMAC_SHA3_256 | BENCH_HMAC_SHA3_384 | \
                                  BENCH_HMAC_SHA3_512)
#define BENCH_PBKDF2             0x00000100
#define BENCH_SIPHASH            0x00000200
#define BENCH_KMAC               0x00000400

/* KDF algorithms */
#define BENCH_SRTP_KDF           0x00000001

/* Asymmetric algorithms. */
#define BENCH_RSA_KEYGEN         0x00000001
#define BENCH_RSA                0x00000002
#define BENCH_RSA_SZ             0x00000004
#define BENCH_DH                 0x00000010
#define BENCH_ECC_MAKEKEY        0x00001000
#define BENCH_ECC                0x00002000
#define BENCH_ECC_ENCRYPT        0x00004000
#define BENCH_ECC_ALL            0x00008000
#define BENCH_CURVE25519_KEYGEN  0x00010000
#define BENCH_CURVE25519_KA      0x00020000
#define BENCH_ED25519_KEYGEN     0x00040000
#define BENCH_ED25519_SIGN       0x00080000
#define BENCH_CURVE448_KEYGEN    0x00100000
#define BENCH_CURVE448_KA        0x00200000
#define BENCH_ED448_KEYGEN       0x00400000
#define BENCH_ED448_SIGN         0x00800000
#define BENCH_ECC_P256           0x01000000
#define BENCH_ECC_P384           0x02000000
#define BENCH_ECC_P521           0x04000000
#define BENCH_SM2                0x08000000
#define BENCH_ECCSI_KEYGEN       0x00000020
#define BENCH_ECCSI_PAIRGEN      0x00000040
#define BENCH_ECCSI_VALIDATE     0x00000080
#define BENCH_ECCSI              0x00000400
#define BENCH_SAKKE_KEYGEN       0x10000000
#define BENCH_SAKKE_RSKGEN       0x20000000
#define BENCH_SAKKE_VALIDATE     0x40000000
#define BENCH_SAKKE              0x80000000

/* Post-Quantum Asymmetric algorithms. */
#define BENCH_KYBER512                  0x00000020
#define BENCH_KYBER768                  0x00000040
#define BENCH_KYBER1024                 0x00000080
#define BENCH_KYBER                     (BENCH_KYBER512 | BENCH_KYBER768 | \
                                         BENCH_KYBER1024)
#define BENCH_ML_KEM_512                0x00000020
#define BENCH_ML_KEM_768                0x00000040
#define BENCH_ML_KEM_1024               0x00000080
#define BENCH_ML_KEM                    (BENCH_ML_KEM_512 | BENCH_ML_KEM_768 | \
                                         BENCH_ML_KEM_1024)
#define BENCH_FRODOKEM_640              0x00000100
#define BENCH_FRODOKEM_976              0x00000200
#define BENCH_FRODOKEM_1344             0x00000400
#define BENCH_FRODOKEM                  (BENCH_FRODOKEM_640 | \
                                         BENCH_FRODOKEM_976 | \
                                         BENCH_FRODOKEM_1344)
#define BENCH_HQC_1                     0x00000800
#define BENCH_HQC_3                     0x00001000
#define BENCH_HQC_5                     0x00002000
#define BENCH_HQC                       (BENCH_HQC_1 | BENCH_HQC_3 | \
                                         BENCH_HQC_5)
#define BENCH_FALCON_LEVEL1_SIGN        0x00000001
#define BENCH_FALCON_LEVEL5_SIGN        0x00000002
#define BENCH_ML_DSA_44_SIGN            0x04000000
#define BENCH_ML_DSA_65_SIGN            0x08000000
#define BENCH_ML_DSA_87_SIGN            0x10000000
#define BENCH_ML_DSA_SIGN               (BENCH_ML_DSA_44_SIGN | \
                                         BENCH_ML_DSA_65_SIGN | \
                                         BENCH_ML_DSA_87_SIGN)


/* Post-Quantum Stateful Hash-Based sig algorithms. */
#define BENCH_LMS_HSS                   0x00000001
#define BENCH_XMSS_XMSSMT_SHA256        0x00000002
#define BENCH_XMSS_XMSSMT_SHA512        0x00000004
#define BENCH_XMSS_XMSSMT_SHAKE128      0x00000008
#define BENCH_XMSS_XMSSMT_SHAKE256      0x00000010
#ifndef NO_SHA256
#define BENCH_XMSS_XMSSMT               BENCH_XMSS_XMSSMT_SHA256
#elif defined(WOLFSSL_SHA512)
#define BENCH_XMSS_XMSSMT               BENCH_XMSS_XMSSMT_SHA512
#elif defined(WOLFSSL_SHAKE128)
#define BENCH_XMSS_XMSSMT               BENCH_XMSS_XMSSMT_SHAKE128
#elif defined(WOLFSSL_SHAKE256)
#define BENCH_XMSS_XMSSMT               BENCH_XMSS_XMSSMT_SHAKE256
#else
#define BENCH_XMSS_XMSSMT               0x00000000
#endif
#define BENCH_SLHDSA_SHAKE128S          0x00000020
#define BENCH_SLHDSA_SHAKE128F          0x00000040
#define BENCH_SLHDSA_SHAKE192S          0x00000080
#define BENCH_SLHDSA_SHAKE192F          0x00000100
#define BENCH_SLHDSA_SHAKE256S          0x00000200
#define BENCH_SLHDSA_SHAKE256F          0x00000400
#define BENCH_SLHDSA_SHA2_128S          0x00000800
#define BENCH_SLHDSA_SHA2_128F          0x00001000
#define BENCH_SLHDSA_SHA2_192S          0x00002000
#define BENCH_SLHDSA_SHA2_192F          0x00004000
#define BENCH_SLHDSA_SHA2_256S          0x00008000
#define BENCH_SLHDSA_SHA2_256F          0x00010000
#define BENCH_SLHDSA                    (BENCH_SLHDSA_SHAKE128S | \
                                         BENCH_SLHDSA_SHAKE128F | \
                                         BENCH_SLHDSA_SHAKE192S | \
                                         BENCH_SLHDSA_SHAKE192F | \
                                         BENCH_SLHDSA_SHAKE256S | \
                                         BENCH_SLHDSA_SHAKE256F | \
                                         BENCH_SLHDSA_SHA2_128S | \
                                         BENCH_SLHDSA_SHA2_128F | \
                                         BENCH_SLHDSA_SHA2_192S | \
                                         BENCH_SLHDSA_SHA2_192F | \
                                         BENCH_SLHDSA_SHA2_256S | \
                                         BENCH_SLHDSA_SHA2_256F)

/* Other */
#define BENCH_RNG                0x00000001
#define BENCH_SCRYPT             0x00000002
#if defined(WOLFSSL_DRBG_SHA512) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    #define BENCH_RNG_SHA512         0x00000004
#endif
#define BENCH_RNG_INIT               0x00000008
#if defined(WOLFSSL_DRBG_SHA512) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    #define BENCH_RNG_SHA512_INIT    0x00000010
#endif
#define BENCH_ARGON2             0x00000020
#if defined(WOLFSSL_DRBG_CTR) && !defined(HAVE_SELFTEST)
    #define BENCH_RNG_CTR            0x00000040
    #define BENCH_RNG_CTR_INIT       0x00000080
#endif

#if defined(HAVE_AESGCM) || defined(HAVE_AESCCM) || \
    (defined(HAVE_CHACHA) && defined(HAVE_POLY1305))
/* Define AES_AUTH_ADD_SZ already here, since it's used in the
 * static declaration of `bench_Usage_msg1`. */
#if !defined(AES_AUTH_ADD_SZ) && \
        (defined(STM32_CRYPTO) || \
         defined(WOLFSSL_XILINX_CRYPT_VERSAL))
    /* For STM32 use multiple of 4 to leverage crypto hardware
     * Xilinx Versal requires to use multiples of 16 bytes */
    #define AES_AUTH_ADD_SZ 16
#endif
#ifndef AES_AUTH_ADD_SZ
    #define AES_AUTH_ADD_SZ 13
#endif
#endif

#if defined(WOLFSSL_HAVE_LMS) || defined(WOLFSSL_HAVE_XMSS) || \
    defined(WOLFSSL_HAVE_SLHDSA)
    #define BENCH_PQ_STATEFUL_HBS
#endif
#if defined(WOLFSSL_HAVE_LMS) && defined(WOLFSSL_LMS_VERIFY_ONLY)
    #if (LMS_MAX_HEIGHT >= 10) && !defined(WOLFSSL_NO_LMS_SHA256_256)
        #define BENCH_LMS_L1_H10_W8_VERIFY
    #endif
#endif
#if defined(WOLFSSL_HAVE_XMSS) && defined(WOLFSSL_XMSS_VERIFY_ONLY)
    #if defined(WC_XMSS_SHA256) && \
        WOLFSSL_WC_XMSS_MIN_HASH_SIZE <= 256 && \
        WOLFSSL_WC_XMSS_MAX_HASH_SIZE >= 256 && \
        WOLFSSL_XMSS_MIN_HEIGHT <= 10 && WOLFSSL_XMSS_MAX_HEIGHT >= 10
        #define BENCH_XMSS_SHA2_10_256_VERIFY
    #endif
#endif
#if defined(WOLFSSL_HAVE_SLHDSA) && defined(WOLFSSL_SLHDSA_VERIFY_ONLY) && \
    (defined(WOLFSSL_SLHDSA_PARAM_128S) || \
     defined(WOLFSSL_SLHDSA_PARAM_SHA2_128S))
    #define BENCH_SLHDSA_128S_VERIFY
#endif
#if defined(BENCH_LMS_L1_H10_W8_VERIFY) || \
    defined(BENCH_XMSS_SHA2_10_256_VERIFY) || \
    defined(BENCH_SLHDSA_128S_VERIFY)
    #define BENCH_PQ_HBS_VERIFY_ONLY
#endif

/* Benchmark all compiled in algorithms.
 * When 1, ignore other benchmark algorithm values.
 *      0, only benchmark algorithm values set.
 */
static int bench_all = 1;
/* Cipher algorithms to benchmark. */
static word32 bench_cipher_algs = 0;
/* Digest algorithms to benchmark. */
static word32 bench_digest_algs = 0;
/* MAC algorithms to benchmark. */
static word32 bench_mac_algs = 0;
/* KDF algorithms to benchmark. */
static word32 bench_kdf_algs = 0;
/* Asymmetric algorithms to benchmark. */
static word32 bench_asym_algs = 0;
/* Post-Quantum Asymmetric algorithms to benchmark. */
static word32 bench_pq_asym_algs = 0;
/* Other cryptographic algorithms to benchmark. */
static word32 bench_other_algs = 0;
/* Post-Quantum Stateful Hash-Based sig algorithms to benchmark. */
static word32 bench_pq_hash_sig_algs = 0;

#if !defined(WOLFSSL_BENCHMARK_ALL) && !defined(NO_MAIN_DRIVER)

/* The mapping of command line option to bit values. */
typedef struct bench_alg {
    /* Command line option string. */
    const char* str;
    /* Bit values to set. */
    word32 val;
} bench_alg;

#ifndef MAIN_NO_ARGS
/* All recognized cipher algorithm choosing command line options. */
static const bench_alg bench_cipher_opt[] = {
    { "-cipher",             0xffffffff              },
#ifdef HAVE_AES_CBC
    { "-aes-cbc",            BENCH_AES_CBC           },
#endif
#ifdef HAVE_AESGCM
    { "-aes-gcm",            BENCH_AES_GCM           },
#endif
#ifdef HAVE_AESGCM
    { "-aes-gmac",           BENCH_AES_GMAC          },
#endif
#if defined(HAVE_AES_ECB) || (defined(HAVE_FIPS) && defined(WOLFSSL_AES_DIRECT))
    { "-aes-ecb",            BENCH_AES_ECB           },
#endif
#ifdef WOLFSSL_AES_XTS
    { "-aes-xts",            BENCH_AES_XTS           },
#endif
#ifdef WOLFSSL_AES_CFB
    { "-aes-cfb",            BENCH_AES_CFB           },
#endif
#ifdef WOLFSSL_AES_OFB
    { "-aes-ofb",            BENCH_AES_OFB           },
#endif
#ifdef WOLFSSL_AES_COUNTER
    { "-aes-ctr",            BENCH_AES_CTR           },
#endif
#ifdef HAVE_AESCCM
    { "-aes-ccm",            BENCH_AES_CCM           },
#endif
#ifdef WOLFSSL_AES_SIV
    { "-aes-siv",            BENCH_AES_SIV           },
#endif
#ifdef WOLFSSL_AESGCM_SIV
    { "-aesgcm-siv",         BENCH_AESGCM_SIV        },
#endif
#ifdef HAVE_CAMELLIA
    { "-camellia",           BENCH_CAMELLIA          },
#endif
#ifndef NO_RC4
    { "-arc4",               BENCH_ARC4              },
#endif
#ifdef HAVE_CHACHA
    { "-chacha20",           BENCH_CHACHA20          },
#endif
#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
    { "-chacha20-poly1305",  BENCH_CHACHA20_POLY1305 },
#endif
#ifdef WOLFSSL_SM4_CBC
    { "-sm4-cbc",            BENCH_SM4_CBC           },
#endif
#ifdef WOLFSSL_SM4_GCM
    { "-sm4-gcm",            BENCH_SM4_GCM           },
#endif
#ifdef WOLFSSL_SM4_CCM
    { "-sm4-ccm",            BENCH_SM4_CCM           },
#endif
#ifdef WOLFSSL_SM4
    { "-sm4",                BENCH_SM4               },
#endif
#ifndef NO_DES3
    { "-des",                BENCH_DES               },
#endif
#ifdef HAVE_ASCON
    { "-ascon-aead",         BENCH_ASCON_AEAD128     },
#endif
    { NULL, 0 }
};

/* All recognized digest algorithm choosing command line options. */
static const bench_alg bench_digest_opt[] = {
    { "-digest",             0xffffffff              },
#ifndef NO_MD5
    { "-md5",                BENCH_MD5               },
#endif
#ifdef HAVE_POLY1305
    { "-poly1305",           BENCH_POLY1305          },
#endif
#ifndef NO_SHA
    { "-sha",                BENCH_SHA               },
#endif
#if defined(WOLFSSL_SHA224) || !defined(NO_SHA256) || defined(WOLFSSL_SHA384) \
                                                   || defined(WOLFSSL_SHA512)
    { "-sha2",               BENCH_SHA2              },
#endif
#ifdef WOLFSSL_SHA224
    { "-sha224",             BENCH_SHA224            },
#endif
#ifndef NO_SHA256
    { "-sha256",             BENCH_SHA256            },
#endif
#ifdef WOLFSSL_SHA384
    { "-sha384",             BENCH_SHA384            },
#endif
#ifdef WOLFSSL_SHA512
    { "-sha512",             BENCH_SHA512            },
#endif
#ifdef WOLFSSL_SHA3
    { "-sha3",               BENCH_SHA3              },
    #ifndef WOLFSSL_NOSHA3_224
    { "-sha3-224",           BENCH_SHA3_224          },
    #endif
    #ifndef WOLFSSL_NOSHA3_256
    { "-sha3-256",           BENCH_SHA3_256          },
    #endif
    #ifndef WOLFSSL_NOSHA3_384
    { "-sha3-384",           BENCH_SHA3_384          },
    #endif
    #ifndef WOLFSSL_NOSHA3_512
    { "-sha3-512",           BENCH_SHA3_512          },
    #endif
    #if defined(WOLFSSL_SHAKE128) || defined(WOLFSSL_SHAKE256)
    { "-shake",              BENCH_SHAKE             },
    #endif
    #ifdef WOLFSSL_SHAKE128
    { "-shake128",           BENCH_SHAKE128          },
    #endif
    #ifdef WOLFSSL_SHAKE256
    { "-shake256",           BENCH_SHAKE256          },
    #endif
    #if defined(WOLFSSL_CSHAKE128) || defined(WOLFSSL_CSHAKE256)
    { "-cshake",             BENCH_CSHAKE            },
    #endif
    #ifdef WOLFSSL_CSHAKE128
    { "-cshake128",          BENCH_CSHAKE128         },
    #endif
    #ifdef WOLFSSL_CSHAKE256
    { "-cshake256",          BENCH_CSHAKE256         },
    #endif
#endif
#ifdef WOLFSSL_SM3
    { "-sm3",                BENCH_SM3               },
#endif
#ifdef WOLFSSL_RIPEMD
    { "-ripemd",             BENCH_RIPEMD            },
#endif
#ifdef HAVE_BLAKE2B
    { "-blake2b",            BENCH_BLAKE2B           },
#endif
#ifdef HAVE_BLAKE2S
    { "-blake2s",            BENCH_BLAKE2S           },
#endif
#ifdef HAVE_ASCON
    { "-ascon-hash",         BENCH_ASCON_HASH256     },
#endif
    { NULL, 0 }
};

/* All recognized MAC algorithm choosing command line options. */
static const bench_alg bench_mac_opt[] = {
    { "-mac",                0xffffffff              },
#ifdef WOLFSSL_CMAC
    { "-cmac",               BENCH_CMAC              },
#endif
#ifndef NO_HMAC
    { "-hmac",               BENCH_HMAC              },
    #ifndef NO_MD5
    { "-hmac-md5",           BENCH_HMAC_MD5          },
    #endif
    #ifndef NO_SHA
    { "-hmac-sha",           BENCH_HMAC_SHA          },
    #endif
    #ifdef WOLFSSL_SHA224
    { "-hmac-sha224",        BENCH_HMAC_SHA224       },
    #endif
    #ifndef NO_SHA256
    { "-hmac-sha256",        BENCH_HMAC_SHA256       },
    #endif
    #ifdef WOLFSSL_SHA384
    { "-hmac-sha384",        BENCH_HMAC_SHA384       },
    #endif
    #ifdef WOLFSSL_SHA512
    { "-hmac-sha512",        BENCH_HMAC_SHA512       },
    #endif
    #ifdef WOLFSSL_SHA3
    #ifndef WOLFSSL_NOSHA3_256
    { "-hmac-sha3-256",      BENCH_HMAC_SHA3_256     },
    #endif
    #ifndef WOLFSSL_NOSHA3_384
    { "-hmac-sha3-384",      BENCH_HMAC_SHA3_384     },
    #endif
    #ifndef WOLFSSL_NOSHA3_512
    { "-hmac-sha3-512",      BENCH_HMAC_SHA3_512     },
    #endif
    #endif
    #if !defined(NO_PWDBASED) && defined(HAVE_PBKDF2)
    { "-pbkdf2",             BENCH_PBKDF2            },
    #endif
#endif
    #ifdef WOLFSSL_SIPHASH
    { "-siphash",            BENCH_SIPHASH           },
    #endif
    #ifdef WOLFSSL_KMAC
    { "-kmac",               BENCH_KMAC              },
    #endif
    { NULL, 0 }
};

/* All recognized KDF algorithm choosing command line options. */
static const bench_alg bench_kdf_opt[] = {
    { "-kdf",                0xffffffff              },
#ifdef WC_SRTP_KDF
    { "-srtp-kdf",           BENCH_SRTP_KDF          },
#endif
    { NULL, 0 }
};

/* All recognized asymmetric algorithm choosing command line options. */
static const bench_alg bench_asym_opt[] = {
    { "-asym",               0xffffffff              },
#ifndef NO_RSA
    #ifdef WOLFSSL_KEY_GEN
    { "-rsa-kg",             BENCH_RSA_KEYGEN        },
    #endif
    { "-rsa",                BENCH_RSA               },
    #ifdef WOLFSSL_KEY_GEN
    { "-rsa-sz",             BENCH_RSA_SZ            },
    #endif
#endif
#ifndef NO_DH
    { "-dh",                 BENCH_DH                },
#endif
#ifdef HAVE_ECC
    { "-ecc-kg",             BENCH_ECC_MAKEKEY       },
    { "-ecc",                BENCH_ECC               },
    #ifdef HAVE_ECC_ENCRYPT
    { "-ecc-enc",            BENCH_ECC_ENCRYPT       },
    #endif
    { "-ecc-all",            BENCH_ECC_ALL           },
#endif
#ifdef WOLFSSL_SM2
    { "-sm2",                BENCH_SM2               },
#endif
#ifdef HAVE_CURVE25519
    { "-curve25519-kg",      BENCH_CURVE25519_KEYGEN },
    #ifdef HAVE_CURVE25519_SHARED_SECRET
    { "-x25519",             BENCH_CURVE25519_KA     },
    #endif
#endif
#ifdef HAVE_ED25519
    { "-ed25519-kg",         BENCH_ED25519_KEYGEN    },
    { "-ed25519",            BENCH_ED25519_SIGN      },
#endif
#ifdef HAVE_CURVE448
    { "-curve448-kg",        BENCH_CURVE448_KEYGEN   },
    #ifdef HAVE_CURVE448_SHARED_SECRET
    { "-x448",               BENCH_CURVE448_KA       },
    #endif
#endif
#ifdef HAVE_ED448
    { "-ed448-kg",           BENCH_ED448_KEYGEN      },
    { "-ed448",              BENCH_ED448_SIGN        },
#endif
#ifdef WOLFCRYPT_HAVE_ECCSI
    { "-eccsi-kg",           BENCH_ECCSI_KEYGEN      },
    { "-eccsi-pair",         BENCH_ECCSI_PAIRGEN     },
    { "-eccsi-val",          BENCH_ECCSI_VALIDATE    },
    { "-eccsi",              BENCH_ECCSI             },
#endif
#ifdef WOLFCRYPT_HAVE_SAKKE
    { "-sakke-kg",           BENCH_SAKKE_KEYGEN      },
    { "-sakke-rsk",          BENCH_SAKKE_RSKGEN      },
    { "-sakke-val",          BENCH_SAKKE_VALIDATE    },
    { "-sakke",              BENCH_SAKKE             },
#endif
    { NULL, 0 }
};

/* All recognized other cryptographic algorithm choosing command line options.
 */
static const bench_alg bench_other_opt[] = {
    { "-other",              0xffffffff              },
#ifndef WC_NO_RNG
    { "-rng",                BENCH_RNG               },
#endif
#if defined(WOLFSSL_DRBG_SHA512) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    { "-rng-sha512",         BENCH_RNG_SHA512        },
#endif
#ifndef WC_NO_RNG
    { "-rng-init",           BENCH_RNG_INIT          },
#endif
#if defined(WOLFSSL_DRBG_SHA512) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    { "-rng-sha512-init",   BENCH_RNG_SHA512_INIT   },
#endif
#if defined(WOLFSSL_DRBG_CTR) && !defined(HAVE_SELFTEST)
    { "-rng-ctr",            BENCH_RNG_CTR           },
    { "-rng-ctr-init",       BENCH_RNG_CTR_INIT      },
#endif
#ifdef HAVE_SCRYPT
    { "-scrypt",             BENCH_SCRYPT            },
#endif
#ifdef HAVE_ARGON2
    { "-argon2",             BENCH_ARGON2            },
#endif
    { NULL, 0}
};

#if defined(BENCH_PQ_STATEFUL_HBS)
typedef struct bench_pq_hash_sig_alg {
    /* Command line option string. */
    const char* str;
    /* Bit values to set. */
    word32 val;
} bench_pq_hash_sig_alg;

static const bench_pq_hash_sig_alg bench_pq_hash_sig_opt[] = {
    { "-pq_hash_sig", 0xffffffff},
#if (defined(WOLFSSL_HAVE_LMS) && !defined(WOLFSSL_LMS_VERIFY_ONLY)) || \
    defined(BENCH_LMS_L1_H10_W8_VERIFY)
    { "-lms_hss", BENCH_LMS_HSS},
#endif
#if (defined(WOLFSSL_HAVE_XMSS) && !defined(WOLFSSL_XMSS_VERIFY_ONLY)) || \
    defined(BENCH_XMSS_SHA2_10_256_VERIFY)
    { "-xmss_xmssmt",          BENCH_XMSS_XMSSMT},
#ifdef WC_XMSS_SHA256
    { "-xmss_xmssmt_sha256",   BENCH_XMSS_XMSSMT_SHA256},
#endif
#ifndef WOLFSSL_XMSS_VERIFY_ONLY
#ifdef WC_XMSS_SHA512
#if WOLFSSL_WC_XMSS_MIN_HASH_SIZE <= 512 && WOLFSSL_WC_XMSS_MAX_HASH_SIZE >= 512
    { "-xmss_xmssmt_sha512",   BENCH_XMSS_XMSSMT_SHA512},
#endif
#endif
#ifdef WC_XMSS_SHAKE128
#if WOLFSSL_WC_XMSS_MIN_HASH_SIZE <= 256 && WOLFSSL_WC_XMSS_MAX_HASH_SIZE >= 256
    { "-xmss_xmssmt_shake128", BENCH_XMSS_XMSSMT_SHAKE128},
#endif
#endif
#ifdef WC_XMSS_SHAKE256
    { "-xmss_xmssmt_shake256", BENCH_XMSS_XMSSMT_SHAKE256},
#endif
#endif /* !WOLFSSL_XMSS_VERIFY_ONLY */
#endif
#if (defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY)) || \
    defined(BENCH_SLHDSA_128S_VERIFY)
#if !defined(WOLFSSL_SLHDSA_VERIFY_ONLY) || defined(WOLFSSL_SLHDSA_PARAM_128S)
    { "-slhdsa-shake128s",     BENCH_SLHDSA_SHAKE128S},
#endif
#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    { "-slhdsa-shake128f",     BENCH_SLHDSA_SHAKE128F},
    { "-slhdsa-shake192s",     BENCH_SLHDSA_SHAKE192S},
    { "-slhdsa-shake192f",     BENCH_SLHDSA_SHAKE192F},
    { "-slhdsa-shake256s",     BENCH_SLHDSA_SHAKE256S},
    { "-slhdsa-shake256f",     BENCH_SLHDSA_SHAKE256F},
#endif
#if !defined(WOLFSSL_SLHDSA_VERIFY_ONLY) || \
    defined(WOLFSSL_SLHDSA_PARAM_SHA2_128S)
    { "-slhdsa-sha2-128s",    BENCH_SLHDSA_SHA2_128S},
#endif
#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    { "-slhdsa-sha2-128f",    BENCH_SLHDSA_SHA2_128F},
    { "-slhdsa-sha2-192s",    BENCH_SLHDSA_SHA2_192S},
    { "-slhdsa-sha2-192f",    BENCH_SLHDSA_SHA2_192F},
    { "-slhdsa-sha2-256s",    BENCH_SLHDSA_SHA2_256S},
    { "-slhdsa-sha2-256f",    BENCH_SLHDSA_SHA2_256F},
#endif /* !WOLFSSL_SLHDSA_VERIFY_ONLY */
    { "-slhdsa",               BENCH_SLHDSA          },
#endif
    { NULL, 0}
};
#endif /* BENCH_PQ_STATEFUL_HBS */

#endif /* MAIN_NO_ARGS */

#endif /* !WOLFSSL_BENCHMARK_ALL && !NO_MAIN_DRIVER */

#if !defined(WOLFSSL_BENCHMARK_ALL) && !defined(MAIN_NO_ARGS) && \
    !defined(NO_MAIN_DRIVER)
#if defined(WOLFSSL_HAVE_MLKEM) || defined(WOLFSSL_HAVE_FRODOKEM) || \
    defined(WOLFSSL_HAVE_HQC) || defined(HAVE_FALCON) || \
    defined(WOLFSSL_HAVE_MLDSA)
/* The post-quantum-specific mapping of command line option to bit values and
 * OQS name. */
typedef struct bench_pq_alg {
    /* Command line option string. */
    const char* str;
    /* Bit values to set. */
    word32 val;
} bench_pq_alg;

/* All recognized post-quantum asymmetric algorithm choosing command line
 * options. */
static const bench_pq_alg bench_pq_asym_opt[] = {
    { "-pq",                0xffffffff },
#ifdef WOLFSSL_HAVE_MLKEM
    { "-kyber",             BENCH_KYBER             },
    { "-kyber512",          BENCH_KYBER512          },
    { "-kyber768",          BENCH_KYBER768          },
    { "-kyber1024",         BENCH_KYBER1024         },
    { "-ml-kem",            BENCH_ML_KEM            },
    { "-ml-kem-512",        BENCH_ML_KEM_512        },
    { "-ml-kem-768",        BENCH_ML_KEM_768        },
    { "-ml-kem-1024",       BENCH_ML_KEM_1024       },
#endif
#ifdef WOLFSSL_HAVE_FRODOKEM
    { "-frodokem",          BENCH_FRODOKEM          },
    { "-frodokem-640",      BENCH_FRODOKEM_640      },
    { "-frodokem-976",      BENCH_FRODOKEM_976      },
    { "-frodokem-1344",     BENCH_FRODOKEM_1344     },
#endif
#ifdef WOLFSSL_HAVE_HQC
    { "-hqc",               BENCH_HQC               },
    { "-hqc-1",             BENCH_HQC_1             },
    { "-hqc-3",             BENCH_HQC_3             },
    { "-hqc-5",             BENCH_HQC_5             },
#endif
#if defined(HAVE_FALCON)
#ifndef WOLFSSL_NO_FALCON_LEVEL1
    { "-falcon_level1",     BENCH_FALCON_LEVEL1_SIGN },
#endif
#ifndef WOLFSSL_NO_FALCON_LEVEL5
    { "-falcon_level5",     BENCH_FALCON_LEVEL5_SIGN },
#endif
#endif
#if defined(WOLFSSL_HAVE_MLDSA)
    /* Legacy CLI option names, kept as deprecated aliases for -ml-dsa-{44,65,87}.
     * Will be removed in a future release. */
    { "-dilithium_level2",  BENCH_ML_DSA_44_SIGN        },
    { "-dilithium_level3",  BENCH_ML_DSA_65_SIGN        },
    { "-dilithium_level5",  BENCH_ML_DSA_87_SIGN        },
    { "-ml-dsa",            BENCH_ML_DSA_SIGN           },
    { "-ml-dsa-44",         BENCH_ML_DSA_44_SIGN        },
    { "-ml-dsa-65",         BENCH_ML_DSA_65_SIGN        },
    { "-ml-dsa-87",         BENCH_ML_DSA_87_SIGN        },
#endif
    { NULL, 0 }
};
#endif

#endif

#if defined(WOLFSSL_MDK_ARM)
    extern XFILE wolfSSL_fopen(const char *fname, const char *mode);
    #define fopen wolfSSL_fopen
#endif

static int lng_index = 0;

#ifndef NO_MAIN_DRIVER
#ifndef MAIN_NO_ARGS
static const char* bench_Usage_msg1[][29] = {
    /* 0 English  */
    {   "-? <num>    Help, print this usage\n",
        "            0: English, 1: Japanese\n",
        "-csv        Print terminal output in csv format\n",
        "-base10     Display bytes as power of 10 (eg 1 kB = 1000 Bytes)\n",
        "-same_buf   Use same buffer for out as in (AES-CBC/AES-CTR)\n",
        "-no_aad     No additional authentication data passed.\n",
        "-aad_size <num>   With <num> bytes of AAD.\n",
       ("-all_aad    With AAD length of 0, "
                     WC_STRINGIFY(AES_AUTH_ADD_SZ)
                     " and\n"
        "            (if set via -aad_size) <aad_size> bytes.\n"
       ),
        "-dgst_full  Full digest operation performed.\n",
        "-mac_final  MAC update and final operation timed.\n",
        "-aead_set_key   Set the key as part of the timing of AEAD ciphers.\n",
        "-rsa_sign   Measure RSA sign/verify instead of encrypt/decrypt.\n",
        "<keySz> -rsa-sz\n            Measure RSA <key size> performance.\n",
        "-ffhdhe2048 Measure DH using FFDHE 2048-bit parameters.\n",
        "-ffhdhe3072 Measure DH using FFDHE 3072-bit parameters.\n",
        "-p256       Measure ECC using P-256 curve.\n",
        "-p384       Measure ECC using P-384 curve.\n",
        "-p521       Measure ECC using P-521 curve.\n",
        "-ecc-all    Bench all enabled ECC curves.\n",
        "-<alg>      Algorithm to benchmark. Available algorithms include:\n",
        ("-lng <num>  Display benchmark result by specified language.\n"
         "            0: English, 1: Japanese\n"
        ),
        "<num>       Size of block in bytes\n",
       ("-blocks <num>  Number of blocks. Can be used together with the "
        "'Size of block'\n"
        "            option, but must be used after that one.\n"
       ),
        "-threads <num> Number of threads to run\n",
        "-print      Show benchmark stats summary\n",
        "-hash_input   <file>   Input data to use for hash benchmarking\n",
        "-cipher_input <file>   Input data to use for cipher benchmarking\n",
        "-min_runs     <num>    Specify minimum number of operation runs\n",
        "-freq         <num>    Actual clock frequency\n"
    },
#ifndef NO_MULTIBYTE_PRINT
    /* 1 Japanese */
    {   "-? <num>    ヘルプ, 使い方を表示します。\n",
        "            0: 英語、 1: 日本語\n",
        "-csv        csv 形式で端末に出力します。\n",
        "-base10     バイトを10のべき乗で表示します。(例 1 kB = 1000 Bytes)\n",
        "-same_buf   Use the same buffer for in and out in AES-CBC\n",
        "-no_aad     追加の認証データを使用しません.\n",
        "-aad_size <num>  TBD.\n",
        "-all_aad    TBD.\n",
        "-dgst_full  フルの digest 暗号操作を実施します。\n",
        "-mac_final  MAC update and final operation timed.\n",
        "-aead_set_key   Set the key as part of the timing of AEAD ciphers.\n",
        "-rsa_sign   暗号/復号化の代わりに RSA の署名/検証を測定します。\n",
        "<keySz> -rsa-sz\n            RSA <key size> の性能を測定します。\n",
        "-ffhdhe2048 Measure DH using FFDHE 2048-bit parameters.\n",
        "-ffhdhe3072 Measure DH using FFDHE 3072-bit parameters.\n",
        "-p256       Measure ECC using P-256 curve.\n",
        "-p384       Measure ECC using P-384 curve.\n",
        "-p521       Measure ECC using P-521 curve.\n",
        "-ecc-all    Bench all enabled ECC curves.\n",
       ("-<alg>      アルゴリズムのベンチマークを実施します。\n"
        "            利用可能なアルゴリズムは下記を含みます:\n"
       ),
       ("-lng <num>  指定された言語でベンチマーク結果を表示します。\n"
        "            0: 英語、 1: 日本語\n"
       ),
        "<num>       ブロックサイズをバイト単位で指定します。\n",
        "-blocks <num>  TBD.\n",
        "-threads <num> 実行するスレッド数\n",
        "-print      ベンチマーク統計の要約を表示する\n",
        /* TODO: translate below */
        "-hash_input   <file>   Input data to use for hash benchmarking\n",
        "-cipher_input <file>   Input data to use for cipher benchmarking\n",
        "-min_runs     <num>    Specify minimum number of operation runs\n",
        "-freq         <num>    Actual clock frequency\n"
    },
#endif
};
#endif /* MAIN_NO_ARGS */
#endif

static const char* bench_result_words1[][5] = {
    { "took",
#ifdef BENCH_MICROSECOND
      "microseconds"
#else
      "seconds"
#endif
    , "Cycles per byte", "Cycles/op",
      NULL }, /* 0 English */
#ifndef NO_MULTIBYTE_PRINT
    { "を"   , "秒で処理", "1バイトあたりのサイクル数", "Cycles/op",
      NULL },     /* 1 Japanese */
#endif
};

#if ((!defined(NO_RSA) || \
      defined(HAVE_ECC) || !defined(NO_DH) || defined(HAVE_ECC_ENCRYPT) || \
      defined(HAVE_CURVE25519) || defined(HAVE_CURVE25519_SHARED_SECRET)  || \
      defined(HAVE_ED25519) || defined(HAVE_CURVE448) || \
      defined(HAVE_CURVE448_SHARED_SECRET) || defined(HAVE_ED448) || \
      defined(WOLFSSL_HAVE_MLDSA) || defined(HAVE_FALCON) || \
      defined(WOLFSSL_HAVE_FRODOKEM)) && \
      !defined(WC_NO_RNG)) || \
     defined(WOLFSSL_HAVE_MLKEM) || defined(WOLFSSL_HAVE_HQC)

static const char* bench_desc_words[][15] = {
    /* 0           1          2         3        4        5         6            7            8          9        10        11       12          13       14 */
    {"public", "private", "key gen", "agree" , "sign", "verify", "encrypt", "decrypt", "rsk gen", "encap", "derive", "valid", "pair gen", "decap", NULL}, /* 0 English */
#ifndef NO_MULTIBYTE_PRINT
    {"公開鍵", "秘密鍵" ,"鍵生成" , "鍵共有" , "署名", "検証"  , "暗号化"    , "復号化"    , "rsk gen", "encap", "derive", "valid", "pair gen", "decap", NULL}, /* 1 Japanese */
#endif
};

#endif

#ifdef MULTI_VALUE_STATISTICS
static const char* bench_result_words3[][5] = {
    /* 0 English  */
    { "max duration", "min duration" , "mean duration", "sd", NULL },
    /* TODO: Add japenese version */
    { "max duration", "min duration" , "mean duration", "sd", NULL }
};
#endif

#if defined(__GNUC__) && defined(__x86_64__) && !defined(NO_ASM) && \
    !defined(WOLFSSL_SGX)
    #define HAVE_GET_CYCLES
    static WC_INLINE word64 get_intel_cycles(void);
    static THREAD_LS_T word64 total_cycles;
    #define INIT_CYCLE_COUNTER
    #define BEGIN_CYCLES    total_cycles = get_intel_cycles();
    #define END_CYCLES      total_cycles = get_intel_cycles() - total_cycles;
    /* s == size in bytes that 1 count represents, normally BENCH_SIZE */
    #define SHOW_CYCLES(b, n, s)                                               \
        (void)XSNPRINTF((b) + XSTRLEN(b), (n) - XSTRLEN(b),                    \
            " %s = " FLT_FMT_PREC2 STATS_CLAUSE_SEPARATOR,                     \
            bench_result_words1[lng_index][2],                                 \
            FLT_FMT_PREC2_ARGS(6, 2, count == 0 ? 0 :                          \
            (double)total_cycles / ((word64)count*(s))))
    #define SHOW_CYCLES_OPS(b, n)                                              \
        (void)XSNPRINTF((b) + XSTRLEN(b), (n) - XSTRLEN(b),                    \
            " " FLT_FMT_PREC2 " %s" STATS_CLAUSE_SEPARATOR,                    \
            FLT_FMT_PREC2_ARGS(10, 1, count == 0 ? 0 :                         \
            (double)total_cycles / (word64)count),                             \
            bench_result_words1[lng_index][3])
    #define SHOW_CYCLES_CSV(b, n, s)                                           \
        (void)XSNPRINTF((b) + XSTRLEN(b), (n) - XSTRLEN(b), FLT_FMT_PREC ","   \
            STATS_CLAUSE_SEPARATOR, FLT_FMT_PREC_ARGS(6, count == 0 ? 0 :      \
            (double)total_cycles / ((word64)count*(s))))
#elif defined(LINUX_CYCLE_COUNT)
    #include <linux/perf_event.h>
    #include <sys/syscall.h>
    #include <unistd.h>
    #include <fcntl.h>
    #include <errno.h>

    #ifndef PERF_FLAG_FD_CLOEXEC
        #define PERF_FLAG_FD_CLOEXEC (1UL << 3)
    #endif

    static THREAD_LS_T word64 begin_cycles;
    static THREAD_LS_T word64 total_cycles;
    static THREAD_LS_T int cycles = -1;
    static THREAD_LS_T struct perf_event_attr atr;

    /* Try with PERF_FLAG_FD_CLOEXEC first; on older kernels (< 3.14) this
     * fails with EINVAL, so fall back to flags=0 and set FD_CLOEXEC via
     * fcntl() as a best-effort. */
    #define INIT_CYCLE_COUNTER do {                                            \
        atr.type   = PERF_TYPE_HARDWARE;                                       \
        atr.config = PERF_COUNT_HW_CPU_CYCLES;                                 \
        cycles = (int)syscall(__NR_perf_event_open, &atr, 0, -1, -1,           \
                              PERF_FLAG_FD_CLOEXEC);                           \
        if (cycles < 0 && errno == EINVAL) {                                   \
            cycles = (int)syscall(__NR_perf_event_open, &atr, 0, -1, -1, 0);   \
            wc_set_cloexec(cycles);                                            \
        }                                                                      \
    } while (0);

    #define BEGIN_CYCLES read(cycles, &begin_cycles, sizeof(begin_cycles));
    #define END_CYCLES   do {                                                  \
        read(cycles, &total_cycles, sizeof(total_cycles));                     \
        total_cycles = total_cycles - begin_cycles;                            \
    } while (0);

    /* s == size in bytes that 1 count represents, normally BENCH_SIZE */
    #define SHOW_CYCLES(b, n, s)                                               \
        (void)XSNPRINTF(b + XSTRLEN(b), n - XSTRLEN(b),                        \
            " %s = " FLT_FMT_PREC2 STATS_CLAUSE_SEPARATOR,                     \
        bench_result_words1[lng_index][2],                                     \
                        FLT_FMT_PREC2_ARGS(6, 2, (double)total_cycles /        \
                            (count*s)))
    #define SHOW_CYCLES_OPS(b, n)                                              \
        (void)XSNPRINTF(b + XSTRLEN(b), n - XSTRLEN(b),                        \
            " " FLT_FMT_PREC2 " %s" STATS_CLAUSE_SEPARATOR,                    \
            FLT_FMT_PREC2_ARGS(10, 1, (double)total_cycles / (count)),         \
            bench_result_words1[lng_index][3]);
    #define SHOW_CYCLES_CSV(b, n, s)                                           \
        (void)XSNPRINTF(b + XSTRLEN(b), n - XSTRLEN(b), FLT_FMT_PREC ","       \
            STATS_CLAUSE_SEPARATOR, FLT_FMT_PREC_ARGS(6, (double)total_cycles  \
                / (count*s)))

#elif defined(SYNERGY_CYCLE_COUNT)
    #include "hal_data.h"
    static THREAD_LS_T word64 begin_cycles;
    static THREAD_LS_T word64 total_cycles;

    #define INIT_CYCLE_COUNTER
    #define BEGIN_CYCLES    begin_cycles = DWT->CYCCNT = 0;
    #define END_CYCLES      total_cycles =  DWT->CYCCNT - begin_cycles;

    /* s == size in bytes that 1 count represents, normally BENCH_SIZE */
    #define SHOW_CYCLES(b, n, s)                                               \
        (void)XSNPRINTF(b + XSTRLEN(b), n - XSTRLEN(b),                        \
        " %s = " FLT_FMT_PREC2 STATS_CLAUSE_SEPARATOR,                         \
        bench_result_words1[lng_index][2],                                     \
            FLT_FMT_PREC2_ARGS(6, 2, (double)total_cycles / (count*s)))
    #define SHOW_CYCLES_OPS(b, n)                                              \
        (void)XSNPRINTF(b + XSTRLEN(b), n - XSTRLEN(b),                        \
            " " FLT_FMT_PREC2 " %s" STATS_CLAUSE_SEPARATOR,                    \
            FLT_FMT_PREC2_ARGS(10, 1, (double)total_cycles / (count)),         \
            bench_result_words1[lng_index][3])
    #define SHOW_CYCLES_CSV(b, n, s)                                           \
        (void)XSNPRINTF(b + XSTRLEN(b), n - XSTRLEN(b), FLT_FMT_PREC ",\n",    \
            FLT_FMT_PREC_ARGS(6, (double)total_cycles / (count*s)))
#elif defined(WOLFSSL_ESPIDF)
    /* TAG for ESP_LOGx() */
    static const char* TAG = "wolfssl_benchmark";

    static THREAD_LS_T word64 begin_cycles = 0;
    static THREAD_LS_T word64 begin_cycles_ticks = 0;
    static THREAD_LS_T word64 end_cycles = 0;
    static THREAD_LS_T word64 total_cycles = 0;

    /* the return value, as a global var */
    static THREAD_LS_T word64 _esp_get_cycle_count_ex = 0;

    /* the last value seen, adjusted for an overflow, as a global var */
    static THREAD_LS_T word64 _esp_cpu_count_last = 0;

    static THREAD_LS_T TickType_t last_tickCount = 0; /* last FreeRTOS value */

    /* esp_get_cpu_benchmark_cycles(void):
     *
     *   Architecture-independant CPU clock counter.
     *   WARNING: the hal UINT xthal_get_ccount() quietly rolls over. */
    static WC_INLINE word64 esp_get_cpu_benchmark_cycles(void);

    /* Some vars for debugging, compare ticks to cycles */
    #ifdef WOLFSSL_BENCHMARK_TIMER_DEBUG
        static THREAD_LS_T word64 _esp_cpu_timer_last = 0;
        static THREAD_LS_T word64 _esp_cpu_timer_diff = 0;
        static THREAD_LS_T word64 _xthal_get_ccount_exAlt = 0;
        static THREAD_LS_T word64 _xthal_get_ccount_exDiff = 0;
    #endif /* WOLFSSL_BENCHMARK_TIMER_DEBUG */

    /* The ESP32 (both Xtensa and RISC-V have raw CPU counters). */
    #if ESP_IDF_VERSION_MAJOR >= 5
        /* esp_cpu_set_cycle_count() introduced in ESP-IDF v5 */
        #define HAVE_GET_CYCLES
        #define INIT_CYCLE_COUNTER do {          \
            ESP_LOGV(TAG, "INIT_CYCLE_COUNTER"); \
            esp_cpu_set_cycle_count(0);          \
        } while (0);
    #else
        #define HAVE_GET_CYCLES
        #define INIT_CYCLE_COUNTER do {          \
            ESP_LOGV(TAG, "INIT_CYCLE_COUNTER"); \
        } while (0);
    #endif

    #define BEGIN_ESP_CYCLES do {                        \
        ESP_LOGV(TAG, "BEGIN_ESP_CYCLES");               \
        begin_cycles = esp_get_cpu_benchmark_cycles();   \
        begin_cycles_ticks = xTaskGetTickCount();        \
    } while (0);

    /* since it rolls over, we have something that will tolerate one */
    #define END_ESP_CYCLES                                             \
        end_cycles = esp_get_cpu_benchmark_cycles();                   \
        ESP_LOGV(TAG,"END_ESP_CYCLES %llu - %llu",                     \
                     end_cycles,                                       \
                     begin_cycles                                      \
                );                                                     \
        total_cycles = (end_cycles - begin_cycles);

    #define SHOW_ESP_CYCLES(b, n, s) \
        (void)XSNPRINTF(b + XSTRLEN(b), n - XSTRLEN(b),                \
            " %s = " FLT_FMT_PREC2 "\n",                               \
            bench_result_words1[lng_index][2],                         \
            FLT_FMT_PREC2_ARGS(6, 2, (double)total_cycles / (count*s)) \
        )
    #define SHOW_ESP_CYCLES_OPS(b, n)                                  \
        (void)XSNPRINTF(b + XSTRLEN(b), n - XSTRLEN(b),                \
            " " FLT_FMT_PREC2 " %s\n",                                 \
            FLT_FMT_PREC2_ARGS(6, 2, (double)total_cycles / (count)),  \
            bench_result_words1[lng_index][3]                          \
        )

    #define SHOW_ESP_CYCLES_CSV(b, n, s) \
        (void)XSNPRINTF(b + XSTRLEN(b), n - XSTRLEN(b), FLT_FMT_PREC ",\n", \
            FLT_FMT_PREC_ARGS(6, (double)total_cycles / (count*s)))

    #ifdef WOLFSSL_BENCHMARK_TIMER_DEBUG
        /* 64 bit, unisgned, absolute difference
         * used in CPU cycle counter debug calcs. */
        static uint64_t esp_cycle_abs_diff(uint64_t x, uint64_t y)
        {
            uint64_t ret;
            ret =  (x > y) ? (x - y) : (y - x);
            return ret;
        }
    #endif

    /* esp_get_cycle_count_ex() is a single-overflow-tolerant extension to
    ** the Espressif `unsigned xthal_get_ccount()` (Xtensa) or
    ** `esp_cpu_get_cycle_count` (RISC-V) which are known to overflow
    ** at least once during full benchmark tests.
    **
    ** To test timing overflow, add a delay longer than max cycles:
    **   vTaskDelay( (const TickType_t)(configTICK_RATE_HZ * 17 * 5) );
    */
    uint64_t esp_get_cycle_count_ex()
    {
        /* reminder: unsigned long long max = 18,446,744,073,709,551,615    */
        /*           unsigned int max       =              4,294,967,295    */
        uint64_t thisVal = 0; /* CPU counter, "this current value" as read. */
        uint64_t thisIncrement = 0; /* The adjusted increment amount.       */
        uint64_t expected_diff = 0; /* FreeRTOS estimated expected CPU diff.*/
    #ifdef DEBUG_WOLFSSL_BENCHMARK_TIMING
        uint64_t tickCount = 0; /* Current rtos tick counter.               */
        uint64_t tickDiff = 0;  /* Tick difference from last check.         */
        uint64_t tickBeginDiff = 0; /* Tick difference from beginning.      */
    #endif
    #ifdef WOLFSSL_BENCHMARK_TIMER_DEBUG
        uint64_t thisTimerVal = 0; /* Timer Value as alternate to compare */
        uint64_t diffDiff = 0;   /* Difference between CPU & Timer differences:
                                  * (current - last) */
    #endif
    #if defined(CONFIG_IDF_TARGET_ESP32C2) || \
        defined(CONFIG_IDF_TARGET_ESP32C3) || \
        defined(CONFIG_IDF_TARGET_ESP32C5) || \
        defined(CONFIG_IDF_TARGET_ESP32C6)

        #ifdef WOLFSSL_BENCHMARK_TIMER_DEBUG
            ESP_ERROR_CHECK(gptimer_get_raw_count(esp_gptimer, &thisTimerVal));
            thisTimerVal = thisTimerVal * RESOLUTION_SCALE;
        #endif /* WOLFSSL_BENCHMARK_TIMER_DEBUG */

        #if ESP_IDF_VERSION_MAJOR >= 5
            thisVal = esp_cpu_get_cycle_count();
        #else
            thisVal = cpu_hal_get_cycle_count();
        #endif

    #elif defined(CONFIG_IDF_TARGET_ESP32H2)
        thisVal = esp_cpu_get_cycle_count();
    #elif defined(CONFIG_IDF_TARGET_ESP8266)
        thisVal = esp_timer_get_time();
    #else
        /* TODO: Why doesn't esp_cpu_get_cycle_count work for Xtensa?
         * Calling current_time(1) to reset time causes thisVal overflow,
         * on Xtensa, but not on RISC-V architecture. See also, below */
        #if defined(CONFIG_IDF_TARGET_ESP8266) || (ESP_IDF_VERSION_MAJOR < 5)
            #ifndef configCPU_CLOCK_HZ
                /* esp_cpu_get_cycle_count not available in ESP-IDF v4 */
                #define configCPU_CLOCK_HZ \
                       (CONFIG_ESP32_DEFAULT_CPU_FREQ_MHZ * MILLION_VALUE)
            #endif
            /* There's no CPU counter on the ESP8266 (Tensilica). Using RTOS */
            thisVal =  (uint64_t)xTaskGetTickCount() *
                        (uint64_t)(configCPU_CLOCK_HZ / CONFIG_FREERTOS_HZ);
        #elif defined(__XTENSA__)
            thisVal = esp_cpu_get_cycle_count();
        #else
            /* Not Tensilica(ESP8266), not Xtensa(ESP32/-S2/-S3, then RISC-V */
            thisVal = xthal_get_ccount(); /* or esp_cpu_get_cycle_count(); */
        #endif
    #endif

        #ifdef DEBUG_WOLFSSL_BENCHMARK_TIMING
        {
            tickCount = xTaskGetTickCount(); /* Our local FreeRTOS tick count */
            tickDiff = tickCount - last_tickCount; /* ticks since bench start */
            expected_diff = CPU_TICK_CYCLES * tickDiff; /* CPU expected count */
            ESP_LOGV(TAG, "CPU_TICK_CYCLES = %d", (int)CPU_TICK_CYCLES);
            ESP_LOGV(TAG, "tickCount           = %llu", tickCount);
            ESP_LOGV(TAG, "last_tickCount      = " TFMT, last_tickCount);
            ESP_LOGV(TAG, "tickDiff            = %llu", tickDiff);
            ESP_LOGV(TAG, "expected_diff1      = %llu", expected_diff);
        }
        #endif

        /* If either thisVal is smaller than last (overflow), and/or the
         * expected value calculated from FreeRTOS tick difference that would
         * have never fit into an unsigned 32 bit integer anyhow... then we
         * need to adjust thisVal to save. */
        if ( (thisVal < _esp_cpu_count_last) || (expected_diff > UINT_MAX) )
        {
            /* Warning: we assume the return type of esp_cpu_get_cycle_count()
            ** will always be unsigned int (or uint32_t) to add UINT_MAX.
            **
            ** NOTE for long duration between calls with multiple overflows:
            **
            **   WILL NOT BE DETECTED - the return value will be INCORRECT.
            **
            ** At this time no single test overflows. This is currently only a
            ** concern for cumulative counts over multiple tests. As long
            ** as well call xthal_get_ccount_ex() with no more than one
            ** overflow CPU tick count, all will be well.
            */
            #ifdef DEBUG_WOLFSSL_BENCHMARK_TIMING
                ESP_LOGW(TAG, "Alert: Detected xthal_get_ccount overflow at "
                              "(%llu < %llu) adding UINT_MAX = %llu.",
                         thisVal, _esp_cpu_count_last, (uint64_t) UINT_MAX);
            #endif
            #if !defined(CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ) && \
                !defined(CONFIG_ESP32_DEFAULT_CPU_FREQ_MHZ)
                #error "CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ not found"
            #endif

            /* double check expected diff calc */
            #ifdef DEBUG_WOLFSSL_BENCHMARK_TIMING
                #if  defined(CONFIG_IDF_TARGET_ESP8266)
                    expected_diff = (CONFIG_ESP8266_DEFAULT_CPU_FREQ_MHZ
                                     * MILLION_VALUE)
                                     * tickDiff / configTICK_RATE_HZ;
                #else
                    expected_diff = (CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ * MILLION_VALUE)
                                    * tickDiff / configTICK_RATE_HZ;

                #endif
                ESP_LOGI(TAG, "expected_diff2      = %llu", expected_diff);
            #endif
            if (expected_diff > UINT_MAX) {
                /* The number of cycles expected from FreeRTOS ticks is
                 * greater than the maximum size of an unsigned 32-bit
                 * integer, meaning multiple overflows occurred. */
                #ifdef DEBUG_WOLFSSL_BENCHMARK_TIMING
                    ESP_LOGW(TAG, "expected_diff > UINT_MAX (%u)", UINT_MAX);
                #endif
                thisVal += expected_diff; /* FreeRTOS calc to our 64 bit val */
            }
            else {
                thisVal += (word64)UINT_MAX; /* add 32 bit max to our 64 bit */
            }

            #ifdef DEBUG_WOLFSSL_BENCHMARK_TIMING
            {
                tickBeginDiff = tickCount - begin_cycles_ticks;

                ESP_LOGI(TAG, "begin_cycles_ticks  = %llu", begin_cycles_ticks);
                ESP_LOGI(TAG, "tickDiff            = %llu", tickDiff);
                ESP_LOGI(TAG, "expected_diff       = %llu", expected_diff);
                ESP_LOGI(TAG, "tickBeginDiff       = %llu", tickBeginDiff);

                ESP_LOGW(TAG, WOLFSSL_ESPIDF_BLANKLINE_MESSAGE);
            }
            #endif
        }
        else {
            #ifdef DEBUG_WOLFSSL_BENCHMARK_TIMING
                ESP_LOGI(TAG, "thisVal, read CPU   = %llu", thisVal);
            #endif
        } /* if thisVal adjustment check */

        #ifdef WOLFSSL_BENCHMARK_TIMER_DEBUG
            if (thisTimerVal < _esp_cpu_timer_last)
            {
                ESP_LOGW(TAG, "Alert: Detected xthal_get_ccountAlt overflow, "
                              "adding %ull", UINT_MAX);
                thisTimerVal += (word64)UINT_MAX;
            }
            /* Check an alternate counter using a timer */

            _esp_cpu_timer_diff      = esp_cycle_abs_diff(_esp_cpu_count_last, _esp_cpu_timer_last);
        #endif /* WOLFSSL_BENCHMARK_TIMER_DEBUG */

        /* Adjust our actual returned value that takes into account overflow,
         * increment 64 bit extended total by this 32 bit differential: */
        thisIncrement = (thisVal - _esp_cpu_count_last);

        #ifdef DEBUG_WOLFSSL_BENCHMARK_TIMING
            ESP_LOGI(TAG, "thisIncrement       = %llu", thisIncrement);
        #endif

        /* Add our adjustment, taking into account overflows (see above) */
        _esp_get_cycle_count_ex += thisIncrement;

        #ifdef WOLFSSL_BENCHMARK_TIMER_DEBUG
            _xthal_get_ccount_exDiff = esp_cycle_abs_diff(_esp_get_cycle_count_ex, _xthal_get_ccount_exAlt);
            _xthal_get_ccount_exAlt += (thisTimerVal - _esp_cpu_timer_last);
            diffDiff                 = esp_cycle_abs_diff(_xthal_get_ccount_exDiff, _esp_cpu_timer_diff);
        #endif /* WOLFSSL_BENCHMARK_TIMER_DEBUG */

        /* all of this took some time, so reset the "last seen" value
         * for the next measurement. */
        #if defined(CONFIG_IDF_TARGET_ESP32C2) || \
            defined(CONFIG_IDF_TARGET_ESP32C3) || \
            defined(CONFIG_IDF_TARGET_ESP32C5) || \
            defined(CONFIG_IDF_TARGET_ESP32C6)
        {
            #ifdef WOLFSSL_BENCHMARK_TIMER_DEBUG
                ESP_ERROR_CHECK(gptimer_get_raw_count(esp_gptimer,
                                                      &_esp_cpu_timer_last));
                ESP_LOGI(TAG, "thisVal                  = %llu", thisVal);
                ESP_LOGI(TAG, "thisTimerVal             = %llu", thisTimerVal);
                ESP_LOGI(TAG, "diffDiff                 = %llu", diffDiff);
                ESP_LOGI(TAG, "_xthal_get_ccount_exDiff = %llu", _xthal_get_ccount_exDiff);
            #endif /* WOLFSSL_BENCHMARK_TIMER_DEBUG */

            #if ESP_IDF_VERSION_MAJOR >= 5
                _esp_cpu_count_last = esp_cpu_get_cycle_count();
            #else
                _esp_cpu_count_last = cpu_hal_get_cycle_count();
            #endif

            ESP_LOGV(TAG, "_xthal_get_ccount_last   = %llu", _esp_cpu_count_last);
        }
        #elif defined(CONFIG_IDF_TARGET_ESP32H2)
            _esp_cpu_count_last = esp_cpu_get_cycle_count();
        #else
            /* TODO: Why doesn't esp_cpu_get_cycle_count work for Xtensa
             * when resetting CPU cycle counter? FreeRTOS tick collision?
             *    thisVal = esp_cpu_get_cycle_count(); See also, above
             * or thisVal = xthal_get_ccount(); */
            #if defined(CONFIG_IDF_TARGET_ESP8266)
                /* There's no CPU counter on the ESP8266, so we'll estimate
                 * cycles based on defined CPU frequency from sdkconfig and
                 * the RTOS tick frequency */
                _esp_cpu_count_last = (uint64_t)xTaskGetTickCount() *
                           (uint64_t)(configCPU_CLOCK_HZ / CONFIG_FREERTOS_HZ);
            #elif ESP_IDF_VERSION_MAJOR < 5
                _esp_cpu_count_last = xthal_get_ccount();
            #else
                _esp_cpu_count_last = esp_cpu_get_cycle_count();
            #endif
        #endif

        #ifdef DEBUG_WOLFSSL_BENCHMARK_TIMING
            ESP_LOGI(TAG, "_esp_cpu_count_last = %llu", _esp_cpu_count_last);
        #endif

        /* Return the 64 bit extended total from 32 bit counter. */
        return _esp_get_cycle_count_ex;
    } /* esp_get_cycle_count_ex for esp_get_cpu_benchmark_cycles() */

#elif defined(__aarch64__)
    #define HAVE_GET_CYCLES
    static WC_INLINE word64 get_aarch64_cycles(void);
    static THREAD_LS_T word64 total_cycles;
    #define INIT_CYCLE_COUNTER
    #define BEGIN_CYCLES                                                       \
        total_cycles = get_aarch64_cycles();
    #define END_CYCLES                                                         \
        total_cycles = get_aarch64_cycles() - total_cycles;
    /* s == size in bytes that 1 count represents, normally BENCH_SIZE */
    #define SHOW_CYCLES(b, n, s)                                               \
        (void)XSNPRINTF((b) + XSTRLEN(b), (n) - XSTRLEN(b),                    \
            " %s = " FLT_FMT_PREC2 STATS_CLAUSE_SEPARATOR,                     \
            bench_result_words1[lng_index][2],                                 \
            FLT_FMT_PREC2_ARGS(6, 2, count == 0 ? 0 :                          \
            (double)total_cycles / ((word64)count*(s))))
    #define SHOW_CYCLES_OPS(b, n)                                              \
        (void)XSNPRINTF((b) + XSTRLEN(b), (n) - XSTRLEN(b),                    \
            " " FLT_FMT_PREC2 " %s" STATS_CLAUSE_SEPARATOR,                    \
            FLT_FMT_PREC2_ARGS(10, 1, count == 0 ? 0 :                         \
            (double)total_cycles / (word64)count),                             \
            bench_result_words1[lng_index][3])
    #define SHOW_CYCLES_CSV(b, n, s)                                           \
        (void)XSNPRINTF((b) + XSTRLEN(b), (n) - XSTRLEN(b), FLT_FMT_PREC ","   \
            STATS_CLAUSE_SEPARATOR, FLT_FMT_PREC_ARGS(6, count == 0 ? 0 :      \
            (double)total_cycles / ((word64)count*(s))))
    word64 tick_freq = 0;
    word64 actual_freq = 0;

/* implement other architecture cycle counters here */

#else
    /* if we don't know the platform, it is unlikely we can count CPU cycles */
    #undef HAVE_GET_CYCLES

    #define INIT_CYCLE_COUNTER
    #define BEGIN_CYCLES
    #define END_CYCLES
    #ifdef MULTI_VALUE_STATISTICS
        #define SHOW_CYCLES(b, n, s)        WC_DO_NOTHING
        #define SHOW_CYCLES_OPS(b, n)       WC_DO_NOTHING
        #define SHOW_CYCLES_CSV(b, n, s)    WC_DO_NOTHING
    #else
        #define SHOW_CYCLES(b, n, s)        b[XSTRLEN(b)] = '\n'
        #define SHOW_CYCLES_OPS(b, n)       b[XSTRLEN(b)] = '\n'
        #define SHOW_CYCLES_CSV(b, n, s)    b[XSTRLEN(b)] = '\n'
    #endif
#endif

/* determine benchmark buffer to use (if NO_FILESYSTEM) */
#if !defined(USE_CERT_BUFFERS_1024) && !defined(USE_CERT_BUFFERS_2048) && \
    !defined(USE_CERT_BUFFERS_3072) && !defined(USE_CERT_BUFFERS_4096)
    #define USE_CERT_BUFFERS_2048 /* default to 2048 */
#endif

#if defined(USE_CERT_BUFFERS_1024) || defined(USE_CERT_BUFFERS_2048) || \
    defined(USE_CERT_BUFFERS_3072) || defined(USE_CERT_BUFFERS_4096) || \
    !defined(NO_DH)
    /* include test cert and key buffers for use with NO_FILESYSTEM */
    #include <wolfssl/certs_test.h>
#endif

#if defined(HAVE_BLAKE2B) || defined(HAVE_BLAKE2S)
    #include <wolfssl/wolfcrypt/blake2.h>
#endif

#ifdef _MSC_VER
    /* 4996 warning to use MS extensions e.g., strcpy_s instead of strncpy */
    #pragma warning(disable: 4996)
#endif

#ifdef WOLFSSL_CURRTIME_REMAP
    #define current_time WOLFSSL_CURRTIME_REMAP
#else
    double current_time(int reset);
#endif

#ifdef LINUX_RUSAGE_UTIME
    static void check_for_excessive_stime(const char *algo,
                                          int strength,
                                          const char *desc,
                                          const char *desc_extra);
#endif

#if !defined(WC_NO_RNG) && \
        ((!defined(NO_RSA) && !defined(WOLFSSL_RSA_VERIFY_ONLY)) \
        || !defined(NO_DH) || defined(WOLFSSL_KEY_GEN) || defined(HAVE_ECC) \
        || defined(HAVE_CURVE25519) || defined(HAVE_ED25519) \
        || defined(HAVE_CURVE448) || defined(HAVE_ED448) \
        || defined(WOLFSSL_HAVE_MLKEM) || defined(HAVE_FALCON) \
        || defined(WOLFSSL_HAVE_MLDSA) || defined(WOLFSSL_HAVE_FRODOKEM) \
        || defined(WOLFSSL_HAVE_HQC) \
        || (defined(WOLFSSL_HAVE_SLHDSA) \
            && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY)))
    #define HAVE_LOCAL_RNG
    static THREAD_LS_T WC_RNG gRng;
    #define GLOBAL_RNG &gRng
#else
    #define GLOBAL_RNG NULL
#endif

#if defined(HAVE_ED25519) || defined(HAVE_CURVE25519) || \
    defined(HAVE_CURVE448) || defined(HAVE_ED448) || \
    defined(HAVE_ECC) || !defined(NO_DH) || \
    !defined(NO_RSA) || defined(HAVE_SCRYPT) || \
    defined(WOLFSSL_HAVE_MLKEM) || defined(WOLFSSL_HAVE_MLDSA) || \
    (defined(WOLFSSL_HAVE_LMS) && !defined(WOLFSSL_LMS_VERIFY_ONLY)) || \
    defined(HAVE_FALCON) || defined(WOLFSSL_HAVE_FRODOKEM) || \
    defined(WOLFSSL_HAVE_HQC) || \
    (defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY)) || \
    (defined(WOLFSSL_HAVE_XMSS) && !defined(WOLFSSL_XMSS_VERIFY_ONLY)) || \
    defined(BENCH_PQ_HBS_VERIFY_ONLY) || defined(WC_SRTP_KDF) || \
    defined(HAVE_ARGON2)
    #define BENCH_ASYM
#endif

#if defined(WOLFSSL_HAVE_MLKEM) || defined(WOLFSSL_HAVE_HQC) || \
    defined(BENCH_PQ_HBS_VERIFY_ONLY) || defined(WC_SRTP_KDF) || \
    defined(HAVE_SCRYPT) || defined(HAVE_ARGON2)
    #define BENCH_ASYM_STATS_NO_RNG
#endif

#if !defined(WC_NO_RNG) || defined(BENCH_ASYM_STATS_NO_RNG)
static const char* bench_result_words2[][6] = {
#ifdef BENCH_MICROSECOND
    { "ops took", "μsec"     , "avg" , "ops/μsec", "cycles/op",
      NULL },   /* 0 English for μsec */
#else
    { "ops took", "sec"     , "avg" , "ops/sec", "cycles/op",
      NULL },   /* 0 English  */
#endif
#ifndef NO_MULTIBYTE_PRINT
    { "回処理を", "秒で実施", "平均", "処理/秒", "cycles/op",
      NULL },   /* 1 Japanese */
#endif
};
#endif /* !WC_NO_RNG || BENCH_ASYM_STATS_NO_RNG */
#if defined(WOLFSSL_MICROCHIP_TA100)
    #include <wolfssl/wolfcrypt/port/atmel/atmel.h>
#endif

#ifdef WOLFSSL_CAAM
    #include <wolfssl/wolfcrypt/port/caam/wolfcaam.h>
    #ifdef WOLFSSL_SECO_CAAM
        #define SECO_MAX_UPDATES 10000
        #define SECO_BENCHMARK_NONCE 0x7777
        #define SECO_KEY_STORE_ID 1
    #endif

    static THREAD_LS_T int devId = WOLFSSL_CAAM_DEVID;
#else
  #ifdef WC_USE_DEVID
    static THREAD_LS_T int devId = WC_USE_DEVID;
  #else
    static THREAD_LS_T int devId = INVALID_DEVID;
  #endif
#endif

/* Asynchronous helper macros */
#ifdef WC_ENABLE_BENCH_THREADING
    typedef struct ThreadData {
        pthread_t thread_id;
    } ThreadData;
    static ThreadData* g_threadData;
    static volatile int g_threadCount;
#endif

/* The software DRBG rows need a seed source that is not behind the device. */
#if defined(WOLFSSL_GENSEED_FORTEST) || \
    defined(CUSTOM_RAND_GENERATE_SEED) || \
    defined(CUSTOM_RAND_GENERATE_BLOCK) || !defined(NO_DEV_RANDOM)
    #define BENCH_HAVE_SW_SEED
#endif

#if defined(WOLFSSL_ASYNC_CRYPT) || defined(WOLFSSL_CAAM) || \
    defined(WC_USE_DEVID) || \
    defined(WOLFSSL_MICROCHIP_TA100)
    #ifndef NO_HW_BENCH
        #define BENCH_DEVID
    #endif
    #if !defined(BENCH_DEVID_GET_NAME)
        #ifndef HAVE_RENESAS_SYNC
            #define BENCH_DEVID_GET_NAME(useDeviceID) (useDeviceID) ? "HW" : "SW"
        #else
            #define BENCH_DEVID_GET_NAME(useDeviceID) ""
        #endif
    #endif
#else
    #define BENCH_DEVID_GET_NAME(useDeviceID) ""
#endif

/* HW/SW column for the CSV. Empty with no device, so the header and the rows
 * always have the same fields. */
#ifdef BENCH_DEVID
    #define BENCH_DEVID_CSV_HEADER  "HW/SW,"
    #define BENCH_DEVID_CSV_FMT     "%s,"
    #define BENCH_DEVID_CSV_ARG(useDeviceID) BENCH_DEVID_GET_NAME(useDeviceID),
#else
    #define BENCH_DEVID_CSV_HEADER
    #define BENCH_DEVID_CSV_FMT
    #define BENCH_DEVID_CSV_ARG(useDeviceID)
#endif

#ifdef WOLFSSL_ASYNC_CRYPT
    static WOLF_EVENT_QUEUE eventQueue;

    #define BENCH_ASYNC_GET_DEV(obj)      (&(obj)->asyncDev)
    #define BENCH_MAX_PENDING             (WOLF_ASYNC_MAX_PENDING)


    static int bench_async_check(int* ret, WC_ASYNC_DEV* asyncDev,
        int callAgain, int* times, int limit, int* pending)
    {
        int allowNext = 0;

        /* this state can be set from a different thread */
        WOLF_EVENT_STATE state = asyncDev->event.state;

        /* if algo doesn't require calling again then use this flow */
        if (state == WOLF_EVENT_STATE_DONE) {
            if (callAgain) {
                /* needs called again, so allow it and handle completion in
                * bench_async_handle */
                allowNext = 1;
            }
            else {
                *ret = asyncDev->event.ret;
                asyncDev->event.state = WOLF_EVENT_STATE_READY;
                (*times)++;
                if (*pending > 0) /* to support case where async blocks */
                    (*pending)--;

                if ((*times + *pending) < limit)
                    allowNext = 1;
            }
        }

        /* if slot is available and we haven't reached limit, start another */
        else if (state == WOLF_EVENT_STATE_READY && (*times + *pending) < limit) {
            allowNext = 1;
        }

        return allowNext;
    }

    static int bench_async_handle(int* ret, WC_ASYNC_DEV* asyncDev,
        int callAgain, int* times, int* pending)
    {
        WOLF_EVENT_STATE state = asyncDev->event.state;

        if (*ret == WC_NO_ERR_TRACE(WC_PENDING_E)) {
            if (state == WOLF_EVENT_STATE_DONE) {
                *ret = asyncDev->event.ret;
                asyncDev->event.state = WOLF_EVENT_STATE_READY;
                (*times)++;
                (*pending)--;
            }
            else {
                (*pending)++;
                *ret = wc_AsyncHandle(asyncDev, &eventQueue,
                    callAgain ? WC_ASYNC_FLAG_CALL_AGAIN : WC_ASYNC_FLAG_NONE);
            }
        }
        else if (*ret >= 0) {
            *ret = asyncDev->event.ret;
            asyncDev->event.state = WOLF_EVENT_STATE_READY;
            (*times)++;
            if (*pending > 0)  /* to support case where async blocks */
                (*pending)--;
        }

        return (*ret >= 0) ? 1 : 0;
    }

    static WC_INLINE int bench_async_poll(int* pending)
    {
        int ret, asyncDone = 0;

        ret = wolfAsync_EventQueuePoll(&eventQueue, NULL, NULL, 0,
                                       WOLF_POLL_FLAG_CHECK_HW, &asyncDone);
        if (ret != 0) {
            printf("%sAsync poll failed %d\n", err_prefix, ret);
            return ret;
        }

        if (asyncDone == 0) {
        #ifndef WC_NO_ASYNC_THREADING
            /* give time to other threads */
            wc_AsyncThreadYield();
        #endif
        }

        (void)pending;

        return asyncDone;
    }

#else
    #define BENCH_MAX_PENDING             1
    #define BENCH_ASYNC_GET_DEV(obj)      NULL

    static WC_INLINE int bench_async_check(int* ret, void* asyncDev,
        int callAgain, int* times, int limit, int* pending)
    {
        (void)ret;
        (void)asyncDev;
        (void)callAgain;
        (void)times;
        (void)limit;
        (void)pending;

        return 1;
    }

    static WC_INLINE int bench_async_handle(int* ret, void* asyncDev,
        int callAgain, int* times, int* pending)
    {
        (void)asyncDev;
        (void)callAgain;
        (void)pending;

        if (*ret >= 0) {
            /* operation completed */
            (*times)++;
            return 1;
        }
        return 0;
    }
    #define bench_async_poll(p) WC_DO_NOTHING
#endif /* WOLFSSL_ASYNC_CRYPT */



/* maximum runtime for each benchmark */
#ifndef BENCH_MIN_RUNTIME_SEC
    #define BENCH_MIN_RUNTIME_SEC   (double)1.0F
#endif

#if defined(HAVE_AESGCM) || defined(HAVE_AESCCM) || \
    (defined(HAVE_CHACHA) && defined(HAVE_POLY1305))
    static word32 aesAuthAddSz = AES_AUTH_ADD_SZ;
#endif
#if defined(HAVE_AESGCM) || defined(HAVE_AESCCM)
    #define AES_AUTH_TAG_SZ 16
    #define BENCH_CIPHER_ADD AES_AUTH_TAG_SZ
    #if !defined(AES_AAD_OPTIONS_DEFAULT)
        #if !defined(NO_MAIN_DRIVER)
            #define AES_AAD_OPTIONS_DEFAULT 0x1U
        #else
            #define AES_AAD_OPTIONS_DEFAULT 0x3U
        #endif
    #endif
    #define AES_AAD_STRING(s) \
        (aesAuthAddSz == 0 ? (s "-no_AAD") : \
            (aesAuthAddSz == AES_AUTH_ADD_SZ ? (s) : (s "-custom")))
    enum en_aad_options {
        AAD_SIZE_DEFAULT = 0x1U,
        AAD_SIZE_ZERO = 0x2U,
        AAD_SIZE_CUSTOM = 0x4U,
    };
    static word32 aes_aad_options = AES_AAD_OPTIONS_DEFAULT;
    static word32 aes_aad_size = 0;
    static void bench_aes_aad_options_wrap(void (*fn)(int), int i)
    {
        word32 aesAuthAddSz_orig = aesAuthAddSz;
        word32 options = aes_aad_options;
        while(options) {
            if (options & AAD_SIZE_DEFAULT) {
                aesAuthAddSz = AES_AUTH_ADD_SZ;
                options &= ~(word32)AAD_SIZE_DEFAULT;
            }
            else if (options & AAD_SIZE_ZERO) {
                aesAuthAddSz = 0;
                options &= ~(word32)AAD_SIZE_ZERO;
            }
            else if (options & AAD_SIZE_CUSTOM) {
                aesAuthAddSz = aes_aad_size;
                options &= ~(word32)AAD_SIZE_CUSTOM;
            }
            fn(i);
            aesAuthAddSz = aesAuthAddSz_orig;
        }
    }
#endif

#ifndef BENCH_CIPHER_ADD
    #define BENCH_CIPHER_ADD 0
#endif



#if defined(WOLFSSL_DEVCRYPTO) && defined(WOLFSSL_AUTHSZ_BENCH)
    #warning Large/Unalligned AuthSz could result in errors with /dev/crypto
#endif

/* use kB instead of MB for embedded benchmarking */
#ifdef BENCH_EMBEDDED
    #ifndef BENCH_NTIMES
    #define BENCH_NTIMES 2
    #endif
    #ifndef BENCH_AGREETIMES
    #define BENCH_AGREETIMES 2
    #endif
    enum BenchmarkBounds {
        scryptCnt  = 1,
        argon2Cnt  = 1,
        ntimes     = BENCH_NTIMES,
        genTimes   = BENCH_MAX_PENDING,
        agreeTimes = BENCH_AGREETIMES
    };
    /* how many kB to test (en/de)cryption */
    #define NUM_BLOCKS 25
    #ifdef BENCH_SIZE_EMBEDDED
    # define BENCH_SIZE BENCH_SIZE_EMBEDDED
    #else
    # define BENCH_SIZE (1024uL)
    #endif
#else
    #ifndef BENCH_NTIMES
    #define BENCH_NTIMES 100
    #endif
    #ifndef BENCH_AGREETIMES
    #define BENCH_AGREETIMES 100
    #endif
    enum BenchmarkBounds {
        scryptCnt  = 10,
        argon2Cnt  = 10,
        ntimes     = BENCH_NTIMES,
        genTimes   = BENCH_MAX_PENDING, /* must be at least BENCH_MAX_PENDING */
        agreeTimes = BENCH_AGREETIMES
    };
    /* how many megs to test (en/de)cryption */
    #define NUM_BLOCKS 5
    #define BENCH_SIZE (1024*1024uL)
#endif

static int    numBlocks  = NUM_BLOCKS;
/* Set to 1 when the user gives -blocks. Then we keep their block count
 * instead of working one out from the block size. */
static int    numBlocksSet = 0;
static word32 bench_size = BENCH_SIZE;
#ifdef WOLFSSL_NO_MALLOC
    /* No heap: file-scope static bench buffers, sized for bench_buf_size plus
     * the +16 slack used at the alloc site below (buffers are used as-is; no
     * runtime re-alignment beyond XGEN_ALIGN). */
    #define BENCH_MAX_PAD (BENCH_CIPHER_ADD + 16)
    static THREAD_LS_T XGEN_ALIGN byte bench_plain_buf[BENCH_SIZE + BENCH_MAX_PAD];
    static THREAD_LS_T XGEN_ALIGN byte bench_cipher_buf[BENCH_SIZE + BENCH_MAX_PAD];
#endif
static int base2 = 1;
static int digest_stream = 1;
#ifndef NO_HMAC
static int mac_stream = 1;
#endif
#ifdef HAVE_AESGCM
static int aead_set_key = 0;
#endif
#ifdef HAVE_CHACHA
static int encrypt_only = 0;
#endif
#if defined(HAVE_AES_CBC) || defined(WOLFSSL_AES_COUNTER) || \
    defined(HAVE_AESGCM)
static int cipher_same_buffer = 0;
#endif

#ifdef MULTI_VALUE_STATISTICS
static int minimum_runs = 0;
#endif

#ifndef NO_RSA
    /* Don't measure RSA sign/verify by default */
    static int rsa_sign_verify = 0;
#endif

#ifndef NO_DH
    /* Use the FFDHE parameters */
    static int use_ffdhe = 0;
#endif

/* Don't print out in CSV format by default */
static int csv_format = 0;

#ifdef WOLFSSL_XILINX_CRYPT_VERSAL
    /* Versal PLM maybe prints an error message to the same console.
     * In order to not mix those outputs up, sleep a little while
     * before erroring out.
     */
    #define SLEEP_ON_ERROR(ret) do{ if (ret != 0) { sleep(1); } }while(0)
#else
    #define SLEEP_ON_ERROR(ret) do{ /* noop */ }while(0)
#endif

/* globals for cipher tests */
static THREAD_LS_T byte* bench_plain = NULL;
static THREAD_LS_T byte* bench_cipher = NULL;
#ifndef NO_FILESYSTEM
static THREAD_LS_T char* hash_input = NULL;
static THREAD_LS_T char* cipher_input = NULL;
#endif

static const XGEN_ALIGN byte bench_key_buf[] =
{
    0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
    0xfe,0xde,0xba,0x98,0x76,0x54,0x32,0x10,
    0x89,0xab,0xcd,0xef,0x01,0x23,0x45,0x67,
    0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
    0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,
    0xf8,0xf9,0xfa,0xfb,0xfc,0xfd,0xfe,0xff,
    0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
    0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
};

static const XGEN_ALIGN byte bench_iv_buf[] =
{
    0x12,0x34,0x56,0x78,0x90,0xab,0xcd,0xef,
    0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,
    0x11,0x21,0x31,0x41,0x51,0x61,0x71,0x81
};
static THREAD_LS_T byte* bench_key = NULL;
static THREAD_LS_T byte* bench_iv = NULL;
#ifdef HAVE_RENESAS_SYNC
static THREAD_LS_T byte* bench_key1 = NULL;
static THREAD_LS_T byte* bench_key2 = NULL;
#endif
#ifdef WOLFSSL_STATIC_MEMORY
    #ifdef WOLFSSL_STATIC_MEMORY_TEST_SZ
        static byte gBenchMemory[WOLFSSL_STATIC_MEMORY_TEST_SZ];
    #elif defined(BENCH_EMBEDDED)
        static byte gBenchMemory[50000];
    #elif defined(WOLFSSL_HAVE_HQC)
        /* HQC's keys, ciphertexts and workspaces (up to ~43 KB) come from the
         * large buckets: too few of them in a smaller pool. */
        static byte gBenchMemory[1024*1024];
    #else
        static byte gBenchMemory[400000];
    #endif
#endif


/* This code handles cases with systems where static (non cost) ram variables
    aren't properly initialized with data */
static void benchmark_static_init(int force)
{
    static int gBenchStaticInit = 0;
    if (gBenchStaticInit == 0 || force) {
        gBenchStaticInit = 1;

        /* Init static variables */
        numBlocks  = NUM_BLOCKS;
        numBlocksSet = 0;
        bench_size = BENCH_SIZE;
    #if defined(HAVE_AESGCM) || defined(HAVE_AESCCM)
        aesAuthAddSz    = AES_AUTH_ADD_SZ;
        aes_aad_options = AES_AAD_OPTIONS_DEFAULT;
        aes_aad_size    = 0;
    #endif
        base2 = 1;
        digest_stream = 1;
    #ifdef MULTI_VALUE_STATISTICS
        minimum_runs = 0;
    #endif

        bench_all = 1;
        bench_cipher_algs = 0;
        bench_digest_algs = 0;
        bench_mac_algs = 0;
        bench_kdf_algs = 0;
        bench_asym_algs = 0;
        bench_pq_asym_algs = 0;
        bench_other_algs = 0;
        bench_pq_hash_sig_algs = 0;
    #ifdef WOLFSSL_BENCHMARK_FIXED_CSV
        csv_format = 1;
    #else
        csv_format = 0;
    #endif
    }
}



/*****************************************************************************/
/* Begin Stats Functions                                                     */
/*****************************************************************************/
typedef enum bench_stat_type {
    BENCH_STAT_ASYM,
    BENCH_STAT_SYM,
    BENCH_STAT_IGNORE,
} bench_stat_type_t;

#ifdef WC_BENCH_TRACK_STATS
    static int gPrintStats = 0;
    #ifdef WC_ENABLE_BENCH_THREADING
        static pthread_mutex_t bench_lock = PTHREAD_MUTEX_INITIALIZER;
    #endif
    #ifndef BENCH_MAX_NAME_SZ
    #define BENCH_MAX_NAME_SZ 24
    #endif
    typedef struct bench_stats {
        struct bench_stats* next;
        struct bench_stats* prev;
        char algo[BENCH_MAX_NAME_SZ+1]; /* may not be static, so make copy */
        const char* desc;
        double perfsec;
        int strength;
        int useDeviceID;
        int finishCount;
        bench_stat_type_t type;
        int lastRet;
        const char* perftype;
#ifdef WC_BENCH_HEAP_TRACKING
        long heapPeakBytes;
        long heapPeakAllocs;
#endif
#ifdef WC_BENCH_STACK_TRACKING
        long stackPeakBytes;
#endif
    } bench_stats_t;
    static bench_stats_t* bench_stats_head;
    static bench_stats_t* bench_stats_tail;

    static bench_stats_t* bench_stats_add(bench_stat_type_t type,
        const char* algo, int strength, const char* desc, int useDeviceID,
        double perfsec, const char* perftype, int ret,
        long heapAllocs, long heapBytes, long stackBytes)
    {
        bench_stats_t* bstat = NULL;

#ifndef WC_BENCH_HEAP_TRACKING
        (void)heapAllocs;
        (void)heapBytes;
#endif
#ifndef WC_BENCH_STACK_TRACKING
        (void)stackBytes;
#endif

    #ifdef WC_ENABLE_BENCH_THREADING
        /* protect bench_stats_head and bench_stats_tail access */
        THREAD_CHECK_RET(pthread_mutex_lock(&bench_lock));
    #endif

        if (algo != NULL) {
            /* locate existing in list */
            for (bstat = bench_stats_head; bstat != NULL; bstat = bstat->next) {
                /* match based on algo, strength and desc */
                if (XSTRNCMP(bstat->algo, algo, BENCH_MAX_NAME_SZ) == 0 &&
                    bstat->strength == strength &&
                    bstat->desc == desc &&
                    bstat->useDeviceID == useDeviceID) {
                    break;
                }
            }
        }

        if (bstat == NULL) {
            /* allocate new and put on list */
            bstat = (bench_stats_t*)XMALLOC(sizeof(bench_stats_t), HEAP_HINT,
                DYNAMIC_TYPE_INFO);
            if (bstat) {
                XMEMSET(bstat, 0, sizeof(bench_stats_t));

                /* add to list */
                bstat->next = NULL;
                if (bench_stats_tail == NULL)  {
                    bench_stats_head = bstat;
                }
                else {
                    bench_stats_tail->next = bstat;
                    bstat->prev = bench_stats_tail;
                }
                bench_stats_tail = bstat; /* add to the end either way */
            }
        }
        if (bstat) {
            bstat->type = type;
            if (algo != NULL)
                XSTRNCPY(bstat->algo, algo, BENCH_MAX_NAME_SZ);
            bstat->strength = strength;
            bstat->desc = desc;
            bstat->useDeviceID = useDeviceID;
            bstat->perfsec += perfsec;
            bstat->finishCount++;
            bstat->perftype = perftype;
            if (bstat->lastRet > ret)
                bstat->lastRet = ret; /* track last error */
#ifdef WC_BENCH_HEAP_TRACKING
            if (heapBytes > bstat->heapPeakBytes)
                bstat->heapPeakBytes = heapBytes;
            if (heapAllocs > bstat->heapPeakAllocs)
                bstat->heapPeakAllocs = heapAllocs;
#endif
#ifdef WC_BENCH_STACK_TRACKING
            if (stackBytes > bstat->stackPeakBytes)
                bstat->stackPeakBytes = stackBytes;
#endif
        }
    #ifdef WC_ENABLE_BENCH_THREADING
        THREAD_CHECK_RET(pthread_mutex_unlock(&bench_lock));
    #endif
        return bstat;
    }

    void bench_stats_print(void)
    {
        bench_stats_t* bstat;
        int digits;

    #ifdef WC_ENABLE_BENCH_THREADING
        /* protect bench_stats_head and bench_stats_tail access */
        THREAD_CHECK_RET(pthread_mutex_lock(&bench_lock));
    #endif

    #ifdef BENCH_MICROSECOND
        digits = 5;
    #else
        digits = 3;
    #endif

        for (bstat = bench_stats_head; bstat != NULL; ) {
            char line[WC_BENCH_MAX_LINE_LEN];

            line[0] = '\0';
            if (bstat->type == BENCH_STAT_SYM) {
                (void)XSNPRINTF(line, sizeof(line),
                    "%-16s%s " FLT_FMT_PREC2 " %s/"
                    WOLFSSL_FIXED_TIME_UNIT "\n",
                    bstat->desc,
                    BENCH_DEVID_GET_NAME(bstat->useDeviceID),
                    FLT_FMT_PREC2_ARGS(8, digits, bstat->perfsec),
                    base2 ? "MB" : "mB");
            }
            else {
                (void)XSNPRINTF(line, sizeof(line),
                    "%-5s %4d %-9s %s " FLT_FMT_PREC " ops/"
                    WOLFSSL_FIXED_TIME_UNIT "ec\n",
                    bstat->algo, bstat->strength, bstat->desc,
                    BENCH_DEVID_GET_NAME(bstat->useDeviceID),
                    FLT_FMT_PREC_ARGS(digits, bstat->perfsec));
            }

            bench_append_memory_info(line, sizeof(line), 0,
#ifdef WC_BENCH_HEAP_TRACKING
                bstat->heapPeakAllocs, bstat->heapPeakBytes,
#else
                0, 0,
#endif
#ifdef WC_BENCH_STACK_TRACKING
                bstat->stackPeakBytes
#else
                0
#endif
            );

            printf("%s", line);
            bstat = bstat->next;
        }

    #ifdef WC_ENABLE_BENCH_THREADING
        THREAD_CHECK_RET(pthread_mutex_unlock(&bench_lock));
    #endif
    }
#endif /* WC_BENCH_TRACK_STATS */

static WC_INLINE void bench_stats_init(void)
{
#ifdef WC_BENCH_TRACK_STATS
    bench_stats_head = NULL;
    bench_stats_tail = NULL;
#endif
#if defined(WC_BENCH_HEAP_TRACKING) || defined(WC_BENCH_STACK_TRACKING)
    bench_stats_reset_setup_offsets();
    bench_stats_resources_prepared = 0;
#endif
    INIT_CYCLE_COUNTER
}

static WC_INLINE void bench_stats_start(int* count, double* start)
{
    *count = 0;
    *start = current_time(1);

#if defined(WC_BENCH_HEAP_TRACKING) || defined(WC_BENCH_STACK_TRACKING)
    if (bench_stats_resources_prepared) {
#ifdef WC_BENCH_HEAP_TRACKING
        long prepAllocs = 0;
        long prepBytes  = 0;
        bench_heap_checkpoint_measure(&prepAllocs, &prepBytes);
        bench_stats_heap_setup_allocs += prepAllocs;
        bench_stats_heap_setup_bytes  += prepBytes;
#else
        (void)bench_heap_checkpoint_measure(NULL, NULL);
#endif
#ifdef WC_BENCH_STACK_TRACKING
        bench_stats_stack_setup_bytes += bench_stack_checkpoint_measure();
#else
        (void)bench_stack_checkpoint_measure();
#endif
        bench_heap_checkpoint_prepare();
        bench_stack_checkpoint_prepare();
    }
    else {
        bench_heap_checkpoint_prepare();
        bench_stack_checkpoint_prepare();
        bench_stats_reset_setup_offsets();
    }
    bench_stats_resources_prepared = 0;
#else
    bench_heap_checkpoint_prepare();
    bench_stack_checkpoint_prepare();
#endif

#ifdef WOLFSSL_ESPIDF
    #ifdef DEBUG_WOLFSSL_BENCHMARK_TIMING
        ESP_LOGI(TAG, "bench_stats_start total_cycles = %llu"
                      ", start=" FLT_FMT,
                      total_cycles, FLT_FMT_ARGS(*start) );
    #endif
    BEGIN_ESP_CYCLES
#else
    BEGIN_CYCLES
#endif
}

#if defined(WOLFSSL_USE_SAVE_VECTOR_REGISTERS)
    /* we're using floating point to figure the statistics, so we need to
     * FPU save+lock even without SIMD.  */
    #define bench_stats_start(count, start) do {                               \
        SAVE_VECTOR_REGISTERS(WOLFSSL_DEBUG_PRINTF(                            \
            "ERROR: SAVE_VECTOR_REGISTERS failed for benchmark run.");         \
                              return; );                                       \
        bench_stats_start(count, start);                                       \
    } while (0)
#endif

static WC_INLINE int bench_stats_check(double start)
{
    int ret = 0;
    double this_current_time = 0.0;
    this_current_time = current_time(0); /* get the timestamp, no reset */

#if defined(DEBUG_WOLFSSL_BENCHMARK_TIMING) && defined(WOLFSSL_ESPIDF)
    #if defined(WOLFSSL_ESPIDF)
        ESP_LOGI(TAG, "bench_stats_check Current time = %f, start = %f",
                       this_current_time, start );
    #endif
#endif

    ret = ((this_current_time - start) < BENCH_MIN_RUNTIME_SEC
#ifdef BENCH_MICROSECOND
            * 1000000
#endif
           );

    return ret;
}

/* return text for units and scale the value of blocks as needed */
static const char* get_blocktype(double* blocks)
{
    const char* rt;

#if (  defined(WOLFSSL_BENCHMARK_FIXED_UNITS_G) || \
       defined(WOLFSSL_BENCHMARK_FIXED_UNITS_GB))
    #undef  WOLFSSL_FIXED_UNIT
    #define WOLFSSL_FIXED_UNIT "GB"
    *blocks /= (1024UL * 1024UL * 1024UL);
    rt = "GiB";
#elif (defined(WOLFSSL_BENCHMARK_FIXED_UNITS_M) || \
       defined(WOLFSSL_BENCHMARK_FIXED_UNITS_MB))
    #undef  WOLFSSL_FIXED_UNIT
    #define WOLFSSL_FIXED_UNIT "MB"
    *blocks /= (1024UL * 1024UL);
    rt = "MiB";
#elif (defined(WOLFSSL_BENCHMARK_FIXED_UNITS_K) || \
       defined(WOLFSSL_BENCHMARK_FIXED_UNITS_KB))
    #undef  WOLFSSL_FIXED_UNIT
    #define WOLFSSL_FIXED_UNIT "KB"
    *blocks /= 1024;
    rt = "KiB";
#elif  defined (WOLFSSL_BENCHMARK_FIXED_UNITS_B)
    #undef  WOLFSSL_FIXED_UNIT
    #define WOLFSSL_FIXED_UNIT "bytes"
    (void)(*blocks); /* no adjustment, just appease compiler for not used */
    rt = "bytes";
#else
    /* If no user-specified, auto-scale each metric (results vary).
     * Determine if we should show as KB or MB or bytes. No GiB here. */
    if (*blocks > (1024UL * 1024UL)) {
        *blocks /= (1024UL * 1024UL);
        rt = "MiB";
    }
    else if (*blocks > 1024) {
        *blocks /= 1024;
        rt = "KiB";
    }
    else {
        rt = "bytes";
    }
#endif

    return rt;
}

/* return text for units and scale the value of blocks as needed for base2 */
static const char* get_blocktype_base10(double* blocks)
{
    const char* rt;

#if (  defined(WOLFSSL_BENCHMARK_FIXED_UNITS_G) || \
       defined(WOLFSSL_BENCHMARK_FIXED_UNITS_GB))
    *blocks /= (1000UL * 1000UL * 1000UL);
    rt = "GB";
#elif (defined(WOLFSSL_BENCHMARK_FIXED_UNITS_M) || \
       defined(WOLFSSL_BENCHMARK_FIXED_UNITS_MB))
    *blocks /= (1000UL * 1000UL);
    rt = "MB";
#elif (defined(WOLFSSL_BENCHMARK_FIXED_UNITS_K) || \
       defined(WOLFSSL_BENCHMARK_FIXED_UNITS_KB))
    *blocks /= (1000UL);
    rt = "KB";
#elif     defined (WOLFSSL_BENCHMARK_FIXED_UNITS_B)
    (void)(*blocks); /* no adjustment, just appease compiler */
    rt = "bytes";
#else
    /* If not user-specified, auto-scale each metric (results vary).
     * Determine if we should show as KB or MB or bytes */
    if (*blocks > (1000UL * 1000UL)) {
        *blocks /= (1000UL * 1000UL);
        rt = "MB";
    }
    else if (*blocks > 1000) {
        *blocks /= 1000; /* make KB */
        rt = "KB";
    }
    else {
        rt = "bytes";
    }
#endif

    return rt;
}

#ifdef MULTI_VALUE_STATISTICS
static double wc_sqroot(double in)
{
    /* do 32 iterations for the sqroot */
    int iter = 32;
    double root = in/3.0;

    if (in < 0.0)
        return -1;

    for (int i=0; i < iter; i++)
        root = (root + in / root) / 2.0;

    return root;
}

static void bench_multi_value_stats(double max, double min, double sum,
        double squareSum, int runs)
{
    double mean = 0;
    double sd   = 0;
    char   msg[WC_BENCH_MAX_LINE_LEN];
    const char** word = bench_result_words3[lng_index];

    XMEMSET(msg, 0, sizeof(msg));

    mean = sum / runs;

    /* Calculating standard deviation */
    sd = (squareSum / runs) - (mean * mean);
    sd = wc_sqroot(sd);

    if (csv_format == 1) {
        (void)XSNPRINTF(msg, sizeof(msg), FLT_FMT_PREC2 ","
                FLT_FMT_PREC2 "," FLT_FMT_PREC2 "," FLT_FMT_PREC2 ",\n",
                FLT_FMT_PREC2_ARGS(3, 3, max),
                FLT_FMT_PREC2_ARGS(3, 3, min),
                FLT_FMT_PREC2_ARGS(3, 3, mean),
                FLT_FMT_PREC2_ARGS(3, 3, sd));
    }
    else{
        (void)XSNPRINTF(msg, sizeof(msg), ", %s " FLT_FMT_PREC2 " "
                WOLFSSL_FIXED_TIME_UNIT ", %s " FLT_FMT_PREC2 " "
                WOLFSSL_FIXED_TIME_UNIT ", %s " FLT_FMT_PREC2 " "
                WOLFSSL_FIXED_TIME_UNIT ", %s " FLT_FMT_PREC2 " "
                WOLFSSL_FIXED_TIME_UNIT "\n",
                word[0], FLT_FMT_PREC2_ARGS(3, 3, max),
                word[1], FLT_FMT_PREC2_ARGS(3, 3, min),
                word[2], FLT_FMT_PREC2_ARGS(3, 3, mean),
                word[3], FLT_FMT_PREC2_ARGS(3, 3, sd));
    }
    printf("%s", msg);

#ifndef WOLFSSL_SGX
    XFFLUSH(stdout);
#endif

}
#endif

/* countSz is number of bytes that 1 count represents. Normally bench_size,
 * except for AES direct that operates on WC_AES_BLOCK_SIZE blocks */
static void bench_stats_sym_finish(const char* desc, int useDeviceID,
                                   int count, word32 countSz,
                                   double start, int ret)
{
    double total, persec = 0, blocks = (double)count;
    const char* blockType;
#ifdef WC_BENCH_HEAP_TRACKING
    long heapAllocs = 0;
    long heapBytes = 0;
#endif
    char msg[WC_BENCH_MAX_LINE_LEN];
    const char** word = bench_result_words1[lng_index];
    static int sym_header_printed = 0;

    XMEMSET(msg, 0, sizeof(msg));

#ifdef WOLFSSL_ESPIDF
    END_ESP_CYCLES
#else
    END_CYCLES
#endif

    total = current_time(0) - start;

#if defined(WOLFSSL_ESPIDF) && defined(DEBUG_WOLFSSL_BENCHMARK_TIMING)
    ESP_LOGI(TAG, "%s total_cycles = %llu", desc, total_cycles);
#endif

#ifdef LINUX_RUSAGE_UTIME
    check_for_excessive_stime(desc, 0, "", "");
#endif

    /* calculate actual bytes */
    blocks *= countSz;
    if (csv_format == 1) {
        /* only print out header once */
        if (sym_header_printed == 0) {

#ifdef GENERATE_MACHINE_PARSEABLE_REPORT
    /* machine parseable CSV */
    #ifdef HAVE_GET_CYCLES
            printf("%s", "\"sym\",Algorithm,HW/SW,bytes_total,"
                WOLFSSL_FIXED_TIME_UNIT "econds_total,"
                WOLFSSL_FIXED_UNIT "/" WOLFSSL_FIXED_TIME_UNIT
                ",cycles_total,Cycles per byte,"
#ifdef WC_BENCH_HEAP_TRACKING
                "heap_bytes,heap_allocs,"
#endif
#ifdef WC_BENCH_STACK_TRACKING
                "stack_bytes,"
#endif
                );
    #else
            printf("%s", "\"sym\",Algorithm,HW/SW,bytes_total,"
                WOLFSSL_FIXED_TIME_UNIT "econds_total,"
                WOLFSSL_FIXED_UNIT "/" WOLFSSL_FIXED_TIME_UNIT
                ",cycles_total,"
#ifdef WC_BENCH_HEAP_TRACKING
                "heap_bytes,heap_allocs,"
#endif
#ifdef WC_BENCH_STACK_TRACKING
                "stack_bytes,"
#endif
                );
    #endif
#else
    /* normal CSV */
    #ifdef BENCH_DEVID
        #define BENCH_DEVID_COLUMN_HEADER "HW/SW,"
    #else
        #define BENCH_DEVID_COLUMN_HEADER
    #endif
    #ifdef HAVE_GET_CYCLES
            printf("\n\nSymmetric Ciphers:\n\n");
            printf("Algorithm,"
               BENCH_DEVID_COLUMN_HEADER
               WOLFSSL_FIXED_UNIT "/" WOLFSSL_FIXED_TIME_UNIT
               ",Cycles per byte"
#ifdef WC_BENCH_HEAP_TRACKING
               ",heap_bytes,heap_allocs"
#endif
#ifdef WC_BENCH_STACK_TRACKING
               ",stack_bytes"
#endif
               ",");
    #else
            printf("\n\nSymmetric Ciphers:\n\n");
            printf("Algorithm,"
               BENCH_DEVID_COLUMN_HEADER
               WOLFSSL_FIXED_UNIT "/" WOLFSSL_FIXED_TIME_UNIT
#ifdef WC_BENCH_HEAP_TRACKING
               ",heap_bytes,heap_allocs"
#endif
#ifdef WC_BENCH_STACK_TRACKING
               ",stack_bytes"
#endif
               ",");
    #endif
#endif
        #ifdef MULTI_VALUE_STATISTICS
            printf("max duration,min duration,mean duration,sd,\n");
        #else
            printf("\n");
        #endif
            sym_header_printed = 1;
        }
    }

    /* determine if we have fixed units, or auto-scale bits or bytes for units.
     * note that the blockType text is assigned AND the blocks param is scaled.
     */
    if (base2) {
        blockType = get_blocktype(&blocks);
    }
    else {
        blockType = get_blocktype_base10(&blocks);
    }

    /* calculate blocks per second */
    if (total > 0) {
        persec = (1 / total) * blocks;
    }

    bench_heap_checkpoint_measure(
#ifdef WC_BENCH_HEAP_TRACKING
        &heapAllocs,
        &heapBytes
#else
        NULL,
        NULL
#endif
    );
#ifdef WC_BENCH_HEAP_TRACKING
    heapAllocs += bench_stats_heap_setup_allocs;
    heapBytes  += bench_stats_heap_setup_bytes;
    bench_stats_heap_setup_allocs = 0;
    bench_stats_heap_setup_bytes  = 0;
#endif
#ifdef WC_BENCH_STACK_TRACKING
    {
        long stackUsed = bench_stack_checkpoint_measure();
        bench_last_stack_bytes = MAX(stackUsed, bench_stats_stack_setup_bytes);
    }
    bench_stats_stack_setup_bytes = 0;
#else
    (void)bench_stack_checkpoint_measure();
#endif

    SLEEP_ON_ERROR(ret);
    /* format and print to terminal */
    if (csv_format == 1) {

#ifdef GENERATE_MACHINE_PARSEABLE_REPORT
    #ifdef WOLFSSL_ESPIDF
        unsigned long bytes_processed =
            (unsigned long)count * (unsigned long)countSz;
    #else
        word64 bytes_processed = (word64)count * (word64)countSz;
    #endif

    /* note this codepath brings in all the fields from the non-CSV case. */
    #ifdef WOLFSSL_ESPIDF
        #ifdef HAVE_GET_CYCLES
            (void)XSNPRINTF(msg, sizeof(msg),
                            "sym,%s,%s,%lu," FLT_FMT "," FLT_FMT ",%lu,", desc,
                            BENCH_DEVID_GET_NAME(useDeviceID),
                            bytes_processed, FLT_FMT_ARGS(total),
                            FLT_FMT_ARGS(persec),
                            (long unsigned int) total_cycles);
        #else
            #warning "HAVE_GET_CYCLES should be defined for WOLFSSL_ESPIDF"
        #endif

    /* implement other architectures here */

    #else
        #ifdef HAVE_GET_CYCLES
            (void)XSNPRINTF(msg, sizeof(msg),
                            "sym,%s,%s,%llu," FLT_FMT "," FLT_FMT ",%llu,", desc,
                            BENCH_DEVID_GET_NAME(useDeviceID),
                            (unsigned long long)bytes_processed,
                            FLT_FMT_ARGS(total), FLT_FMT_ARGS(persec),
                            (unsigned long long)total_cycles);
        #else
            (void)XSNPRINTF(msg, sizeof(msg),
                            "sym,%s,%s,%llu," FLT_FMT "," FLT_FMT ",", desc,
                            BENCH_DEVID_GET_NAME(useDeviceID),
                            (unsigned long long)bytes_processed,
                            FLT_FMT_ARGS(total), FLT_FMT_ARGS(persec));
        #endif
    #endif
#elif defined(BENCH_DEVID)
        (void)XSNPRINTF(msg, sizeof(msg), "%s,%s," FLT_FMT ",", desc,
                       BENCH_DEVID_GET_NAME(useDeviceID), FLT_FMT_ARGS(persec));
#else
        (void)XSNPRINTF(msg, sizeof(msg), "%s," FLT_FMT ",", desc,
            FLT_FMT_ARGS(persec));
#endif

    #ifdef WOLFSSL_ESPIDF
        SHOW_ESP_CYCLES_CSV(msg, sizeof(msg), countSz);
        #ifdef DEBUG_WOLFSSL_BENCHMARK_TIMING
            ESP_LOGI(TAG, "bench_stats_sym_finish total_cycles = %llu",
                           total_cycles);
        #endif

        /* implement other cycle counters here */

    #else
        /* the default cycle counter is Intel */
        SHOW_CYCLES_CSV(msg, sizeof(msg), (unsigned)countSz);
    #endif
    } /* if (csv_format == 1) */

    else {
#ifdef GENERATE_MACHINE_PARSEABLE_REPORT
    #ifdef HAVE_GET_CYCLES
        (void)XSNPRINTF(msg, sizeof(msg),
            "%-24s%s " FLT_FMT_PREC2 " %s %s " FLT_FMT_PREC2 " %s, "
            FLT_FMT_PREC2 " %s/" WOLFSSL_FIXED_TIME_UNIT ", %lu cycles,",
            desc, BENCH_DEVID_GET_NAME(useDeviceID),
            FLT_FMT_PREC2_ARGS(5, 0, blocks), blockType,
            word[0], FLT_FMT_PREC2_ARGS(5, 3, total), word[1],
            FLT_FMT_PREC2_ARGS(8, 3, persec), blockType,
             (unsigned long) total_cycles);
  #else
        (void)XSNPRINTF(msg, sizeof(msg),
                "%-24s%s " FLT_FMT_PREC2 " %s %s " FLT_FMT_PREC2 " %s, "
                FLT_FMT_PREC2 " %s/" WOLFSSL_FIXED_TIME_UNIT ",",
                desc, BENCH_DEVID_GET_NAME(useDeviceID),
                FLT_FMT_PREC2_ARGS(5, 0, blocks), blockType,
                word[0], FLT_FMT_PREC2_ARGS(5, 3, total), word[1],
                FLT_FMT_PREC2_ARGS(8, 3, persec), blockType);
  #endif /* HAVE_GET_CYCLES */
#else
        (void)XSNPRINTF(msg, sizeof(msg),
                "%-24s%s " FLT_FMT_PREC2 " %s %s " FLT_FMT_PREC2 " %s, "
                FLT_FMT_PREC2 " %s/" WOLFSSL_FIXED_TIME_UNIT,
                desc, BENCH_DEVID_GET_NAME(useDeviceID),
                FLT_FMT_PREC2_ARGS(5, 0, blocks), blockType,
                word[0], FLT_FMT_PREC2_ARGS(5, 3, total), word[1],
                FLT_FMT_PREC2_ARGS(8, 3, persec), blockType);
#endif

#ifdef WOLFSSL_ESPIDF
        SHOW_ESP_CYCLES(msg, sizeof(msg), countSz);

/* implement other architecture cycle counters here */

#else
        SHOW_CYCLES(msg, sizeof(msg), (unsigned)countSz);
#endif
    } /* not CSV format */

    bench_append_memory_info(msg, sizeof(msg), csv_format == 1,
#ifdef WC_BENCH_HEAP_TRACKING
        heapAllocs,
        heapBytes,
#else
        0,
        0,
#endif
        BENCH_LAST_STACK_BYTES
    );
    printf("%s", msg);

    /* show errors */
    if (ret < 0) {
        printf("%sBenchmark %s failed: %d\n", err_prefix, desc, ret);
    }

#ifndef WOLFSSL_SGX
    XFFLUSH(stdout);
#endif

#ifdef WC_BENCH_TRACK_STATS
    /* Add to thread stats */
    bench_stats_add(BENCH_STAT_SYM, desc, 0, desc, useDeviceID, persec,
        blockType, ret,
#ifdef WC_BENCH_HEAP_TRACKING
        heapAllocs, heapBytes,
#else
        0, 0,
#endif
        BENCH_LAST_STACK_BYTES
    );
#endif

    (void)useDeviceID;
    (void)ret;

#if defined(WOLFSSL_USE_SAVE_VECTOR_REGISTERS)
    RESTORE_VECTOR_REGISTERS();
#endif

    bench_stats_prepare();
    TEST_SLEEP();
} /* bench_stats_sym_finish */

#ifndef WC_NO_RNG
/* Report ops/sec in the same format as bench_stats_asym_finish, but without
 * requiring BENCH_ASYM to be defined.  Used for benchmarks like RNG init/free
 * that measure operation counts rather than byte throughput. */
static void bench_stats_ops_finish(const char* algo, int strength,
    const char* desc, int count, double start, int ret)
{
    double total, each = 0, opsSec, milliEach;
    const char **word = bench_result_words2[lng_index];
    char msg[256];
#ifdef BENCH_MICROSECOND
    const int digits = 5;
#else
    const int digits = 3;
#endif

    XMEMSET(msg, 0, sizeof(msg));

    total = current_time(0) - start;

#ifdef WOLFSSL_ESPIDF
    END_ESP_CYCLES
#else
    END_CYCLES
#endif

    if (count > 0)
        each = total / count;
    if (total > 0)
        opsSec = count / total;
    else
        opsSec = 0;

#ifdef BENCH_MICROSECOND
    milliEach = each / 1000;
#else
    milliEach = each * 1000;
#endif

    SLEEP_ON_ERROR(ret);

    if (csv_format == 1) {
        (void)XSNPRINTF(msg, sizeof(msg), "%s,%d,%s," FLT_FMT_PREC ","
                        FLT_FMT_PREC "," STATS_CLAUSE_SEPARATOR,
                        algo, strength, desc,
                        FLT_FMT_PREC_ARGS(3, milliEach),
                        FLT_FMT_PREC_ARGS(digits, opsSec));
    }
    else {
#ifdef HAVE_GET_CYCLES
        (void)XSNPRINTF(msg, sizeof(msg),
                        "%-6s %5d %8s %6d %s " FLT_FMT_PREC2 " %s, %s "
                        FLT_FMT_PREC2 " ms, " FLT_FMT_PREC2 " %s, %lu cycles",
                        algo, strength, desc,
                        count, word[0],
                        FLT_FMT_PREC2_ARGS(5, 3, total), word[1], word[2],
                        FLT_FMT_PREC2_ARGS(5, 3, milliEach),
                        FLT_FMT_PREC2_ARGS(digits + 6, digits, opsSec),
                        word[3], (unsigned long)total_cycles);
#else
        (void)XSNPRINTF(msg, sizeof(msg),
                        "%-6s %5d %8s %6d %s " FLT_FMT_PREC2 " %s, %s "
                        FLT_FMT_PREC2 " ms, " FLT_FMT_PREC2 " %s",
                        algo, strength, desc,
                        count, word[0],
                        FLT_FMT_PREC2_ARGS(5, 3, total), word[1], word[2],
                        FLT_FMT_PREC2_ARGS(5, 3, milliEach),
                        FLT_FMT_PREC2_ARGS(digits + 6, digits, opsSec),
                        word[3]);
#endif

#ifdef WOLFSSL_ESPIDF
        SHOW_ESP_CYCLES_OPS(msg, sizeof(msg));
#else
        SHOW_CYCLES_OPS(msg, sizeof(msg));
#endif
    }

    printf("%s", msg);

    if (ret < 0) {
        printf("%sBenchmark %s %s %d failed: %d\n",
               err_prefix, algo, desc, strength, ret);
    }

#ifndef WOLFSSL_SGX
    XFFLUSH(stdout);
#endif

    (void)ret;

#if defined(WOLFSSL_USE_SAVE_VECTOR_REGISTERS)
    RESTORE_VECTOR_REGISTERS();
#endif

    bench_stats_prepare();
    TEST_SLEEP();
} /* bench_stats_ops_finish */
#endif /* !WC_NO_RNG */

#ifdef BENCH_ASYM
#if ((defined(HAVE_ECC) || !defined(NO_RSA) || !defined(NO_DH) || \
      defined(HAVE_CURVE25519) || defined(HAVE_ED25519) || \
      defined(HAVE_CURVE448) || defined(HAVE_ED448) || \
      defined(WOLFSSL_HAVE_MLDSA) || \
      (defined(WOLFSSL_HAVE_LMS) && !defined(WOLFSSL_LMS_VERIFY_ONLY)) || \
      defined(HAVE_FALCON) || defined(WOLFSSL_HAVE_FRODOKEM) || \
      defined(WOLFSSL_HAVE_HQC) || \
      (defined(WOLFSSL_HAVE_SLHDSA) && \
       !defined(WOLFSSL_SLHDSA_VERIFY_ONLY)) || \
      (defined(WOLFSSL_HAVE_XMSS) && \
       !defined(WOLFSSL_XMSS_VERIFY_ONLY))) && \
      !defined(WC_NO_RNG)) || defined(BENCH_ASYM_STATS_NO_RNG)
static void bench_stats_asym_finish_ex(const char* algo, int strength,
    const char* desc, const char* desc_extra, int useDeviceID, int count,
    double start, int ret)
{
    double total, each = 0, opsSec, milliEach;
    const char **word = bench_result_words2[lng_index];
#ifdef WC_BENCH_TRACK_STATS
    const char* kOpsSec = "Ops/Sec";
#endif
    char msg[256];
    static int asym_header_printed = 0;
#ifdef BENCH_MICROSECOND
    const int digits = 5;
#else
    const int digits = 3;
#endif
#ifdef WC_BENCH_HEAP_TRACKING
    long heapAllocs = 0;
    long heapBytes = 0;
#endif
    XMEMSET(msg, 0, sizeof(msg));

    total = current_time(0) - start;

#ifdef LINUX_RUSAGE_UTIME
    check_for_excessive_stime(algo, strength, desc, desc_extra);
#endif

#ifdef WOLFSSL_ESPIDF
    END_ESP_CYCLES
#else
    END_CYCLES
#endif

    /* some sanity checks on the final numbers */
    if (count > 0) {
        each  = total / count; /* per second  */
    }
    else {
        count = 0;
        each = 0;
    }

    if (total > 0) {
        opsSec = count / total;    /* ops second */
    }
    else {
        opsSec = 0;
    }

#ifdef BENCH_MICROSECOND
    milliEach = each / 1000;   /* milliseconds */
#else
    milliEach = each * 1000;   /* milliseconds */
#endif

    bench_heap_checkpoint_measure(
#ifdef WC_BENCH_HEAP_TRACKING
        &heapAllocs,
        &heapBytes
#else
        NULL,
        NULL
#endif
    );
#ifdef WC_BENCH_HEAP_TRACKING
    heapAllocs += bench_stats_heap_setup_allocs;
    heapBytes  += bench_stats_heap_setup_bytes;
    bench_stats_heap_setup_allocs = 0;
    bench_stats_heap_setup_bytes  = 0;
#endif
#ifdef WC_BENCH_STACK_TRACKING
    {
        long stackUsed = bench_stack_checkpoint_measure();
        bench_last_stack_bytes = MAX(stackUsed, bench_stats_stack_setup_bytes);
    }
    bench_stats_stack_setup_bytes = 0;
#else
    (void)bench_stack_checkpoint_measure();
#endif

    SLEEP_ON_ERROR(ret);

#ifdef MULTI_VALUE_STATISTICS  /* Print without avg ms */
    (void)milliEach;

    /* format and print to terminal */
    if (csv_format == 1) {
        /* only print out header once */
        if (asym_header_printed == 0) {
#ifdef GENERATE_MACHINE_PARSEABLE_REPORT
    #ifdef HAVE_GET_CYCLES
            printf("%s", "\"asym\",Algorithm,key size,operation,ops/"
                    WOLFSSL_FIXED_TIME_UNIT "ec,ops," WOLFSSL_FIXED_TIME_UNIT
                    "ecs,cycles,cycles/op,"
#ifdef WC_BENCH_HEAP_TRACKING
                    "heap_bytes,heap_allocs,"
#endif
#ifdef WC_BENCH_STACK_TRACKING
                    "stack_bytes,"
#endif
                    );
    #else
            printf("%s", "\"asym\",Algorithm,key size,operation,ops/"
                    WOLFSSL_FIXED_TIME_UNIT "ec,ops," WOLFSSL_FIXED_TIME_UNIT
                    "ecs,"
#ifdef WC_BENCH_HEAP_TRACKING
                    "heap_bytes,heap_allocs,"
#endif
#ifdef WC_BENCH_STACK_TRACKING
                    "stack_bytes,"
#endif
                    );
    #endif
#else
            printf("\n%sAsymmetric Ciphers:\n\n", info_prefix);
    #ifdef HAVE_GET_CYCLES
            printf("%sAlgorithm,key size,operation," BENCH_DEVID_CSV_HEADER
                    "ops/" WOLFSSL_FIXED_TIME_UNIT "ec,cycles/op,",
                    info_prefix);
    #else
            printf("%sAlgorithm,key size,operation," BENCH_DEVID_CSV_HEADER
                    "ops/" WOLFSSL_FIXED_TIME_UNIT "ec,", info_prefix);
    #endif
            printf("%s",
#ifdef WC_BENCH_HEAP_TRACKING
                    "heap_bytes,heap_allocs,"
#endif
#ifdef WC_BENCH_STACK_TRACKING
                    "stack_bytes,"
#endif
                    "");
#endif
            printf("max duration,min duration,mean duration,sd,\n");
            asym_header_printed = 1;
        }
#ifdef GENERATE_MACHINE_PARSEABLE_REPORT
    #ifdef HAVE_GET_CYCLES
        (void)XSNPRINTF(msg, sizeof(msg),
                        "asym,%s,%d,%s%s," FLT_FMT_PREC ",%d,"
                        FLT_FMT ",%lu," FLT_FMT_PREC STATS_CLAUSE_SEPARATOR,
                        algo, strength, desc, desc_extra,
                        FLT_FMT_PREC_ARGS(digits, opsSec),
                        count, FLT_FMT_ARGS(total), (unsigned long)total_cycles,
                        FLT_FMT_PREC_ARGS(6,
                            (double)total_cycles / (double)count));
    #else
        (void)XSNPRINTF(msg, sizeof(msg),
                        "asym,%s,%d,%s%s," FLT_FMT_PREC ",%d,"
                        FLT_FMT STATS_CLAUSE_SEPARATOR,
                        algo, strength, desc, desc_extra,
                        FLT_FMT_PREC_ARGS(digits, opsSec),
                        count, FLT_FMT_ARGS(total));
    #endif
#else
    #ifdef HAVE_GET_CYCLES
        (void)XSNPRINTF(msg, sizeof(msg), "%s,%d,%s%s," BENCH_DEVID_CSV_FMT
                        FLT_FMT_PREC "," FLT_FMT_PREC ","
                        STATS_CLAUSE_SEPARATOR,
                        algo, strength, desc, desc_extra,
                        BENCH_DEVID_CSV_ARG(useDeviceID)
                        FLT_FMT_PREC_ARGS(digits, opsSec),
                        FLT_FMT_PREC_ARGS(2, (double)total_cycles /
                                             (double)count));
    #else
        (void)XSNPRINTF(msg, sizeof(msg), "%s,%d,%s%s," BENCH_DEVID_CSV_FMT
                        FLT_FMT_PREC "," STATS_CLAUSE_SEPARATOR,
                        algo, strength, desc, desc_extra,
                        BENCH_DEVID_CSV_ARG(useDeviceID)
                        FLT_FMT_PREC_ARGS(digits, opsSec));
    #endif
#endif
    } /* if (csv_format == 1) */

    else {
#ifdef GENERATE_MACHINE_PARSEABLE_REPORT
    #ifdef HAVE_GET_CYCLES
        (void)XSNPRINTF(msg, sizeof(msg),
                        "%-6s %5d %8s%-2s %s %6d %s " FLT_FMT_PREC2 " %s, "
                        FLT_FMT_PREC " %s, %lu cycles" STATS_CLAUSE_SEPARATOR,
                        algo, strength, desc, desc_extra,
                        BENCH_DEVID_GET_NAME(useDeviceID), count, word[0],
                        FLT_FMT_PREC2_ARGS(5, 3, total), word[1],
                        FLT_FMT_PREC_ARGS(digits, opsSec), word[3],
                        (unsigned long)total_cycles);
    #else
        (void)XSNPRINTF(msg, sizeof(msg),
                        "%-6s %5d %8s%-2s %s %6d %s " FLT_FMT_PREC2 " %s, "
                        FLT_FMT_PREC " %s" STATS_CLAUSE_SEPARATOR,
                        algo, strength, desc, desc_extra,
                        BENCH_DEVID_GET_NAME(useDeviceID), count, word[0],
                        FLT_FMT_PREC2_ARGS(5, 3, total), word[1],
                        FLT_FMT_PREC_ARGS(digits, opsSec), word[3]);
    #endif /* HAVE_GET_CYCLES */
#else
    #ifdef HAVE_GET_CYCLES
        (void)XSNPRINTF(msg, sizeof(msg),
                        "%-6s %5d %8s%-2s %s %6d %s " FLT_FMT_PREC2 " %s, "
                        FLT_FMT_PREC " %s, " FLT_FMT_PREC2 " %s"
                        STATS_CLAUSE_SEPARATOR,
                        algo, strength, desc, desc_extra,
                        BENCH_DEVID_GET_NAME(useDeviceID), count, word[0],
                        FLT_FMT_PREC2_ARGS(5, 3, total), word[1],
                        FLT_FMT_PREC_ARGS(digits, opsSec), word[3],
                        FLT_FMT_PREC2_ARGS(10, 1, (double)total_cycles /
                                                  (word64)count), word[4]);
    #else
        (void)XSNPRINTF(msg, sizeof(msg),
                        "%-6s %5d %8s%-2s %s %6d %s " FLT_FMT_PREC2 " %s, "
                        FLT_FMT_PREC " %s" STATS_CLAUSE_SEPARATOR,
                        algo, strength, desc, desc_extra,
                        BENCH_DEVID_GET_NAME(useDeviceID), count, word[0],
                        FLT_FMT_PREC2_ARGS(5, 3, total), word[1],
                        FLT_FMT_PREC_ARGS(digits, opsSec), word[3]);
    #endif
#endif
    }
#else /* MULTI_VALUE_STATISTICS. Print with avg ms */
    /* format and print to terminal */
    if (csv_format == 1) {
        /* only print out header once */
        if (asym_header_printed == 0) {
#ifdef GENERATE_MACHINE_PARSEABLE_REPORT
    #ifdef HAVE_GET_CYCLES
            printf("%s", "\"asym\",Algorithm,key size,operation,avg ms,ops/"
                    WOLFSSL_FIXED_TIME_UNIT "ec,ops," WOLFSSL_FIXED_TIME_UNIT
                    "ecs,cycles,cycles/op,"
#ifdef WC_BENCH_HEAP_TRACKING
                    "heap_bytes,heap_allocs,"
#endif
#ifdef WC_BENCH_STACK_TRACKING
                    "stack_bytes,"
#endif
                    );
    #else
            printf("%s", "\"asym\",Algorithm,key size,operation,avg ms,ops/"
                    WOLFSSL_FIXED_TIME_UNIT "ec,ops," WOLFSSL_FIXED_TIME_UNIT
                    "ecs,"
#ifdef WC_BENCH_HEAP_TRACKING
                    "heap_bytes,heap_allocs,"
#endif
#ifdef WC_BENCH_STACK_TRACKING
                    "stack_bytes,"
#endif
                    );
    #endif
#else
            printf("\n%sAsymmetric Ciphers:\n\n", info_prefix);
            printf("%sAlgorithm,key size,operation," BENCH_DEVID_CSV_HEADER
                    "avg ms,ops/" WOLFSSL_FIXED_TIME_UNIT "ec,", info_prefix);
            printf("%s",
#ifdef WC_BENCH_HEAP_TRACKING
                    "heap_bytes,heap_allocs,"
#endif
#ifdef WC_BENCH_STACK_TRACKING
                    "stack_bytes,"
#endif
                    "");
#endif
            printf("\n");
            asym_header_printed = 1;
        }
#ifdef GENERATE_MACHINE_PARSEABLE_REPORT
    #ifdef HAVE_GET_CYCLES
        (void)XSNPRINTF(msg, sizeof(msg),
                        "asym,%s,%d,%s%s," FLT_FMT_PREC "," FLT_FMT_PREC ",%d,"
                        FLT_FMT ",%lu," FLT_FMT_PREC STATS_CLAUSE_SEPARATOR,
                        algo, strength, desc, desc_extra,
                        FLT_FMT_PREC_ARGS(3, milliEach),
                        FLT_FMT_PREC_ARGS(digits, opsSec),
                        count, FLT_FMT_ARGS(total), (unsigned long)total_cycles,
                        FLT_FMT_PREC_ARGS(6,
                            (double)total_cycles / (double)count));
    #else
        (void)XSNPRINTF(msg, sizeof(msg),
                        "asym,%s,%d,%s%s," FLT_FMT_PREC "," FLT_FMT_PREC ",%d,"
                        FLT_FMT STATS_CLAUSE_SEPARATOR,
                        algo, strength, desc, desc_extra,
                        FLT_FMT_PREC_ARGS(3, milliEach),
                        FLT_FMT_PREC_ARGS(digits, opsSec),
                        count, FLT_FMT_ARGS(total));
    #endif
#else
        (void)XSNPRINTF(msg, sizeof(msg), "%s,%d,%s%s," BENCH_DEVID_CSV_FMT
                        FLT_FMT_PREC "," FLT_FMT_PREC ","
                        STATS_CLAUSE_SEPARATOR,
                        algo, strength, desc, desc_extra,
                        BENCH_DEVID_CSV_ARG(useDeviceID)
                        FLT_FMT_PREC_ARGS(3, milliEach),
                        FLT_FMT_PREC_ARGS(digits, opsSec));
#endif
    } /* if (csv_format == 1) */

    else {
#ifdef GENERATE_MACHINE_PARSEABLE_REPORT
    #ifdef HAVE_GET_CYCLES
        (void)XSNPRINTF(msg, sizeof(msg),
                        "%-6s %5d %8s%-2s %s %6d %s " FLT_FMT_PREC2 " %s, %s "
                        FLT_FMT_PREC2 " ms, " FLT_FMT_PREC " %s, %lu cycles",
                        algo, strength, desc, desc_extra,
                        BENCH_DEVID_GET_NAME(useDeviceID), count, word[0],
                        FLT_FMT_PREC2_ARGS(5, 3, total), word[1], word[2],
                        FLT_FMT_PREC2_ARGS(5, 3, milliEach),
                        FLT_FMT_PREC_ARGS(digits, opsSec), word[3],
                        (unsigned long)total_cycles);
    #else
        (void)XSNPRINTF(msg, sizeof(msg),
                        "%-6s %5d %8s%-2s %s %6d %s " FLT_FMT_PREC2 " %s, %s "
                        FLT_FMT_PREC2 " ms, " FLT_FMT_PREC " %s",
                        algo, strength, desc, desc_extra,
                        BENCH_DEVID_GET_NAME(useDeviceID), count, word[0],
                        FLT_FMT_PREC2_ARGS(5, 3, total), word[1], word[2],
                        FLT_FMT_PREC2_ARGS(5, 3, milliEach),
                        FLT_FMT_PREC_ARGS(digits, opsSec), word[3]);
    #endif /* HAVE_GET_CYCLES */
#else
    #ifdef HAVE_GET_CYCLES
        (void)XSNPRINTF(msg, sizeof(msg),
                        "%-6s %5d %8s%-2s %s %6d %s " FLT_FMT_PREC2 " %s, %s "
                        FLT_FMT_PREC2 " ms, " FLT_FMT_PREC2 " %s, %lu cycles",
                        algo, strength, desc, desc_extra,
                        BENCH_DEVID_GET_NAME(useDeviceID), count, word[0],
                        FLT_FMT_PREC2_ARGS(5, 3, total), word[1], word[2],
                        FLT_FMT_PREC2_ARGS(5, 3, milliEach),
                        FLT_FMT_PREC2_ARGS(digits + 6, digits, opsSec),
                        word[3], (unsigned long)total_cycles);
    #else
        (void)XSNPRINTF(msg, sizeof(msg),
                        "%-6s %5d %8s%-2s %s %6d %s " FLT_FMT_PREC2 " %s, %s "
                        FLT_FMT_PREC2 " ms, " FLT_FMT_PREC2 " %s",
                        algo, strength, desc, desc_extra,
                        BENCH_DEVID_GET_NAME(useDeviceID), count, word[0],
                        FLT_FMT_PREC2_ARGS(5, 3, total), word[1], word[2],
                        FLT_FMT_PREC2_ARGS(5, 3, milliEach),
                        FLT_FMT_PREC2_ARGS(digits + 6, digits, opsSec),
                        word[3]);
    #endif /* HAVE_GET_CYCLES */
#endif
#ifdef WOLFSSL_ESPIDF
        SHOW_ESP_CYCLES_OPS(msg, sizeof(msg));

/* implement other architecture cycle counters here */

#else
        SHOW_CYCLES_OPS(msg, sizeof(msg));
#endif
    }
#endif /* MULTI_VALUE_STATISTICS */
    bench_append_memory_info(msg, sizeof(msg), csv_format == 1,
#ifdef WC_BENCH_HEAP_TRACKING
        heapAllocs,
        heapBytes,
#else
        0,
        0,
#endif
        BENCH_LAST_STACK_BYTES
    );
    printf("%s", msg);

    /* show errors */
    if (ret < 0) {
        printf("%sBenchmark %s %s %d failed: %d\n",
               err_prefix, algo, desc, strength, ret);
    }

#ifndef WOLFSSL_SGX
    XFFLUSH(stdout);
#endif

#ifdef WC_BENCH_TRACK_STATS
    /* Add to thread stats */
    bench_stats_add(BENCH_STAT_ASYM, algo, strength, desc, useDeviceID, opsSec,
                    kOpsSec, ret,
#ifdef WC_BENCH_HEAP_TRACKING
                    heapAllocs, heapBytes,
#else
                    0, 0,
#endif
                    BENCH_LAST_STACK_BYTES
    );
#endif

    (void)useDeviceID;
    (void)ret;

#if defined(WOLFSSL_USE_SAVE_VECTOR_REGISTERS)
    RESTORE_VECTOR_REGISTERS();
#endif

    bench_stats_prepare();
    TEST_SLEEP();
} /* bench_stats_asym_finish_ex */

static void bench_stats_asym_finish(const char* algo, int strength,
    const char* desc, int useDeviceID, int count, double start, int ret)
{
    bench_stats_asym_finish_ex(algo, strength, desc, "", useDeviceID, count,
                               start, ret);
}
#endif
#endif /* BENCH_ASYM */

static WC_INLINE void bench_stats_free(void)
{
#ifdef WC_BENCH_TRACK_STATS
    bench_stats_t* bstat;
    for (bstat = bench_stats_head; bstat != NULL; ) {
        bench_stats_t* next = bstat->next;
        XFREE(bstat, HEAP_HINT, DYNAMIC_TYPE_INFO);
        bstat = next;
    }
    bench_stats_head = NULL;
    bench_stats_tail = NULL;
#endif
}

/*****************************************************************************/
/* End Stats Functions */
/*****************************************************************************/


static void* benchmarks_do(void* args)
{
    long bench_buf_size;

#ifdef WOLFSSL_ASYNC_CRYPT
#ifndef WC_NO_ASYNC_THREADING
    ThreadData* threadData = (ThreadData*)args;

    if (wolfAsync_DevOpenThread(&devId, &threadData->thread_id) < 0)
#else
    if (wolfAsync_DevOpen(&devId) < 0)
#endif
    {
        printf("%sAsync device open failed\n%sRunning without async\n",
               err_prefix, err_prefix);
    }
#endif /* WOLFSSL_ASYNC_CRYPT */

    (void)args;

#ifdef WOLFSSL_ASYNC_CRYPT
    if (wolfEventQueue_Init(&eventQueue) != 0) {
        printf("%sAsync event queue init failure!\n", err_prefix);
    }
#endif

#ifdef WOLF_CRYPTO_CB
#ifdef HAVE_INTEL_QA_SYNC
    devId = wc_CryptoCb_InitIntelQa();
    if (devId == INVALID_DEVID) {
        printf("%sCouldn't init the Intel QA\n", err_prefix);
    }
#endif
#ifdef HAVE_CAVIUM_OCTEON_SYNC
    devId = wc_CryptoCb_InitOcteon();
    if (devId == INVALID_DEVID) {
        printf("%sCouldn't get the Octeon device ID\n", err_prefix);
    }
#endif
#ifdef HAVE_RENESAS_SYNC
    devId = wc_CryptoCb_CryptInitRenesasCmn(NULL, &guser_PKCbInfo);
    if (devId == INVALID_DEVID) {
        printf("%sCouldn't get the Renesas device ID\n", err_prefix);
    }
#endif
#endif

#if defined(HAVE_LOCAL_RNG)
    {
        int rngRet;

#ifndef HAVE_FIPS
        rngRet = wc_InitRng_ex(&gRng, HEAP_HINT, devId);
#else
        rngRet = wc_InitRng(&gRng);
#endif
        if (rngRet < 0) {
            printf("%sInitRNG failed\n", err_prefix);
            return NULL;
        }
    }
#endif

    /* setup bench plain, cipher, key and iv globals */
    /* make sure bench buffer is multiple of 16 (AES block size) */
    bench_buf_size = (int)bench_size + BENCH_CIPHER_ADD;
    if (bench_buf_size % 16)
        bench_buf_size += 16 - (bench_buf_size % 16);

#ifdef WOLFSSL_NO_MALLOC
    /* No heap: point at the static buffers, but bench_size can be raised at
     * runtime (benchmark_configure / size paths), so check it fits the fixed
     * capacity first - else later writes would overrun the buffer. */
    if ((unsigned long)bench_buf_size + 16UL >
            (unsigned long)sizeof(bench_plain_buf)) {
        printf("%sBenchmark size %lu exceeds WOLFSSL_NO_MALLOC static buffer "
               "(%lu); rebuild with a larger BENCH_SIZE\n", err_prefix,
               (unsigned long)bench_buf_size,
               (unsigned long)sizeof(bench_plain_buf));
        goto exit;
    }
    bench_plain = bench_plain_buf;
    bench_cipher = bench_cipher_buf;
#elif defined(WOLFSSL_AFALG_XILINX_AES)
    bench_plain = (byte*)aligned_alloc(64, (size_t)bench_buf_size + 16); /* native heap */
    bench_cipher = (byte*)aligned_alloc(64, (size_t)bench_buf_size + 16); /* native heap */
#else
    bench_plain = (byte*)XMALLOC((size_t)bench_buf_size + 16,
                                 HEAP_HINT, DYNAMIC_TYPE_WOLF_BIGINT);
    bench_cipher = (byte*)XMALLOC((size_t)bench_buf_size + 16,
                                 HEAP_HINT, DYNAMIC_TYPE_WOLF_BIGINT);
#endif
    if (bench_plain == NULL || bench_cipher == NULL) {
        XFREE(bench_plain, HEAP_HINT, DYNAMIC_TYPE_WOLF_BIGINT);
        XFREE(bench_cipher, HEAP_HINT, DYNAMIC_TYPE_WOLF_BIGINT);
        bench_plain = bench_cipher = NULL;

        printf("%sBenchmark block buffer alloc failed!\n", err_prefix);
        goto exit;
    }

#ifndef NO_FILESYSTEM
    if (hash_input) {
        size_t rawSz;
        XFILE  file;
        file = XFOPEN(hash_input, "rb");
        if (file == XBADFILE)
            goto exit;

        if (XFSEEK(file, 0, XSEEK_END) != 0) {
            XFCLOSE(file);
            goto exit;
        }

        bench_buf_size = XFTELL(file);
        if(bench_buf_size < 0 || XFSEEK(file, 0, XSEEK_SET) != 0) {
            XFCLOSE(file);
            goto exit;
        }

        XFREE(bench_plain, HEAP_HINT, DYNAMIC_TYPE_WOLF_BIGINT);

        rawSz = (size_t)bench_buf_size;
        if (bench_buf_size % 16)
            bench_buf_size += 16 - (bench_buf_size % 16);

        bench_size = (word32)bench_buf_size;

        bench_plain = (byte*)XMALLOC((size_t)bench_buf_size + 16*2,
                                 HEAP_HINT, DYNAMIC_TYPE_WOLF_BIGINT);

        if (bench_plain == NULL) {
            XFCLOSE(file);
            goto exit;
        }

        if ((size_t)XFREAD(bench_plain, 1, rawSz, file)
                != rawSz) {
            XFCLOSE(file);
            goto exit;
        }

        XFCLOSE(file);
    }
    else {
        XMEMSET(bench_plain, 0, (size_t)bench_buf_size);
    }

    if (cipher_input) {
        size_t rawSz;
        XFILE  file;
        file = XFOPEN(cipher_input, "rb");
        if (file == XBADFILE)
            goto exit;

        if (XFSEEK(file, 0, XSEEK_END) != 0) {
            XFCLOSE(file);
            goto exit;
        }

        bench_buf_size = XFTELL(file);
        if (bench_buf_size < 0 || XFSEEK(file, 0, XSEEK_SET) != 0) {
            XFCLOSE(file);
            goto exit;
        }

        XFREE(bench_cipher, HEAP_HINT, DYNAMIC_TYPE_WOLF_BIGINT);

        rawSz = (size_t)bench_buf_size;
        if (bench_buf_size % 16)
            bench_buf_size += 16 - (bench_buf_size % 16);

        if (bench_size > (word32)bench_buf_size)
            bench_size = (word32)bench_buf_size;

        bench_cipher = (byte*)XMALLOC((size_t)bench_buf_size + 16*2,
                                 HEAP_HINT, DYNAMIC_TYPE_WOLF_BIGINT);

        if (bench_cipher == NULL) {
            XFCLOSE(file);
            goto exit;
        }

        if ((size_t)XFREAD(bench_cipher, 1, rawSz, file)
                != rawSz) {
            XFCLOSE(file);
            goto exit;
        }

        XFCLOSE(file);
    }
    else {
        XMEMSET(bench_cipher, 0, (size_t)bench_buf_size);
    }
#endif

#if (defined(WOLFSSL_ASYNC_CRYPT) || defined(HAVE_INTEL_QA_SYNC)) && \
    !defined(WOLFSSL_NO_MALLOC)
    bench_key = (byte*)XMALLOC(sizeof(bench_key_buf),
                               HEAP_HINT, DYNAMIC_TYPE_WOLF_BIGINT);
    bench_iv = (byte*)XMALLOC(sizeof(bench_iv_buf),
                              HEAP_HINT, DYNAMIC_TYPE_WOLF_BIGINT);

    if (bench_key == NULL || bench_iv == NULL) {
        XFREE(bench_key, HEAP_HINT, DYNAMIC_TYPE_WOLF_BIGINT);
        XFREE(bench_iv, HEAP_HINT, DYNAMIC_TYPE_WOLF_BIGINT);
        bench_key = bench_iv = NULL;

        printf("%sBenchmark cipher buffer alloc failed!\n", err_prefix);
        goto exit;
    }
    XMEMCPY(bench_key, bench_key_buf, sizeof(bench_key_buf));
    XMEMCPY(bench_iv, bench_iv_buf, sizeof(bench_iv_buf));
#elif defined(HAVE_RENESAS_SYNC)
    bench_key1 = (byte*)guser_PKCbInfo.wrapped_key_aes128;
    bench_key2 = (byte*)guser_PKCbInfo.wrapped_key_aes256;
    bench_key = (byte*)bench_key_buf;
    bench_iv = (byte*)bench_iv_buf;
#else
    bench_key = (byte*)bench_key_buf;
    bench_iv = (byte*)bench_iv_buf;
#endif

#if defined(WOLFSSL_DRBG_CTR) && !defined(WC_NO_RNG) && \
    !defined(HAVE_SELFTEST)
    if (bench_all || (bench_other_algs & BENCH_RNG_CTR)) {
    #if !defined(NO_SW_BENCH) && defined(BENCH_HAVE_SW_SEED)
        bench_rng_ctr(0);
    #endif
    #if defined(BENCH_DEVID)
        bench_rng_ctr(1);
    #endif
    }
#endif
#ifndef WC_NO_RNG
    if (bench_all || (bench_other_algs & BENCH_RNG)) {
    #if !defined(NO_SW_BENCH) && defined(BENCH_HAVE_SW_SEED)
        bench_rng(0);
    #endif
    /* A FIPS build takes no device id when it starts the RNG, so a second row
     * would repeat the first one under a hardware label. */
    #if defined(BENCH_DEVID) && !defined(HAVE_FIPS)
        bench_rng(1);
    #endif
    }
#endif /* WC_NO_RNG */
#if defined(WOLFSSL_DRBG_SHA512) && !defined(WC_NO_RNG) && \
    !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    if (bench_all || (bench_other_algs & BENCH_RNG_SHA512)) {
    #if !defined(NO_SW_BENCH) && defined(BENCH_HAVE_SW_SEED)
        bench_rng_sha512(0);
    #endif
    /* Same as above: no device id reaches the RNG in a FIPS build. */
    #if defined(BENCH_DEVID) && !defined(HAVE_FIPS)
        bench_rng_sha512(1);
    #endif
    }
#endif
#ifndef NO_AES
#ifdef HAVE_AES_CBC
    if (bench_all || (bench_cipher_algs & BENCH_AES_CBC)) {
    #ifndef NO_SW_BENCH
        bench_aescbc(0);
    #endif
    #if defined(BENCH_DEVID)
        bench_aescbc(1);
    #endif
    }
#endif
#ifdef HAVE_AESGCM
    if (bench_all || (bench_cipher_algs & BENCH_AES_GCM)) {
    #ifndef NO_SW_BENCH
        bench_aes_aad_options_wrap(bench_aesgcm, 0);
    #endif
    #if ((defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_3DES)) || \
         defined(HAVE_INTEL_QA_SYNC) || defined(HAVE_CAVIUM_OCTEON_SYNC) || \
         defined(HAVE_RENESAS_SYNC)  || defined(WOLFSSL_CAAM) || \
         defined(BENCH_DEVID)) || \
         ((defined(WOLFSSL_MAX3266X) || defined(WOLFSSL_MAX3266X_OLD)) && \
         defined(WOLF_CRYPTO_CB)) && !defined(NO_HW_BENCH)
        bench_aes_aad_options_wrap(bench_aesgcm, 1);
    #endif
    }
    if (bench_all || (bench_cipher_algs & BENCH_AES_GCM) ||
            (bench_cipher_algs & BENCH_AES_GMAC)) {
    #ifndef NO_SW_BENCH
        bench_gmac(0);
    #endif
    #if defined(BENCH_DEVID)
        bench_gmac(1);
    #endif
    }
#endif
#if defined(HAVE_AES_ECB) || (defined(HAVE_FIPS) && defined(WOLFSSL_AES_DIRECT))
    if (bench_all || (bench_cipher_algs & BENCH_AES_ECB)) {
    #ifndef NO_SW_BENCH
        bench_aesecb(0);
    #endif
    #ifdef BENCH_DEVID
        bench_aesecb(1);
    #endif
    }
#endif
#ifdef WOLFSSL_AES_XTS
    if (bench_all || (bench_cipher_algs & BENCH_AES_XTS))
        bench_aesxts();
#endif
#ifdef WOLFSSL_AES_CFB
    if (bench_all || (bench_cipher_algs & BENCH_AES_CFB)) {
    #ifndef NO_SW_BENCH
        bench_aescfb(0);
    #endif
    #ifdef BENCH_DEVID
        bench_aescfb(1);
    #endif
    }
#endif
#ifdef WOLFSSL_AES_OFB
    if (bench_all || (bench_cipher_algs & BENCH_AES_OFB)) {
    #ifndef NO_SW_BENCH
        bench_aesofb(0);
    #endif
    #ifdef BENCH_DEVID
        bench_aesofb(1);
    #endif
    }
#endif
#ifdef WOLFSSL_AES_COUNTER
    if (bench_all || (bench_cipher_algs & BENCH_AES_CTR)) {
    #ifndef NO_SW_BENCH
        bench_aesctr(0);
    #endif
    #ifdef BENCH_DEVID
        bench_aesctr(1);
    #endif
    }
#endif
#ifdef HAVE_AESCCM
    if (bench_all || (bench_cipher_algs & BENCH_AES_CCM)) {
        bench_aes_aad_options_wrap(bench_aesccm, 0);
    #ifdef BENCH_DEVID
        bench_aes_aad_options_wrap(bench_aesccm, 1);
    #endif
    }
#endif
/* Key wrap rides on the AES engine, so it follows the AES-ECB selection. */
#if defined(HAVE_AES_KEYWRAP) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (bench_all || (bench_cipher_algs & BENCH_AES_ECB)) {
    #ifndef NO_SW_BENCH
        bench_aeskeywrap(0);
    #endif
    #ifdef BENCH_DEVID
        bench_aeskeywrap(1);
    #endif
    #ifdef WOLFSSL_AES_KEYWRAP_PADDING
        #ifndef NO_SW_BENCH
        bench_aeskeywrap_pad(0);
        #endif
        #ifdef BENCH_DEVID
        bench_aeskeywrap_pad(1);
        #endif
    #endif
    }
#endif
#ifdef WOLFSSL_AES_SIV
    if (bench_all || (bench_cipher_algs & BENCH_AES_SIV))
        bench_aessiv();
#endif
#ifdef WOLFSSL_AESGCM_SIV
    if (bench_all || (bench_cipher_algs & BENCH_AESGCM_SIV))
        bench_aesgcmsiv();
#endif
#endif /* !NO_AES */

#ifdef HAVE_CAMELLIA
    if (bench_all || (bench_cipher_algs & BENCH_CAMELLIA))
        bench_camellia();
#endif
#ifdef WOLFSSL_SM4_CBC
    if (bench_all || (bench_cipher_algs & BENCH_SM4_CBC))
        bench_sm4_cbc();
#endif
#ifdef WOLFSSL_SM4_GCM
    if (bench_all || (bench_cipher_algs & BENCH_SM4_GCM))
        bench_sm4_gcm();
#endif
#ifdef WOLFSSL_SM4_CCM
    if (bench_all || (bench_cipher_algs & BENCH_SM4_CCM))
        bench_sm4_ccm();
#endif
#ifndef NO_RC4
    if (bench_all || (bench_cipher_algs & BENCH_ARC4)) {
    #ifndef NO_SW_BENCH
        bench_arc4(0);
    #endif
    #ifdef BENCH_DEVID
        bench_arc4(1);
    #endif
    }
#endif
#ifdef HAVE_CHACHA
    if (bench_all || (bench_cipher_algs & BENCH_CHACHA20))
        bench_chacha();
#endif
#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
    if (bench_all || (bench_cipher_algs & BENCH_CHACHA20_POLY1305))
        bench_chacha20_poly1305_aead();
#endif
#ifndef NO_DES3
    if (bench_all || (bench_cipher_algs & BENCH_DES)) {
    #ifndef NO_SW_BENCH
        bench_des(0);
    #endif
    #ifdef BENCH_DEVID
        bench_des(1);
    #endif
    }
#endif
#ifdef HAVE_ASCON
    if (bench_all || (bench_cipher_algs & BENCH_ASCON_AEAD128))
        bench_ascon_aead();
#endif
#ifndef NO_MD5
    if (bench_all || (bench_digest_algs & BENCH_MD5)) {
    #ifndef NO_SW_BENCH
        bench_md5(0);
    #endif
    #ifdef BENCH_DEVID
        bench_md5(1);
    #endif
    }
#endif
#ifdef HAVE_POLY1305
    if (bench_all || (bench_digest_algs & BENCH_POLY1305))
        bench_poly1305();
#endif
#ifndef NO_SHA
    if (bench_all || (bench_digest_algs & BENCH_SHA)) {
    #ifndef NO_SW_BENCH
        bench_sha(0);
    #endif
    #ifdef BENCH_DEVID
        bench_sha(1);
    #endif
    }
#endif
#ifdef WOLFSSL_SHA224
    if (bench_all || (bench_digest_algs & BENCH_SHA224)) {
    #ifndef NO_SW_BENCH
        bench_sha224(0);
    #endif
    #ifdef BENCH_DEVID
        bench_sha224(1);
    #endif
    }
#endif
#ifndef NO_SHA256
    if (bench_all || (bench_digest_algs & BENCH_SHA256)) {
    #ifndef NO_SW_BENCH
        bench_sha256(0);
    #endif
    #ifdef BENCH_DEVID
        bench_sha256(1);
    #endif
    }
#endif
#ifdef WOLFSSL_SHA384
    if (bench_all || (bench_digest_algs & BENCH_SHA384)) {
    #ifndef NO_SW_BENCH
        bench_sha384(0);
    #endif
    #ifdef BENCH_DEVID
        bench_sha384(1);
    #endif
    }
#endif
#ifdef WOLFSSL_SHA512
    if (bench_all || (bench_digest_algs & BENCH_SHA512)) {
    #ifndef NO_SW_BENCH
        bench_sha512(0);
    #endif
    #ifdef BENCH_DEVID
        bench_sha512(1);
    #endif
    }

#if !defined(WOLFSSL_NOSHA512_224) && \
   (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5, 3)) && !defined(HAVE_SELFTEST)
    if (bench_all || (bench_digest_algs & BENCH_SHA512)) {
    #ifndef NO_SW_BENCH
        bench_sha512_224(0);
    #endif
    #ifdef BENCH_DEVID
        bench_sha512_224(1);
    #endif
    }
#endif /* WOLFSSL_NOSHA512_224 */

#if !defined(WOLFSSL_NOSHA512_256) && \
   (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5, 3)) && !defined(HAVE_SELFTEST)
    if (bench_all || (bench_digest_algs & BENCH_SHA512)) {
    #ifndef NO_SW_BENCH
        bench_sha512_256(0);
    #endif
    #ifdef BENCH_DEVID
        bench_sha512_256(1);
    #endif
    }
#endif /* WOLFSSL_NOSHA512_256 */
#endif /* WOLFSSL_SHA512 */

#ifdef WOLFSSL_SHA3
    #ifndef WOLFSSL_NOSHA3_224
    if (bench_all || (bench_digest_algs & BENCH_SHA3_224)) {
    #ifndef NO_SW_BENCH
        bench_sha3_224(0);
    #endif
    #ifdef BENCH_DEVID
        bench_sha3_224(1);
    #endif
    }
    #endif /* WOLFSSL_NOSHA3_224 */
    #ifndef WOLFSSL_NOSHA3_256
    if (bench_all || (bench_digest_algs & BENCH_SHA3_256)) {
    #ifndef NO_SW_BENCH
        bench_sha3_256(0);
    #endif
    #ifdef BENCH_DEVID
        bench_sha3_256(1);
    #endif
    }
    #endif /* WOLFSSL_NOSHA3_256 */
    #ifndef WOLFSSL_NOSHA3_384
    if (bench_all || (bench_digest_algs & BENCH_SHA3_384)) {
    #ifndef NO_SW_BENCH
        bench_sha3_384(0);
    #endif
    #ifdef BENCH_DEVID
        bench_sha3_384(1);
    #endif
    }
    #endif /* WOLFSSL_NOSHA3_384 */
    #ifndef WOLFSSL_NOSHA3_512
    if (bench_all || (bench_digest_algs & BENCH_SHA3_512)) {
    #ifndef NO_SW_BENCH
        bench_sha3_512(0);
    #endif
    #ifdef BENCH_DEVID
        bench_sha3_512(1);
    #endif
    }
    #endif /* WOLFSSL_NOSHA3_512 */
    #ifdef WOLFSSL_SHAKE128
    if (bench_all || (bench_digest_algs & BENCH_SHAKE128)) {
    #ifndef NO_SW_BENCH
        bench_shake128(0);
    #endif
    #ifdef BENCH_DEVID
        bench_shake128(1);
    #endif
    }
    #endif /* WOLFSSL_SHAKE128 */
    #ifdef WOLFSSL_SHAKE256
    if (bench_all || (bench_digest_algs & BENCH_SHAKE256)) {
    #ifndef NO_SW_BENCH
        bench_shake256(0);
    #endif
    #ifdef BENCH_DEVID
        bench_shake256(1);
    #endif
    }
    #endif /* WOLFSSL_SHAKE256 */
    #if defined(WOLFSSL_CSHAKE128) || defined(WOLFSSL_CSHAKE256)
    if (bench_all || (bench_digest_algs & BENCH_CSHAKE)) {
        bench_cshake(0);
    }
    #endif
#endif
#ifdef WOLFSSL_SM3
    if (bench_all || (bench_digest_algs & BENCH_SM3)) {
    #ifndef NO_SW_BENCH
        bench_sm3(0);
    #endif
    #ifdef BENCH_DEVID
        bench_sm3(1);
    #endif
    }
#endif
#ifdef WOLFSSL_RIPEMD
    if (bench_all || (bench_digest_algs & BENCH_RIPEMD))
        bench_ripemd();
#endif
#ifdef HAVE_BLAKE2B
    if (bench_all || (bench_digest_algs & BENCH_BLAKE2B))
        bench_blake2b();
#endif
#ifdef HAVE_BLAKE2S
    if (bench_all || (bench_digest_algs & BENCH_BLAKE2S))
        bench_blake2s();
#endif
#ifdef HAVE_ASCON
    if (bench_all || (bench_digest_algs & BENCH_ASCON_HASH256))
        bench_ascon_hash();
#endif
#ifdef WOLFSSL_CMAC
    if (bench_all || (bench_mac_algs & BENCH_CMAC)) {
        bench_cmac(0);
    #ifdef BENCH_DEVID
        bench_cmac(1);
    #endif
    }
#endif
#ifdef WOLFSSL_KMAC
    if (bench_all || (bench_mac_algs & BENCH_KMAC)) {
        /* KMAC is software-only (no device offload). */
        bench_kmac(0);
    }
#endif

#ifndef NO_HMAC
    #ifndef NO_MD5
        if (bench_all || (bench_mac_algs & BENCH_HMAC_MD5)) {
        #ifndef NO_SW_BENCH
            bench_hmac_md5(0);
        #endif
        #ifdef BENCH_DEVID
            bench_hmac_md5(1);
        #endif
        }
    #endif
    #ifndef NO_SHA
        if (bench_all || (bench_mac_algs & BENCH_HMAC_SHA)) {
        #ifndef NO_SW_BENCH
            bench_hmac_sha(0);
        #endif
        #ifdef BENCH_DEVID
            bench_hmac_sha(1);
        #endif
        }
    #endif
    #ifdef WOLFSSL_SHA224
        if (bench_all || (bench_mac_algs & BENCH_HMAC_SHA224)) {
        #ifndef NO_SW_BENCH
            bench_hmac_sha224(0);
        #endif
        #ifdef BENCH_DEVID
            bench_hmac_sha224(1);
        #endif
        }
    #endif
    #ifndef NO_SHA256
        if (bench_all || (bench_mac_algs & BENCH_HMAC_SHA256)) {
        #ifndef NO_SW_BENCH
            bench_hmac_sha256(0);
        #endif
        #ifdef BENCH_DEVID
            bench_hmac_sha256(1);
        #endif
        }
    #endif
    #ifdef WOLFSSL_SHA384
        if (bench_all || (bench_mac_algs & BENCH_HMAC_SHA384)) {
        #ifndef NO_SW_BENCH
            bench_hmac_sha384(0);
        #endif
        #ifdef BENCH_DEVID
            bench_hmac_sha384(1);
        #endif
        }
    #endif
    #ifdef WOLFSSL_SHA512
        if (bench_all || (bench_mac_algs & BENCH_HMAC_SHA512)) {
        #ifndef NO_SW_BENCH
            bench_hmac_sha512(0);
        #endif
        #ifdef BENCH_DEVID
            bench_hmac_sha512(1);
        #endif
        }
    #endif
    #ifdef WOLFSSL_SHA3
    #ifndef WOLFSSL_NOSHA3_256
        if (bench_all || (bench_mac_algs & BENCH_HMAC_SHA3_256)) {
        #ifndef NO_SW_BENCH
            bench_hmac_sha3_256(0);
        #endif
        #ifdef BENCH_DEVID
            bench_hmac_sha3_256(1);
        #endif
        }
    #endif
    #ifndef WOLFSSL_NOSHA3_384
        if (bench_all || (bench_mac_algs & BENCH_HMAC_SHA3_384)) {
        #ifndef NO_SW_BENCH
            bench_hmac_sha3_384(0);
        #endif
        #ifdef BENCH_DEVID
            bench_hmac_sha3_384(1);
        #endif
        }
    #endif
    #ifndef WOLFSSL_NOSHA3_512
        if (bench_all || (bench_mac_algs & BENCH_HMAC_SHA3_512)) {
        #ifndef NO_SW_BENCH
            bench_hmac_sha3_512(0);
        #endif
        #ifdef BENCH_DEVID
            bench_hmac_sha3_512(1);
        #endif
        }
    #endif
    #endif /* WOLFSSL_SHA3 */
    #if !defined(NO_PWDBASED) && defined(HAVE_PBKDF2)
        if (bench_all || (bench_mac_algs & BENCH_PBKDF2)) {
            bench_pbkdf2();
        }
    #endif
#endif /* NO_HMAC */
#ifdef WOLFSSL_SIPHASH
    if (bench_all || (bench_mac_algs & BENCH_SIPHASH)) {
        bench_siphash();
    }
#endif

#ifdef WC_SRTP_KDF
    if (bench_all || (bench_kdf_algs & BENCH_SRTP_KDF)) {
        bench_srtpkdf();
    }
#else
    (void)bench_kdf_algs;
#endif

#ifdef HAVE_SCRYPT
    if (bench_all || (bench_other_algs & BENCH_SCRYPT))
        bench_scrypt();
#endif

#ifdef HAVE_ARGON2
    if (bench_all || (bench_other_algs & BENCH_ARGON2))
        bench_argon2();
#endif

#if !defined(NO_RSA) && !defined(WC_NO_RNG)
#ifndef HAVE_RENESAS_SYNC
    #if defined(WOLFSSL_KEY_GEN) && !defined(WOLFSSL_RSA_PUBLIC_ONLY)
        if (bench_all || (bench_asym_algs & BENCH_RSA_KEYGEN)) {
        #ifndef NO_SW_BENCH
            if (((word32)bench_asym_algs == 0xFFFFFFFFU) ||
                        (bench_asym_algs & BENCH_RSA_SZ) == 0) {
                bench_rsaKeyGen(0);
            }
            else {
                bench_rsaKeyGen_size(0, bench_size);
            }
        #endif
        #ifdef BENCH_DEVID
            if (bench_asym_algs & BENCH_RSA_SZ) {
                bench_rsaKeyGen_size(1, bench_size);
            }
            else {
                bench_rsaKeyGen(1);
            }
        #endif
        }
    #endif /* WOLFSSL_KEY_GEN */
    if (bench_all || (bench_asym_algs & BENCH_RSA)) {
    #ifndef NO_SW_BENCH
        bench_rsa(0);
    #endif
    #ifdef BENCH_DEVID
        bench_rsa(1);
    #endif
    #if defined(WOLFSSL_BENCH_RSA_PAD) && \
        !defined(WOLFSSL_RSA_PUBLIC_ONLY) && !defined(WOLFSSL_RSA_VERIFY_ONLY) && \
        !defined(WOLFSSL_RSA_VERIFY_INLINE) && !defined(WC_NO_RNG) && \
        !defined(NO_ASN) && \
        defined(WC_RSA_PSS) && !defined(NO_SHA256) && \
        (defined(WC_RSA_DIRECT) || defined(WC_RSA_NO_PADDING) || defined(OPENSSL_EXTRA)) && \
        !defined(WC_NO_RSA_OAEP) && \
        (defined(USE_CERT_BUFFERS_2048) || defined(USE_CERT_BUFFERS_3072) || \
         defined(USE_CERT_BUFFERS_4096))
        /* raw / PKCS#1 v1.5 / PSS / OAEP, software then hardware per size */
        bench_rsa_pad();
    #endif
    }

    #if defined(WOLFSSL_KEY_GEN) && !defined(WOLFSSL_RSA_PUBLIC_ONLY)
    if (bench_asym_algs & BENCH_RSA_SZ) {
    #ifndef NO_SW_BENCH
        bench_rsa_key(0, bench_size);
    #endif
    #ifdef BENCH_DEVID
        bench_rsa_key(1, bench_size);
    #endif
    }
    #endif
#endif
#endif /* !NO_RSA && !WC_NO_RNG */

#if !defined(NO_DH) && !defined(WC_NO_RNG)
    if (bench_all || (bench_asym_algs & BENCH_DH)) {
    #ifndef NO_SW_BENCH
        bench_dh(0);
    #endif
    #ifdef BENCH_DEVID
        bench_dh(1);
    #endif
    }
#endif

#ifdef WOLFSSL_HAVE_MLKEM
    if (bench_all || (bench_pq_asym_algs & BENCH_KYBER)) {
#ifndef WOLFSSL_NO_ML_KEM
    #ifdef WOLFSSL_WC_ML_KEM_512
        if (bench_all || (bench_pq_asym_algs & BENCH_KYBER512)) {
            bench_mlkem(WC_ML_KEM_512);
        }
    #endif
    #ifdef WOLFSSL_WC_ML_KEM_768
        if (bench_all || (bench_pq_asym_algs & BENCH_KYBER768)) {
            bench_mlkem(WC_ML_KEM_768);
        }
    #endif
    #ifdef WOLFSSL_WC_ML_KEM_1024
        if (bench_all || (bench_pq_asym_algs & BENCH_KYBER1024)) {
            bench_mlkem(WC_ML_KEM_1024);
        }
    #endif
#endif
#ifdef WOLFSSL_MLKEM_KYBER
    #ifdef WOLFSSL_KYBER512
        if (bench_all || (bench_pq_asym_algs & BENCH_KYBER512)) {
            bench_mlkem(KYBER512);
        }
    #endif
    #ifdef WOLFSSL_KYBER768
        if (bench_all || (bench_pq_asym_algs & BENCH_KYBER768)) {
            bench_mlkem(KYBER768);
        }
    #endif
    #ifdef WOLFSSL_KYBER1024
        if (bench_all || (bench_pq_asym_algs & BENCH_KYBER1024)) {
            bench_mlkem(KYBER1024);
        }
    #endif
#endif
    }
#endif

#ifdef WOLFSSL_HAVE_FRODOKEM
    if (bench_all || (bench_pq_asym_algs & BENCH_FRODOKEM)) {
    #ifdef WOLFSSL_WC_FRODOKEM_640
        if (bench_all || (bench_pq_asym_algs & BENCH_FRODOKEM_640)) {
            bench_frodokem(WC_FRODOKEM_640);
        }
    #endif
    #ifdef WOLFSSL_WC_FRODOKEM_976
        if (bench_all || (bench_pq_asym_algs & BENCH_FRODOKEM_976)) {
            bench_frodokem(WC_FRODOKEM_976);
        }
    #endif
    #ifdef WOLFSSL_WC_FRODOKEM_1344
        if (bench_all || (bench_pq_asym_algs & BENCH_FRODOKEM_1344)) {
            bench_frodokem(WC_FRODOKEM_1344);
        }
    #endif
    }
#endif

#ifdef WOLFSSL_HAVE_HQC
    if (bench_all || (bench_pq_asym_algs & BENCH_HQC)) {
    #ifdef WOLFSSL_WC_HQC_1
        if (bench_all || (bench_pq_asym_algs & BENCH_HQC_1)) {
            bench_hqc(WC_HQC_1);
        }
    #endif
    #ifdef WOLFSSL_WC_HQC_3
        if (bench_all || (bench_pq_asym_algs & BENCH_HQC_3)) {
            bench_hqc(WC_HQC_3);
        }
    #endif
    #ifdef WOLFSSL_WC_HQC_5
        if (bench_all || (bench_pq_asym_algs & BENCH_HQC_5)) {
            bench_hqc(WC_HQC_5);
        }
    #endif
    }
#endif

#if defined(WOLFSSL_HAVE_LMS)
    if (bench_all || (bench_pq_hash_sig_algs & BENCH_LMS_HSS)) {
        bench_lms();
    }
#endif /* WOLFSSL_HAVE_LMS */

#if defined(WOLFSSL_HAVE_XMSS)
    if (bench_all) {
        bench_pq_hash_sig_algs |= BENCH_XMSS_XMSSMT;
    }
#ifndef NO_SHA256
    if (bench_pq_hash_sig_algs & BENCH_XMSS_XMSSMT_SHA256) {
        bench_xmss(WC_HASH_TYPE_SHA256);
    }
#endif
#ifdef WOLFSSL_SHA512
    if (bench_pq_hash_sig_algs & BENCH_XMSS_XMSSMT_SHA512) {
        bench_xmss(WC_HASH_TYPE_SHA512);
    }
#endif
#ifdef WOLFSSL_SHAKE128
    if (bench_pq_hash_sig_algs & BENCH_XMSS_XMSSMT_SHAKE128) {
        bench_xmss(WC_HASH_TYPE_SHAKE128);
    }
#endif
#ifdef WOLFSSL_SHAKE256
    if (bench_pq_hash_sig_algs & BENCH_XMSS_XMSSMT_SHAKE256) {
        bench_xmss(WC_HASH_TYPE_SHAKE256);
    }
#endif
#endif /* WOLFSSL_HAVE_XMSS */

#if defined(WOLFSSL_HAVE_SLHDSA)
    if (bench_all) {
        bench_pq_hash_sig_algs |= BENCH_SLHDSA;
    }
#ifdef WOLFSSL_SLHDSA_PARAM_128S
    if (bench_pq_hash_sig_algs & BENCH_SLHDSA_SHAKE128S) {
        bench_slhdsa(SLHDSA_SHAKE128S);
    }
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_128F
    if (bench_pq_hash_sig_algs & BENCH_SLHDSA_SHAKE128F) {
        bench_slhdsa(SLHDSA_SHAKE128F);
    }
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_192S
    if (bench_pq_hash_sig_algs & BENCH_SLHDSA_SHAKE192S) {
        bench_slhdsa(SLHDSA_SHAKE192S);
    }
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_192F
    if (bench_pq_hash_sig_algs & BENCH_SLHDSA_SHAKE192F) {
        bench_slhdsa(SLHDSA_SHAKE192F);
    }
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_256S
    if (bench_pq_hash_sig_algs & BENCH_SLHDSA_SHAKE256S) {
        bench_slhdsa(SLHDSA_SHAKE256S);
    }
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_256F
    if (bench_pq_hash_sig_algs & BENCH_SLHDSA_SHAKE256F) {
        bench_slhdsa(SLHDSA_SHAKE256F);
    }
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_128S
    if (bench_pq_hash_sig_algs & BENCH_SLHDSA_SHA2_128S) {
        bench_slhdsa(SLHDSA_SHA2_128S);
    }
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_128F
    if (bench_pq_hash_sig_algs & BENCH_SLHDSA_SHA2_128F) {
        bench_slhdsa(SLHDSA_SHA2_128F);
    }
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_192S
    if (bench_pq_hash_sig_algs & BENCH_SLHDSA_SHA2_192S) {
        bench_slhdsa(SLHDSA_SHA2_192S);
    }
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_192F
    if (bench_pq_hash_sig_algs & BENCH_SLHDSA_SHA2_192F) {
        bench_slhdsa(SLHDSA_SHA2_192F);
    }
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_256S
    if (bench_pq_hash_sig_algs & BENCH_SLHDSA_SHA2_256S) {
        bench_slhdsa(SLHDSA_SHA2_256S);
    }
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_256F
    if (bench_pq_hash_sig_algs & BENCH_SLHDSA_SHA2_256F) {
        bench_slhdsa(SLHDSA_SHA2_256F);
    }
#endif
#endif
    (void)bench_pq_hash_sig_algs;

#if defined(HAVE_ECC) && !defined(WC_NO_RNG)
    if (bench_all || (bench_asym_algs & BENCH_ECC_MAKEKEY) ||
            (bench_asym_algs & BENCH_ECC) ||
            (bench_asym_algs & BENCH_ECC_ALL) ||
            (bench_asym_algs & BENCH_ECC_ENCRYPT)) {

        /* Let a plain bench all run cover every curve in the build, not just
         * P-256. FIPS builds stay on the default curve. */
#if defined(WOLFSSL_BENCH_ECC_ALL) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
        if ((bench_asym_algs & BENCH_ECC_ALL) ||
            (bench_all && !(bench_asym_algs &
                (BENCH_ECC_P256 | BENCH_ECC_P384 | BENCH_ECC_P521)))) {
#else
        if (bench_asym_algs & BENCH_ECC_ALL) {
#endif
            #if defined(HAVE_FIPS) || defined(HAVE_SELFTEST)
            printf("%snot supported in FIPS mode (no ending enum value)\n",
                   err_prefix);
            #else
            int curveId = (int)ECC_SECP192R1;

            /* set make key and encrypt */
            bench_asym_algs |= BENCH_ECC_MAKEKEY | BENCH_ECC |
                               BENCH_ECC_ENCRYPT;
            if (csv_format != 1) {
                printf("\n%sECC Benchmarks:\n", info_prefix);
            }

            do {
            #ifdef WOLFCRYPT_HAVE_SAKKE
                /* SAKKE is not usable with ECDH/ECDSA. Run separate test. */
                if (curveId == ECC_SAKKE_1) {
                    curveId++;
                    continue;
                }
            #endif

                if (wc_ecc_get_curve_size_from_id(curveId) !=
                        WC_NO_ERR_TRACE(ECC_BAD_ARG_E)) {
                    bench_ecc_curve(curveId);
                    if (csv_format != 1) {
                        printf("\n");
                    }
                }
                curveId++;
            } while (curveId != (int)ECC_CURVE_MAX);
            #endif
        }
        else if (bench_asym_algs & BENCH_ECC_P256) {
            bench_ecc_curve((int)ECC_SECP256R1);
        }
        else if (bench_asym_algs & BENCH_ECC_P384) {
            bench_ecc_curve((int)ECC_SECP384R1);
        }
        else if (bench_asym_algs & BENCH_ECC_P521) {
            bench_ecc_curve((int)ECC_SECP521R1);
        }
        else {
            #ifndef NO_ECC256
            bench_ecc_curve((int)ECC_SECP256R1);
            #elif defined(HAVE_ECC384)
            bench_ecc_curve((int)ECC_SECP384R1);
            #elif defined(HAVE_ECC521)
            bench_ecc_curve((int)ECC_SECP521R1);
            #endif
            #ifdef HAVE_ECC_BRAINPOOL
            bench_ecc_curve((int)ECC_BRAINPOOLP256R1);
            #endif
        }
    }
#endif
#ifdef WOLFSSL_SM2
    if (bench_all || (bench_asym_algs & BENCH_SM2)) {
        bench_sm2(0);
    }
#endif

#ifdef HAVE_CURVE25519
    if (bench_all || (bench_asym_algs & BENCH_CURVE25519_KEYGEN)) {
    #ifndef NO_SW_BENCH
        bench_curve25519KeyGen(0);
    #endif
    #ifdef BENCH_DEVID
        bench_curve25519KeyGen(1);
    #endif
    }

    #ifdef HAVE_CURVE25519_SHARED_SECRET
    if (bench_all || (bench_asym_algs & BENCH_CURVE25519_KA)) {
        bench_curve25519KeyAgree(0);
    #ifdef BENCH_DEVID
        bench_curve25519KeyAgree(1);
    #endif
    }
    #endif
#endif

#ifdef HAVE_ED25519
    if (bench_all || (bench_asym_algs & BENCH_ED25519_KEYGEN)) {
    #ifndef NO_SW_BENCH
        bench_ed25519KeyGen(0);
    #endif
    #ifdef BENCH_DEVID
        bench_ed25519KeyGen(1);
    #endif
    }
    if (bench_all || (bench_asym_algs & BENCH_ED25519_SIGN)) {
    #ifndef NO_SW_BENCH
        bench_ed25519KeySign(0);
    #endif
    #ifdef BENCH_DEVID
        bench_ed25519KeySign(1);
    #endif
    }
#endif

#ifdef HAVE_CURVE448
    if (bench_all || (bench_asym_algs & BENCH_CURVE448_KEYGEN)) {
    #ifndef NO_SW_BENCH
        bench_curve448KeyGen(0);
    #endif
    #ifdef BENCH_DEVID
        bench_curve448KeyGen(1);
    #endif
    }

    #ifdef HAVE_CURVE448_SHARED_SECRET
    if (bench_all || (bench_asym_algs & BENCH_CURVE448_KA)) {
        bench_curve448KeyAgree(0);
    #ifdef BENCH_DEVID
        bench_curve448KeyAgree(1);
    #endif
    }
    #endif
#endif

#ifdef HAVE_ED448
    if (bench_all || (bench_asym_algs & BENCH_ED448_KEYGEN)) {
    #ifndef NO_SW_BENCH
        bench_ed448KeyGen();
    #endif
    }
    if (bench_all || (bench_asym_algs & BENCH_ED448_SIGN)) {
    #ifndef NO_SW_BENCH
        bench_ed448KeySign(0);
    #endif
    #ifdef BENCH_DEVID
        bench_ed448KeySign(1);
    #endif
    }
#endif

#ifdef WOLFCRYPT_HAVE_ECCSI
    #ifdef WOLFCRYPT_ECCSI_KMS
        if (bench_all || (bench_asym_algs & BENCH_ECCSI_KEYGEN)) {
            bench_eccsiKeyGen();
        }
        if (bench_all || (bench_asym_algs & BENCH_ECCSI_PAIRGEN)) {
            bench_eccsiPairGen();
        }
    #endif
    #ifdef WOLFCRYPT_ECCSI_CLIENT
        if (bench_all || (bench_asym_algs & BENCH_ECCSI_VALIDATE)) {
            bench_eccsiValidate();
        }
        if (bench_all || (bench_asym_algs & BENCH_ECCSI)) {
            bench_eccsi();
        }
    #endif
#endif

#ifdef WOLFCRYPT_HAVE_SAKKE
    #ifdef WOLFCRYPT_SAKKE_KMS
        if (bench_all || (bench_asym_algs & BENCH_SAKKE_KEYGEN)) {
            bench_sakkeKeyGen();
        }
        if (bench_all || (bench_asym_algs & BENCH_SAKKE_RSKGEN)) {
            bench_sakkeRskGen();
        }
    #endif
    #ifdef WOLFCRYPT_SAKKE_CLIENT
        if (bench_all || (bench_asym_algs & BENCH_SAKKE_VALIDATE)) {
            bench_sakkeValidate();
        }
        if (bench_all || (bench_asym_algs & BENCH_SAKKE)) {
            bench_sakke();
        }
    #endif
#endif

#ifdef HAVE_FALCON
#ifndef WOLFSSL_NO_FALCON_LEVEL1
    if (bench_all || (bench_pq_asym_algs & BENCH_FALCON_LEVEL1_SIGN))
        bench_falconKeySign(1);
#endif
#ifndef WOLFSSL_NO_FALCON_LEVEL5
    if (bench_all || (bench_pq_asym_algs & BENCH_FALCON_LEVEL5_SIGN))
        bench_falconKeySign(5);
#endif
#endif
#if defined(WOLFSSL_HAVE_MLDSA) && !defined(WC_NO_RNG)
#ifndef WOLFSSL_NO_ML_DSA_44
    if (bench_all || (bench_pq_asym_algs & BENCH_ML_DSA_44_SIGN))
        bench_mldsaKeySign(2);
#endif
#ifndef WOLFSSL_NO_ML_DSA_65
    if (bench_all || (bench_pq_asym_algs & BENCH_ML_DSA_65_SIGN))
        bench_mldsaKeySign(3);
#endif
#ifndef WOLFSSL_NO_ML_DSA_87
    if (bench_all || (bench_pq_asym_algs & BENCH_ML_DSA_87_SIGN))
        bench_mldsaKeySign(5);
#endif
#endif

#ifndef WC_NO_RNG
#if defined(WOLFSSL_DRBG_CTR) && !defined(HAVE_SELFTEST)
    if (bench_all || (bench_other_algs & BENCH_RNG_CTR_INIT))
        bench_rng_ctr_init();
#endif
    if (bench_all || (bench_other_algs & BENCH_RNG_INIT))
        bench_rng_init();
#if defined(WOLFSSL_DRBG_SHA512) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    if (bench_all || (bench_other_algs & BENCH_RNG_SHA512_INIT))
        bench_rng_sha512_init();
#endif
#endif

exit:
    /* free benchmark buffers */
#ifndef WOLFSSL_NO_MALLOC
    /* under WOLFSSL_NO_MALLOC these point at file-scope static buffers */
    XFREE(bench_plain, HEAP_HINT, DYNAMIC_TYPE_WOLF_BIGINT);
    XFREE(bench_cipher, HEAP_HINT, DYNAMIC_TYPE_WOLF_BIGINT);
#endif
#if defined(WOLFSSL_ASYNC_CRYPT) && !defined(WOLFSSL_NO_MALLOC)
    XFREE(bench_key, HEAP_HINT, DYNAMIC_TYPE_WOLF_BIGINT);
    XFREE(bench_iv, HEAP_HINT, DYNAMIC_TYPE_WOLF_BIGINT);
#endif

#if defined(HAVE_LOCAL_RNG)
    wc_FreeRng(&gRng);
#endif

/* cleanup the thread if fixed point cache is enabled and have thread local */
#if defined(HAVE_THREAD_LS) && defined(HAVE_ECC) && defined(FP_ECC)
    wc_ecc_fp_free();
#endif

    (void)bench_cipher_algs;
    (void)bench_digest_algs;
    (void)bench_mac_algs;
    (void)bench_asym_algs;
    (void)bench_other_algs;
    (void)bench_pq_asym_algs;

    return NULL;
}

#if defined(HAVE_CPUID) && defined(WOLFSSL_TEST_STATIC_BUILD)
static void print_cpu_features(void)
{
    word32 cpuid_flags = cpuid_get_flags();

    printf("CPU: ");
#ifdef HAVE_CPUID_INTEL
    printf("Intel");
#ifdef WOLFSSL_X86_64_BUILD
    printf(" x86_64");
#else
    printf(" x86");
#endif
    printf(" -");
    if (IS_INTEL_AVX1(cpuid_flags))   printf(" avx1");
    if (IS_INTEL_AVX2(cpuid_flags))   printf(" avx2");
    if (IS_INTEL_RDRAND(cpuid_flags)) printf(" rdrand");
    if (IS_INTEL_RDSEED(cpuid_flags)) printf(" rdseed");
    if (IS_INTEL_BMI2(cpuid_flags))   printf(" bmi2");
    if (IS_INTEL_AESNI(cpuid_flags))  printf(" aesni");
    if (IS_INTEL_ADX(cpuid_flags))    printf(" adx");
    if (IS_INTEL_MOVBE(cpuid_flags))  printf(" movbe");
    if (IS_INTEL_BMI1(cpuid_flags))   printf(" bmi1");
    if (IS_INTEL_SHA(cpuid_flags))    printf(" sha");
    if (IS_INTEL_VAES(cpuid_flags))   printf(" vaes");
    if (IS_INTEL_AVX512(cpuid_flags)) printf(" avx512");
    if (IS_CPU_SLOW_VAES(cpuid_flags)) printf(" (slow-vaes)");
    if (IS_CPU_SLOW_AVX2_SHA3(cpuid_flags)) printf(" (slow-avx2-sha3)");
#endif
#ifdef __aarch64__
    printf("Aarch64 -");
    if (IS_AARCH64_AES(cpuid_flags))    printf(" aes");
    if (IS_AARCH64_PMULL(cpuid_flags))  printf(" pmull");
    if (IS_AARCH64_SHA256(cpuid_flags)) printf(" sha256");
    if (IS_AARCH64_SHA512(cpuid_flags)) printf(" sha512");
    if (IS_AARCH64_RDM(cpuid_flags))    printf(" rdm");
    if (IS_AARCH64_SHA3(cpuid_flags))   printf(" sha3");
    if (IS_AARCH64_SM3(cpuid_flags))    printf(" sm3");
    if (IS_AARCH64_SM4(cpuid_flags))    printf(" sm4");
#endif
#ifdef HAVE_CPUID_ARM32
    printf("AArch32 -");
    if (IS_ARM32_AES(cpuid_flags))    printf(" aes");
    if (IS_ARM32_PMULL(cpuid_flags))  printf(" pmull");
    if (IS_ARM32_SHA256(cpuid_flags)) printf(" sha256");
    if (IS_ARM32_ASIMD(cpuid_flags))  printf(" neon");
#endif
#ifdef HAVE_CPUID_PPC64
    printf("PPC64 -");
    if (IS_PPC64_ALTIVEC(cpuid_flags))    printf(" altivec");
    if (IS_PPC64_VSX(cpuid_flags))        printf(" vsx");
    if (IS_PPC64_VEC_CRYPTO(cpuid_flags)) printf(" vcrypto");
    if (IS_PPC64_ARCH_2_07(cpuid_flags))  printf(" arch_2_07");
    if (IS_PPC64_ARCH_3_00(cpuid_flags))  printf(" arch_3_00");
    if (IS_PPC64_ARCH_3_1(cpuid_flags))   printf(" arch_3_1");
#endif
    printf("\n");
}
#endif

static void print_clock_freq(void)
{
#ifdef __aarch64__
#if defined(_MSC_VER)
    /* MSVC/ARM64: no inline asm. Read CNTFRQ_EL0 (3,3,14,0,0) via the
     * system register intrinsic. */
    __isb(_ARM64_BARRIER_SY);
    tick_freq = (word64)_ReadStatusReg(ARM64_SYSREG(3, 3, 14, 0, 0));
#else
    __asm__ __volatile__ (
        "isb\n\t"
        "mrs    %[freq], cntfrq_el0\n\t"
        : [freq] "=r" (tick_freq)
        :
        :
    );
#endif
    if (tick_freq != 0 && actual_freq != 0) {
        printf("Tick frequency: %ld Hz, Clock frequency: %ld Hz\n", tick_freq,
               actual_freq);
    }
    else {
        printf("Clock frequency: %ld Hz\n", tick_freq);
    }
#endif
}

int benchmark_init(void)
{
    int ret = 0;

    benchmark_static_init(0);

#ifdef WOLFSSL_STATIC_MEMORY
    ret = wc_LoadStaticMemory(&HEAP_HINT, gBenchMemory,
                              sizeof(gBenchMemory), WOLFMEM_GENERAL, 1);

    if (ret != 0) {
        printf("%sunable to load static memory %d\n", err_prefix, ret);
    }
#endif /* WOLFSSL_STATIC_MEMORY */

    if ((ret = wolfCrypt_Init()) != 0) {
        printf("%swolfCrypt_Init failed %d\n", err_prefix, ret);
        return EXIT_FAILURE;
    }

#ifdef WOLFSSL_MPFS_ATHENA
    /* WC_USE_DEVID tags the contexts and BENCH_DEVID labels the results "HW",
     * so the device has to be registered or the figures would be software
     * reported as hardware. */
    if ((ret = wc_MpfsAthena_RegisterDevice(WC_MPFS_ATHENA_DEVID)) != 0) {
        printf("%swc_MpfsAthena_RegisterDevice failed %d\n", err_prefix, ret);
        return EXIT_FAILURE;
    }
#endif

#if defined(HAVE_CPUID) && defined(WOLFSSL_TEST_STATIC_BUILD)
    print_cpu_features();
#endif
    print_clock_freq();

#ifdef HAVE_WC_INTROSPECTION
    printf("Math: %s\n", wc_GetMathInfo());
#endif

#ifdef WOLFSSL_NRF54L_CRACEN
    if (wc_CracenInit() != 0 &&
            !wc_CryptoCb_IsDeviceRegistered(WOLFSSL_CRACEN_DEVID)) {
        printf("%scouldn't init the CRACEN device\n", err_prefix);
    }
#endif

#ifdef WOLFSSL_SECO_CAAM
    if (wc_SECO_OpenHSM(SECO_KEY_STORE_ID,
            SECO_BENCHMARK_NONCE, SECO_MAX_UPDATES, CAAM_KEYSTORE_CREATE)
            != 0) {
        printf("%sunable to open HSM\n", err_prefix);
        wolfCrypt_Cleanup();
        return EXIT_FAILURE;
    }
#endif

#ifdef WC_RNG_SEED_CB
    wc_SetSeed_Cb(WC_GENERATE_SEED_DEFAULT);
#endif

#if defined(HAVE_FIPS) && FIPS_VERSION3_GE(7,0,0)
    /* Pre-run all CASTs so their overhead is not captured in benchmark
     * metrics. Without this, the first use of each algorithm triggers
     * its CAST on-demand, inflating that algorithm's benchmark numbers. */
    {
        int castRet = wc_RunAllCast_fips();
        if (castRet != 0) {
            printf("%swc_RunAllCast_fips: %d CAST(s) failed, module in "
                   "DEGRADED mode\n", err_prefix, castRet);
        }
    }
#endif

    bench_stats_init();

#if defined(DEBUG_WOLFSSL) && !defined(HAVE_VALGRIND)
    wolfSSL_Debugging_ON();
#endif

    printf("%swolfCrypt Benchmark (block bytes %d, min " FLT_FMT_PREC " sec each)\n",
           info_prefix, (int)bench_size, FLT_FMT_PREC_ARGS(1, BENCH_MIN_RUNTIME_SEC));

#ifndef GENERATE_MACHINE_PARSEABLE_REPORT
    if (csv_format == 1) {
        printf("This format allows you to easily copy "
               "the output to a csv file.");
    }
#endif

    return ret;
}

int benchmark_free(void)
{
    int ret;

#ifdef WC_BENCH_TRACK_STATS
    if (gPrintStats || devId != INVALID_DEVID) {
        bench_stats_print();
    }
#endif

    bench_stats_free();

#ifdef WOLF_CRYPTO_CB
#ifdef HAVE_INTEL_QA_SYNC
    wc_CryptoCb_CleanupIntelQa(&devId);
#endif
#ifdef HAVE_CAVIUM_OCTEON_SYNC
    wc_CryptoCb_CleanupOcteon(&devId);
#endif
#ifdef HAVE_RENESAS_SYNC
    wc_CryptoCb_CleanupRenesasCmn(&devId);
#endif
#endif

#ifdef WOLFSSL_ASYNC_CRYPT
    /* free event queue */
    wolfEventQueue_Free(&eventQueue);

    /* close device */
    wolfAsync_DevClose(&devId);
#endif

#ifdef WOLFSSL_SECO_CAAM
    if (wc_SECO_CloseHSM() != 0) {
        printf("%sError closing down the key store\n", err_prefix);
    }
#endif
#ifdef WOLFSSL_NRF54L_CRACEN
    wc_CracenCleanup();
#endif

    if ((ret = wolfCrypt_Cleanup()) != 0) {
        printf("%serror %d with wolfCrypt_Cleanup\n", err_prefix, ret);
    }

#ifdef WOLFSSL_STATIC_MEMORY
    /* The next benchmark_init() loads the pool again from its start, which
     * would partition over this heap's structures if the hint were kept. */
    wc_UnloadStaticMemory(HEAP_HINT);
    HEAP_HINT = NULL;
#endif

    return ret;
}


#if defined(WC_ENABLE_BENCH_THREADING) && !defined(WOLFSSL_ASYNC_CRYPT)
static THREAD_RETURN WOLFSSL_THREAD run_bench(void* args)
{
    benchmark_test(args);

    EXIT_TEST(0);
}

static int benchmark_test_threaded(void* args)
{
    int i;

    printf("%sThreads: %d\n", info_prefix, g_threadCount);

    g_threadData = (ThreadData*)XMALLOC(sizeof(ThreadData) * g_threadCount,
        HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    if (g_threadData == NULL) {
        printf("%sThread data alloc failed!\n", err_prefix);
        return EXIT_FAILURE;
    }

    for (i = 0; i < g_threadCount; i++) {
        THREAD_CHECK_RET(pthread_create(&g_threadData[i].thread_id,
                                         NULL, run_bench, args));
    }

    for (i = 0; i < g_threadCount; i++) {
        THREAD_CHECK_RET(pthread_join(g_threadData[i].thread_id, 0));
    }

    printf("\n");
    bench_stats_print();

    return 0;
}
#endif

/* so embedded projects can pull in tests on their own */
#ifdef HAVE_STACK_SIZE
THREAD_RETURN WOLFSSL_THREAD benchmark_test(void* args)
#else
int benchmark_test(void *args)
#endif
{
    int ret;

    (void)args;

#ifdef HAVE_STACK_SIZE_VERBOSE
    STACK_SIZE_INIT();
#endif

#ifdef HAVE_FIPS
    wolfCrypt_SetCb_fips(myFipsCb);
#endif

    ret = benchmark_init();
    if (ret != 0)
        EXIT_TEST(ret);

#if defined(WOLFSSL_ASYNC_CRYPT) && !defined(WC_NO_ASYNC_THREADING)
{
    /* See the documentation when turning on WOLFSSL_ASYNC_CRYPT
    **
    ** Chapter Two, Build Options:
    **
    ** https://www.wolfssl.com/documentation/manuals/wolfssl/wolfSSL-Manual.pdf
    **
    ** asynchronous cryptography using hardware based adapters such as
    ** the Intel QuickAssist or Marvell (Cavium) Nitrox V.
    */
    int i;

    if (g_threadCount == 0) {
    #ifdef WC_ASYNC_BENCH_THREAD_COUNT
        g_threadCount = WC_ASYNC_BENCH_THREAD_COUNT;
    #else
        g_threadCount = wc_AsyncGetNumberOfCpus();
        if (g_threadCount > 0) {
            g_threadCount /= 2; /* use physical core count */
        }
    #endif
    }
    if (g_threadCount <= 0) {
        g_threadCount = 1;
    }

    printf("%sCPUs: %d\n", info_prefix, g_threadCount);

    g_threadData = (ThreadData*)XMALLOC(sizeof(ThreadData) * g_threadCount,
        HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    if (g_threadData == NULL) {
        printf("%sThread data alloc failed!\n", err_prefix);
        EXIT_TEST(EXIT_FAILURE);
    }

    /* Create threads */
    for (i = 0; i < g_threadCount; i++) {
        ret = wc_AsyncThreadCreate(&g_threadData[i].thread_id,
            benchmarks_do, &g_threadData[i]);
        if (ret != 0) {
            printf("%sError creating benchmark thread %d\n", err_prefix, ret);
            EXIT_TEST(EXIT_FAILURE);
        }
    }

    /* Start threads */
    for (i = 0; i < g_threadCount; i++) {
        wc_AsyncThreadJoin(&g_threadData[i].thread_id);
    }

    XFREE(g_threadData, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
}
#else
    benchmarks_do(NULL);
#endif
    SLEEP_ON_ERROR(1);
    printf("%sBenchmark complete\n", info_prefix);

    ret = benchmark_free();

    EXIT_TEST(ret);
}


#ifndef WC_NO_RNG
void bench_rng(int useDeviceID)
{
    int    ret, i, count;
    double start;
    long   pos, len, remain;
    WC_RNG myrng;
    DECLARE_MULTI_VALUE_STATS_VARS()

    /* Force SHA-256 DRBG by temporarily disabling SHA-512 DRBG */
#if defined(WOLFSSL_DRBG_SHA512) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
  #if !defined(NO_SHA256)
    ret = wc_Sha512Drbg_Disable();
    if (ret != 0) {
        printf("wc_Sha512Drbg_Disable failed %d\n", ret);
        return;
    }
  #else
    printf("RNG SHA-256 DRBG (Skipped: Disabled)\n");
    return;
  #endif
#endif

#if defined(WOLFSSL_DRBG_CTR) && defined(NO_SHA256)
    printf("RNG SHA-256 DRBG (Skipped: not compiled in)\n");
    (void)useDeviceID;
    return;
#endif
    bench_stats_prepare();

#ifdef WOLFSSL_DRBG_CTR
    /* CTR_DRBG is preferred whenever enabled: name the flavor, so the row
     * measures what its label says (a CTR_DRBG build is never FIPS). */
    ret = wc_InitRng_ex2(&myrng, HEAP_HINT,
        useDeviceID ? devId : INVALID_DEVID, WC_RNG_INIT_FLAG_DRBG_SHA256);
#elif !defined(HAVE_FIPS)
    ret = wc_InitRng_ex(&myrng, HEAP_HINT,
        useDeviceID ? devId : INVALID_DEVID);
#else
    ret = wc_InitRng(&myrng);
#endif
    if (ret < 0) {
        printf("InitRNG (SHA-256) failed %d\n", ret);
#if defined(WOLFSSL_DRBG_SHA512) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
        wc_Sha512Drbg_Enable();
#endif
        return;
    }

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            /* Split request to handle large RNG request */
            pos = 0;
            remain = (int)bench_size;
            while (remain > 0) {
                len = remain;
                if (len > RNG_MAX_BLOCK_LEN)
                    len = RNG_MAX_BLOCK_LEN;
                ret = wc_RNG_GenerateBlock(&myrng, &bench_plain[pos],
                                           (word32)len);
                if (ret < 0)
                    goto exit_rng;

                remain -= len;
                pos += len;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );
exit_rng:
    bench_stats_sym_finish("RNG SHA-256 DRBG", useDeviceID, count, bench_size,
                           start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    wc_FreeRng(&myrng);

    /* Restore SHA-512 DRBG */
#if defined(WOLFSSL_DRBG_SHA512) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    wc_Sha512Drbg_Enable();
#endif
}
#endif /* WC_NO_RNG */

#if defined(WOLFSSL_DRBG_SHA512) && !defined(WC_NO_RNG) && \
    !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
void bench_rng_sha512(int useDeviceID)
{
    int    ret, i, count;
    double start;
    long   pos, len, remain;
    WC_RNG myrng;
    DECLARE_MULTI_VALUE_STATS_VARS()

    /* Force SHA-512 DRBG by temporarily disabling SHA-256 DRBG */
#ifndef NO_SHA256
    ret = wc_Sha256Drbg_Disable();
    if (ret != 0) {
        printf("wc_Sha256Drbg_Disable failed %d\n", ret);
        return;
    }
#endif

    bench_stats_prepare();

#ifdef WOLFSSL_DRBG_CTR
    /* CTR_DRBG is preferred whenever enabled: name the flavor, so the row
     * measures what its label says (a CTR_DRBG build is never FIPS). */
    ret = wc_InitRng_ex2(&myrng, HEAP_HINT,
        useDeviceID ? devId : INVALID_DEVID, WC_RNG_INIT_FLAG_DRBG_SHA512);
#elif !defined(HAVE_FIPS)
    ret = wc_InitRng_ex(&myrng, HEAP_HINT,
        useDeviceID ? devId : INVALID_DEVID);
#else
    ret = wc_InitRng(&myrng);
#endif
    if (ret < 0) {
        printf("InitRNG (SHA-512) failed %d\n", ret);
#ifndef NO_SHA256
        wc_Sha256Drbg_Enable();
#endif
        return;
    }

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            /* Split request to handle large RNG request */
            pos = 0;
            remain = (int)bench_size;
            while (remain > 0) {
                len = remain;
                if (len > RNG_MAX_BLOCK_LEN)
                    len = RNG_MAX_BLOCK_LEN;
                ret = wc_RNG_GenerateBlock(&myrng, &bench_plain[pos],
                                           (word32)len);
                if (ret < 0)
                    goto exit_rng_sha512;

                remain -= len;
                pos += len;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );
exit_rng_sha512:
    bench_stats_sym_finish("RNG SHA-512 DRBG", useDeviceID, count, bench_size,
                           start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    wc_FreeRng(&myrng);

    /* Restore SHA-256 DRBG */
#ifndef NO_SHA256
    wc_Sha256Drbg_Enable();
#endif
}
#endif /* WOLFSSL_DRBG_SHA512 && !WC_NO_RNG && !HAVE_SELFTEST && FIPS v7+ */

#ifndef WC_NO_RNG
void bench_rng_init(void)
{
    int    ret, count;
    double start;
    WC_RNG myrng;
    DECLARE_MULTI_VALUE_STATS_VARS()

    /* Force SHA-256 DRBG by temporarily disabling SHA-512 DRBG */
#if defined(WOLFSSL_DRBG_SHA512) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
  #if !defined(NO_SHA256)
    ret = wc_Sha512Drbg_Disable();
    if (ret != 0) {
        printf("wc_Sha512Drbg_Disable failed %d\n", ret);
        return;
    }
  #else
    printf("RNG SHA-256 Init/Free (Skipped: Disabled)\n");
    return;
  #endif
#endif
#if defined(WOLFSSL_DRBG_CTR) && defined(NO_SHA256)
    printf("RNG SHA-256 Init/Free (Skipped: not compiled in)\n");
    return;
#endif

    bench_stats_start(&count, &start);
    do {
    #ifdef WOLFSSL_DRBG_CTR
        /* as in bench_rng(): name the flavor */
        ret = wc_InitRng_ex2(&myrng, HEAP_HINT, devId,
                             WC_RNG_INIT_FLAG_DRBG_SHA256);
    #elif !defined(HAVE_FIPS)
        ret = wc_InitRng_ex(&myrng, HEAP_HINT, devId);
    #else
        ret = wc_InitRng(&myrng);
    #endif
        if (ret < 0) {
            printf("InitRNG (SHA-256 init bench) failed %d\n", ret);
            goto exit_rng_init;
        }
        wc_FreeRng(&myrng);
        count++;
        RECORD_MULTI_VALUE_STATS();
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );
exit_rng_init:
    bench_stats_ops_finish("RNG", 256, "SHA256 Init/Free", count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    /* Restore SHA-512 DRBG */
#if defined(WOLFSSL_DRBG_SHA512) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    wc_Sha512Drbg_Enable();
#endif
}

#if defined(WOLFSSL_DRBG_SHA512) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
void bench_rng_sha512_init(void)
{
    int    ret, count;
    double start;
    WC_RNG myrng;
    DECLARE_MULTI_VALUE_STATS_VARS()

    /* Force SHA-512 DRBG by temporarily disabling SHA-256 DRBG */
#ifndef NO_SHA256
    ret = wc_Sha256Drbg_Disable();
    if (ret != 0) {
        printf("wc_Sha256Drbg_Disable failed %d\n", ret);
        return;
    }
#endif

    bench_stats_start(&count, &start);
    do {
    #ifdef WOLFSSL_DRBG_CTR
        /* as in bench_rng(): name the flavor */
        ret = wc_InitRng_ex2(&myrng, HEAP_HINT, devId,
                             WC_RNG_INIT_FLAG_DRBG_SHA512);
    #elif !defined(HAVE_FIPS)
        ret = wc_InitRng_ex(&myrng, HEAP_HINT, devId);
    #else
        ret = wc_InitRng(&myrng);
    #endif
        if (ret < 0) {
            printf("InitRNG (SHA-512 init bench) failed %d\n", ret);
            goto exit_rng_sha512_init;
        }
        wc_FreeRng(&myrng);
        count++;
        RECORD_MULTI_VALUE_STATS();
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );
exit_rng_sha512_init:
    bench_stats_ops_finish("RNG", 512, "SHA512 Init/Free", count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    /* Restore SHA-256 DRBG */
#ifndef NO_SHA256
    wc_Sha256Drbg_Enable();
#endif
}
#endif /* WOLFSSL_DRBG_SHA512 && !HAVE_SELFTEST && FIPS v7+ */

#if defined(WOLFSSL_DRBG_CTR) && !defined(HAVE_SELFTEST)
/* AES CTR_DRBG, selected per instance (CTR_DRBG is never in a FIPS build). */
void bench_rng_ctr(int useDeviceID)
{
    int    ret, i, count;
    double start;
    long   pos, len, remain;
    WC_RNG myrng;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    ret = wc_InitRng_ex2(&myrng, HEAP_HINT,
        useDeviceID ? devId : INVALID_DEVID, WC_RNG_INIT_FLAG_DRBG_CTR);
    if (ret < 0) {
        printf("InitRNG (CTR_DRBG) failed %d\n", ret);
        return;
    }
#ifdef HAVE_INTEL_RDRAND
    /* On a CPU with RDRAND, the WC_RNG is served by RDRAND and has no
     * DRBG: don't report RDRAND's throughput as CTR_DRBG's. */
    if (myrng.drbgctr == NULL) {
        printf("RNG CTR-DRBG skipped: RDRAND serves the WC_RNG\n");
        wc_FreeRng(&myrng);
        return;
    }
#endif

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            /* Split request to handle large RNG request */
            pos = 0;
            remain = (int)bench_size;
            while (remain > 0) {
                len = remain;
                if (len > RNG_MAX_BLOCK_LEN)
                    len = RNG_MAX_BLOCK_LEN;
                ret = wc_RNG_GenerateBlock(&myrng, &bench_plain[pos],
                                           (word32)len);
                if (ret < 0)
                    goto exit_rng_ctr;

                remain -= len;
                pos += len;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );
exit_rng_ctr:
    bench_stats_sym_finish((WC_DRBG_CTR_KEY_SZ == 16) ?
                           "RNG CTR-DRBG AES-128" : "RNG CTR-DRBG AES-256",
                           useDeviceID, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    wc_FreeRng(&myrng);
}

void bench_rng_ctr_init(void)
{
    int    ret, count;
    double start;
    WC_RNG myrng;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_start(&count, &start);
    do {
        ret = wc_InitRng_ex2(&myrng, HEAP_HINT, devId,
                             WC_RNG_INIT_FLAG_DRBG_CTR);
        if (ret < 0) {
            printf("InitRNG (CTR_DRBG init bench) failed %d\n", ret);
            goto exit_rng_ctr_init;
        }
    #ifdef HAVE_INTEL_RDRAND
        /* As in bench_rng_ctr(): with RDRAND no DRBG is instantiated. */
        if (myrng.drbgctr == NULL) {
            printf("RNG CTR-DRBG Init/Free skipped: RDRAND serves the "
                   "WC_RNG\n");
            wc_FreeRng(&myrng);
            return;
        }
    #endif
        wc_FreeRng(&myrng);
        count++;
        RECORD_MULTI_VALUE_STATS();
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );
exit_rng_ctr_init:
    bench_stats_ops_finish("RNG", WC_DRBG_CTR_KEY_SZ * 8, "CTR-DRBG Init/Free",
                           count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
}
#endif /* WOLFSSL_DRBG_CTR && !HAVE_SELFTEST */
#endif /* !WC_NO_RNG */

/* ============================================================================
 * Benchmark init helpers -- use id[] when WC_TEST_*_ID is defined and
 * useDeviceID is true, else plain init.
 * ========================================================================= */

/* --- AES CBC --- */
#if !defined(NO_AES) && defined(HAVE_AES_CBC)
#if defined(WOLF_PRIVATE_KEY_ID) && defined(WC_TEST_AES_CBC_ID)
static unsigned char benchAesCbcId[] = WC_TEST_AES_CBC_ID;
static int benchAesCbcIdLen = (int)sizeof(benchAesCbcId);
#endif

static WC_MAYBE_UNUSED int bench_AesCbcInit(Aes* aes, void* heap,
                                             int declaredDevId)
{
#if defined(WOLF_PRIVATE_KEY_ID) && defined(WC_TEST_AES_CBC_ID)
    return wc_AesInit_Id(aes, benchAesCbcId, benchAesCbcIdLen, heap,
                         declaredDevId);
#else
    return wc_AesInit(aes, heap, declaredDevId);
#endif
}
#endif /* !NO_AES && HAVE_AES_CBC */

/* --- AES GCM --- */
#if !defined(NO_AES) && defined(HAVE_AESGCM)
#if defined(WOLF_PRIVATE_KEY_ID) && defined(WC_TEST_AES_GCM_ID)
static unsigned char benchAesGcmId[] = WC_TEST_AES_GCM_ID;
static int benchAesGcmIdLen = (int)sizeof(benchAesGcmId);
#endif

static WC_MAYBE_UNUSED int bench_AesGcmInit(Aes* aes, void* heap,
                                             int declaredDevId)
{
#if defined(WOLF_PRIVATE_KEY_ID) && defined(WC_TEST_AES_GCM_ID)
    return wc_AesInit_Id(aes, benchAesGcmId, benchAesGcmIdLen, heap,
                         declaredDevId);
#else
    return wc_AesInit(aes, heap, declaredDevId);
#endif
}
#endif /* !NO_AES && HAVE_AESGCM */

/* --- RSA --- */
#if !defined(NO_RSA)
#if defined(WOLF_PRIVATE_KEY_ID) && defined(WC_TEST_RSA_PRIV_ID)
static unsigned char benchRsaPrivId[] = WC_TEST_RSA_PRIV_ID;
static int benchRsaPrivIdLen = (int)sizeof(benchRsaPrivId);
#endif

static WC_MAYBE_UNUSED int bench_RsaInit(RsaKey* key, void* heap,
                                          int declaredDevId)
{
#if defined(WOLF_PRIVATE_KEY_ID) && defined(WC_TEST_RSA_PRIV_ID)
    return wc_InitRsaKey_Id(key, benchRsaPrivId, benchRsaPrivIdLen, heap,
                            declaredDevId);
#else
    return wc_InitRsaKey_ex(key, heap, declaredDevId);
#endif
}
#endif /* !NO_RSA */

/* --- CMAC --- */
#ifdef WOLFSSL_CMAC
#if defined(WOLF_PRIVATE_KEY_ID) && defined(WC_TEST_CMAC_ID)
static unsigned char benchCmacId[] = WC_TEST_CMAC_ID;
static int benchCmacIdLen = (int)sizeof(benchCmacId);
#endif

static WC_MAYBE_UNUSED int bench_CmacInit(Cmac* cmac, const byte* key,
                                           word32 keySz, int type,
                                           void* unused, void* heap,
                                           int declaredDevId)
{
#if defined(WOLF_PRIVATE_KEY_ID) && defined(WC_TEST_CMAC_ID)
    return wc_InitCmac_Id(cmac, key, keySz, type, unused,
                          benchCmacId, benchCmacIdLen, heap, declaredDevId);
#elif !defined(HAVE_FIPS)
    return wc_InitCmac_ex(cmac, key, keySz, type, unused, heap, declaredDevId);
#else
    (void)heap;
    (void)declaredDevId;
    return wc_InitCmac(cmac, key, keySz, type, unused);
#endif
}
#endif /* WOLFSSL_CMAC */

/* --- AES ECB --- */
#if defined(HAVE_AES_ECB) || \
    (defined(HAVE_FIPS) && defined(WOLFSSL_AES_DIRECT))
#if defined(WOLF_PRIVATE_KEY_ID) && defined(WC_TEST_AES_ECB_ID)
static unsigned char benchAesEcbId[] = WC_TEST_AES_ECB_ID;
static int benchAesEcbIdLen = (int)sizeof(benchAesEcbId);
#endif

static WC_MAYBE_UNUSED int bench_AesEcbInit(Aes* aes, void* heap,
                                             int declaredDevId)
{
#if defined(WOLF_PRIVATE_KEY_ID) && defined(WC_TEST_AES_ECB_ID)
    return wc_AesInit_Id(aes, benchAesEcbId, benchAesEcbIdLen, heap,
                         declaredDevId);
#else
    return wc_AesInit(aes, heap, declaredDevId);
#endif
}
#endif /* HAVE_AES_ECB || (HAVE_FIPS && WOLFSSL_AES_DIRECT) */

/* --- ECC --- */
#ifdef HAVE_ECC
#if defined(WOLF_PRIVATE_KEY_ID) && defined(WC_TEST_ECC_PAIR_P256_ID)
static unsigned char benchEccPairP256Id[] = WC_TEST_ECC_PAIR_P256_ID;
static int benchEccPairP256IdLen = (int)sizeof(benchEccPairP256Id);
#endif
#if defined(WOLF_PRIVATE_KEY_ID) && defined(WC_TEST_ECC_PAIR_P521_ID)
static unsigned char benchEccPairP521Id[] = WC_TEST_ECC_PAIR_P521_ID;
static int benchEccPairP521IdLen = (int)sizeof(benchEccPairP521Id);
#endif

static WC_MAYBE_UNUSED int bench_EccInit_Pair(ecc_key* key, int keySize,
                                               void* heap, int declaredDevId)
{
#if defined(WOLF_PRIVATE_KEY_ID) && defined(WC_TEST_ECC_PAIR_P256_ID)
    if (keySize == 32) {
        return wc_ecc_init_id(key, benchEccPairP256Id,
                               benchEccPairP256IdLen, heap, declaredDevId);
    }
#endif
#if defined(WOLF_PRIVATE_KEY_ID) && defined(WC_TEST_ECC_PAIR_P521_ID)
    if (keySize == 66) {
        return wc_ecc_init_id(key, benchEccPairP521Id,
                               benchEccPairP521IdLen, heap, declaredDevId);
    }
#endif
    (void)keySize;
    return wc_ecc_init_ex(key, heap, declaredDevId);
}
#endif /* HAVE_ECC */


#ifndef NO_AES

#if defined(HAVE_AES_CBC) || defined(HAVE_AESGCM) || defined(HAVE_AES_ECB) || \
    (defined(HAVE_FIPS) && defined(WOLFSSL_AES_DIRECT))
#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
static void bench_free_aes_array(Aes** aes)
{
    int i;

    for (i = 0; i < BENCH_MAX_PENDING; i++) {
        WC_FREE_AES(aes[i], HEAP_HINT);
        aes[i] = NULL;
    }
}

static int bench_alloc_aes_array(Aes** aes)
{
    int i;

    for (i = 0; i < BENCH_MAX_PENDING; i++) {
        aes[i] = WC_ALLOC_AES(HEAP_HINT);
        if (aes[i] == NULL) {
            bench_free_aes_array(aes);
            return MEMORY_E;
        }
        XMEMSET(aes[i], 0, sizeof(Aes));
    }
    return 0;
}

#define BENCH_DECLARE_AES_ARRAY(aes) Aes* aes[BENCH_MAX_PENDING] = { NULL }
#define BENCH_ALLOC_AES_ARRAY(aes) bench_alloc_aes_array(aes)
#define BENCH_AES_ARRAY_OK(aes) ((aes)[0] != NULL)
#define BENCH_FREE_AES_ARRAY(aes) bench_free_aes_array(aes)
#else
#define BENCH_DECLARE_AES_ARRAY(aes) Aes aes[BENCH_MAX_PENDING][1]
#define BENCH_ALLOC_AES_ARRAY(aes) (XMEMSET((aes), 0, sizeof(aes)), 0)
#define BENCH_AES_ARRAY_OK(aes) 1
#define BENCH_FREE_AES_ARRAY(aes) WC_DO_NOTHING
#endif
#endif

#ifdef HAVE_AES_CBC
static void bench_aescbc_internal(int useDeviceID,
                                  const byte* key, word32 keySz,
                                  const byte* iv, const char* encLabel,
                                  const char* decLabel)
{
    const byte* in = bench_cipher;
    byte* out = bench_plain;
    int    ret = 0, i, count = 0, times, pending = 0;
    BENCH_DECLARE_AES_ARRAY(enc);
    double start;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    ret = BENCH_ALLOC_AES_ARRAY(enc);
    if (ret != 0)
        goto exit;

    /* init keys */
    for (i = 0; i < BENCH_MAX_PENDING; i++) {
        ret = bench_AesCbcInit(enc[i], HEAP_HINT,
                              useDeviceID ? devId : INVALID_DEVID);
        if (ret != 0) {
            printf("AesInit failed at L%d, ret = %d\n", __LINE__, ret);
            goto exit;
        }

        ret = wc_AesSetKey(enc[i], key, keySz, iv, AES_ENCRYPTION);
        if (ret != 0) {
            printf("AesSetKey failed, ret = %d\n", ret);
            goto exit;
        }
    }

    if (cipher_same_buffer) {
        in = bench_plain;
    }

    bench_stats_start(&count, &start);
    do {
        for (times = 0; times < numBlocks || pending > 0; ) {
            bench_async_poll(&pending);

            /* while free pending slots in queue, submit ops */
            for (i = 0; i < BENCH_MAX_PENDING; i++) {
                if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(enc[i]), 0,
                                      &times, numBlocks, &pending)) {
                    ret = wc_AesCbcEncrypt(enc[i], out, in, bench_size);

                    if (!bench_async_handle(&ret, BENCH_ASYNC_GET_DEV(enc[i]),
                                            0, &times, &pending)) {
                        goto exit_aes_enc;
                    }
                }
            } /* for i */
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );

exit_aes_enc:
    bench_stats_sym_finish(encLabel, useDeviceID, count,
                           bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    if (ret < 0) {
        goto exit;
    }

#ifdef HAVE_AES_DECRYPT

    if (BENCH_AES_ARRAY_OK(enc)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_AesFree(enc[i]);
        }
        BENCH_FREE_AES_ARRAY(enc);
    }

    bench_stats_prepare();
    ret = BENCH_ALLOC_AES_ARRAY(enc);
    if (ret != 0)
        goto exit;

    /* init keys */
    for (i = 0; i < BENCH_MAX_PENDING; i++) {
        ret = bench_AesCbcInit(enc[i], HEAP_HINT,
                              useDeviceID ? devId : INVALID_DEVID);
        if (ret != 0) {
            printf("AesInit failed at L%d, ret = %d\n", __LINE__, ret);
            goto exit;
        }

        ret = wc_AesSetKey(enc[i], key, keySz, iv, AES_DECRYPTION);
        if (ret != 0) {
            printf("AesSetKey failed, ret = %d\n", ret);
            goto exit;
        }
    }

    RESET_MULTI_VALUE_STATS_VARS();

    bench_stats_start(&count, &start);
    do {
        for (times = 0; times < numBlocks || pending > 0; ) {
            bench_async_poll(&pending);

            /* while free pending slots in queue, submit ops */
            for (i = 0; i < BENCH_MAX_PENDING; i++) {
                if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(enc[i]), 0,
                                      &times, numBlocks, &pending)) {
                    ret = wc_AesCbcDecrypt(enc[i], out, in, bench_size);

                    if (!bench_async_handle(&ret, BENCH_ASYNC_GET_DEV(enc[i]),
                                            0, &times, &pending)) {
                        goto exit_aes_dec;
                    }
                }
            } /* for i */
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );

exit_aes_dec:
    bench_stats_sym_finish(decLabel, useDeviceID, count, bench_size,
                           start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

#endif /* HAVE_AES_DECRYPT */

    (void)decLabel;
exit:

    if (BENCH_AES_ARRAY_OK(enc)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_AesFree(enc[i]);
        }
        BENCH_FREE_AES_ARRAY(enc);
    }
}

void bench_aescbc(int useDeviceID)
{
#ifdef WOLFSSL_AES_128
#ifdef HAVE_RENESAS_SYNC
    bench_aescbc_internal(useDeviceID, bench_key1, 16, bench_iv,
                 "AES-128-CBC-enc", "AES-128-CBC-dec");
#else
    bench_aescbc_internal(useDeviceID, bench_key, 16, bench_iv,
                 "AES-128-CBC-enc", "AES-128-CBC-dec");
#endif
#endif
#ifdef WOLFSSL_AES_192
    bench_aescbc_internal(useDeviceID, bench_key, 24, bench_iv,
                 "AES-192-CBC-enc", "AES-192-CBC-dec");
#endif
#ifdef WOLFSSL_AES_256
#ifdef HAVE_RENESAS_SYNC
    bench_aescbc_internal(useDeviceID, bench_key2, 32, bench_iv,
                 "AES-256-CBC-enc", "AES-256-CBC-dec");
#else
    bench_aescbc_internal(useDeviceID, bench_key, 32, bench_iv,
                 "AES-256-CBC-enc", "AES-256-CBC-dec");
#endif
#endif
}

#endif /* HAVE_AES_CBC */

#ifdef HAVE_AESGCM
static void bench_aesgcm_internal(int useDeviceID,
                                  const byte* key, word32 keySz,
                                  const byte* iv,  word32 ivSz,
                                  const char* encLabel, const char* decLabel)
{
    int    ret = 0, i, count = 0, times, pending = 0;
    BENCH_DECLARE_AES_ARRAY(enc);
#ifdef HAVE_AES_DECRYPT
    BENCH_DECLARE_AES_ARRAY(dec);
#endif
    const byte* in = bench_plain;
    byte* out = bench_cipher;
    double start;
    DECLARE_MULTI_VALUE_STATS_VARS()
    WC_DECLARE_VAR(bench_additional, byte, AES_AUTH_ADD_SZ, HEAP_HINT);
    WC_DECLARE_VAR(bench_tag, byte, AES_AUTH_TAG_SZ, HEAP_HINT);

    bench_stats_prepare();

    WC_ALLOC_VAR(bench_additional, byte, AES_AUTH_ADD_SZ, HEAP_HINT);
    WC_ALLOC_VAR(bench_tag, byte, AES_AUTH_TAG_SZ, HEAP_HINT);
    ret = BENCH_ALLOC_AES_ARRAY(enc);
    if (ret != 0)
        goto exit;

    XMEMSET(bench_additional, 0, AES_AUTH_ADD_SZ);
    XMEMSET(bench_tag, 0, AES_AUTH_TAG_SZ);

    /* init keys */
    for (i = 0; i < BENCH_MAX_PENDING; i++) {
        ret = bench_AesGcmInit(enc[i], HEAP_HINT,
                              useDeviceID ? devId : INVALID_DEVID);
        if (ret != 0) {
            printf("AesInit failed at L%d, ret = %d\n", __LINE__, ret);
            goto exit;
        }

        if (!aead_set_key) {
            ret = wc_AesGcmSetKey(enc[i], key, keySz);
            if (ret != 0) {
                printf("AesGcmSetKey failed, ret = %d\n", ret);
                goto exit;
            }
        }
    }

    if (cipher_same_buffer) {
        out = bench_plain;
    }

    /* GCM uses same routine in backend for both encrypt and decrypt */
    bench_stats_start(&count, &start);
    do {
        for (times = 0; times < numBlocks || pending > 0; ) {
            bench_async_poll(&pending);

            /* while free pending slots in queue, submit ops */
            for (i = 0; i < BENCH_MAX_PENDING; i++) {
                if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(enc[i]), 0,
                                      &times, numBlocks, &pending)) {
                    if (aead_set_key) {
                        ret = wc_AesGcmSetKey(enc[i], key, keySz);
                        if (!bench_async_handle(&ret,
                                                BENCH_ASYNC_GET_DEV(enc[i]), 0,
                                                &times, &pending)) {
                            goto exit_aes_gcm;
                        }
                    }
                    ret = wc_AesGcmEncrypt(enc[i], out, in, bench_size,
                        iv, ivSz, bench_tag, AES_AUTH_TAG_SZ,
                        bench_additional, aesAuthAddSz);
                    if (!bench_async_handle(&ret, BENCH_ASYNC_GET_DEV(enc[i]),
                                            0, &times, &pending)) {
                        goto exit_aes_gcm;
                    }
                }
            } /* for i */
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );

exit_aes_gcm:
    bench_stats_sym_finish(encLabel, useDeviceID, count, bench_size,
                           start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

#ifdef HAVE_AES_DECRYPT

    if (cipher_same_buffer) {
        ret = wc_AesGcmSetKey(enc[0], key, keySz);
        if (ret != 0) {
            goto exit_aes_gcm;
        }
        ret = wc_AesGcmEncrypt(enc[0], bench_cipher, bench_plain, bench_size,
            iv, ivSz, bench_tag, AES_AUTH_TAG_SZ,
            bench_additional, aesAuthAddSz);
        if (ret != 0) {
            goto exit_aes_gcm;
        }
    }

    RESET_MULTI_VALUE_STATS_VARS();

    bench_stats_prepare();
    ret = BENCH_ALLOC_AES_ARRAY(dec);
    if (ret != 0)
        goto exit;

    /* init keys */
    for (i = 0; i < BENCH_MAX_PENDING; i++) {
        ret = bench_AesGcmInit(dec[i], HEAP_HINT,
                              useDeviceID ? devId : INVALID_DEVID);
        if (ret != 0) {
            printf("AesInit failed at L%d, ret = %d\n", __LINE__, ret);
            goto exit;
        }

        if (!aead_set_key) {
            ret = wc_AesGcmSetKey(dec[i], key, keySz);
            if (ret != 0) {
                printf("AesGcmSetKey failed, ret = %d\n", ret);
                goto exit;
            }
        }
    }

    bench_stats_start(&count, &start);
    do {
        for (times = 0; times < numBlocks || pending > 0; ) {
            bench_async_poll(&pending);

            /* while free pending slots in queue, submit ops */
            for (i = 0; i < BENCH_MAX_PENDING; i++) {
                if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(dec[i]), 0,
                                      &times, numBlocks, &pending)) {
                    if (aead_set_key) {
                        ret = wc_AesGcmSetKey(dec[i], key, keySz);
                        if (!bench_async_handle(&ret,
                                                BENCH_ASYNC_GET_DEV(dec[i]), 0,
                                                &times, &pending)) {
                            goto exit_aes_gcm_dec;
                        }
                    }
                    ret = wc_AesGcmDecrypt(dec[i], bench_plain,
                        bench_cipher, bench_size,
                        iv, ivSz, bench_tag, AES_AUTH_TAG_SZ,
                        bench_additional, aesAuthAddSz);
                    if (!bench_async_handle(&ret, BENCH_ASYNC_GET_DEV(dec[i]),
                                            0, &times, &pending)) {
                        goto exit_aes_gcm_dec;
                    }
                }
            } /* for i */
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );

exit_aes_gcm_dec:
    bench_stats_sym_finish(decLabel, useDeviceID, count, bench_size,
                           start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
#endif /* HAVE_AES_DECRYPT */

    (void)decLabel;

exit:

    if (ret < 0) {
        printf("bench_aesgcm failed: %d\n", ret);
    }
#ifdef HAVE_AES_DECRYPT
    if (BENCH_AES_ARRAY_OK(dec)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_AesFree(dec[i]);
        }
        BENCH_FREE_AES_ARRAY(dec);
    }
#endif
    if (BENCH_AES_ARRAY_OK(enc)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_AesFree(enc[i]);
        }
        BENCH_FREE_AES_ARRAY(enc);
    }

    WC_FREE_VAR(bench_additional, HEAP_HINT);
    WC_FREE_VAR(bench_tag, HEAP_HINT);
}

#ifdef WOLFSSL_AESGCM_STREAM
static void bench_aesgcm_stream_internal(int useDeviceID,
    const byte* key, word32 keySz, const byte* iv,  word32 ivSz,
    const char* encLabel, const char* decLabel)
{
    int    ret = 0, i, count = 0, times, pending = 0;
    BENCH_DECLARE_AES_ARRAY(enc);
#ifdef HAVE_AES_DECRYPT
    BENCH_DECLARE_AES_ARRAY(dec);
#endif
    double start;
    DECLARE_MULTI_VALUE_STATS_VARS()

    WC_DECLARE_VAR(bench_additional, byte, AES_AUTH_ADD_SZ, HEAP_HINT);
    WC_DECLARE_VAR(bench_tag, byte, AES_AUTH_TAG_SZ, HEAP_HINT);

    bench_stats_prepare();

    WC_ALLOC_VAR(bench_additional, byte, AES_AUTH_ADD_SZ, HEAP_HINT);
    WC_ALLOC_VAR(bench_tag, byte, AES_AUTH_TAG_SZ, HEAP_HINT);

    ret = BENCH_ALLOC_AES_ARRAY(enc);
    if (ret != 0)
        goto exit;
#ifdef HAVE_AES_DECRYPT
    ret = BENCH_ALLOC_AES_ARRAY(dec);
    if (ret != 0)
        goto exit;
#endif

    XMEMSET(bench_additional, 0, AES_AUTH_ADD_SZ);
    XMEMSET(bench_tag, 0, AES_AUTH_TAG_SZ);

    /* init keys */
    for (i = 0; i < BENCH_MAX_PENDING; i++) {
        if ((ret = wc_AesInit(enc[i], HEAP_HINT,
                        useDeviceID ? devId: INVALID_DEVID)) != 0) {
            printf("AesInit failed at L%d, ret = %d\n", __LINE__, ret);
            goto exit;
        }

        ret = wc_AesGcmSetKey(enc[i], key, keySz);
        if (ret != 0) {
            printf("AesGcmSetKey failed, ret = %d\n", ret);
            goto exit;
        }
    }

    /* GCM uses same routine in backend for both encrypt and decrypt */
    bench_stats_start(&count, &start);
    do {
        for (times = 0; times < numBlocks || pending > 0; ) {
            bench_async_poll(&pending);

            /* while free pending slots in queue, submit ops */
            for (i = 0; i < BENCH_MAX_PENDING; i++) {
                if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(enc[i]), 0,
                                      &times, numBlocks, &pending)) {
                    ret = wc_AesGcmEncryptInit(enc[i], NULL, 0, iv, ivSz);
                    if (ret == 0) {
                        ret = wc_AesGcmEncryptUpdate(enc[i], bench_cipher,
                            bench_plain, bench_size, bench_additional,
                            aesAuthAddSz);
                    }
                    if (ret == 0) {
                        ret = wc_AesGcmEncryptFinal(enc[i], bench_tag,
                            AES_AUTH_TAG_SZ);
                    }
                    if (!bench_async_handle(&ret, BENCH_ASYNC_GET_DEV(enc[i]),
                                            0, &times, &pending)) {
                        goto exit_aes_gcm;
                    }
                }
            } /* for i */
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );

exit_aes_gcm:
    bench_stats_sym_finish(encLabel, useDeviceID, count, bench_size,
                           start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

#ifdef HAVE_AES_DECRYPT
    /* init keys */
    for (i = 0; i < BENCH_MAX_PENDING; i++) {
        if ((ret = wc_AesInit(dec[i], HEAP_HINT,
                        useDeviceID ? devId: INVALID_DEVID)) != 0) {
            printf("AesInit failed at L%d, ret = %d\n", __LINE__, ret);
            goto exit;
        }

        ret = wc_AesGcmSetKey(dec[i], key, keySz);
        if (ret != 0) {
            printf("AesGcmSetKey failed, ret = %d\n", ret);
            goto exit;
        }
    }

    RESET_MULTI_VALUE_STATS_VARS();

    bench_stats_start(&count, &start);
    do {
        for (times = 0; times < numBlocks || pending > 0; ) {
            bench_async_poll(&pending);

            /* while free pending slots in queue, submit ops */
            for (i = 0; i < BENCH_MAX_PENDING; i++) {
                if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(dec[i]), 0,
                                      &times, numBlocks, &pending)) {
                    ret = wc_AesGcmDecryptInit(enc[i], NULL, 0, iv, ivSz);
                    if (ret == 0) {
                        ret = wc_AesGcmDecryptUpdate(enc[i], bench_plain,
                            bench_cipher, bench_size, bench_additional,
                            aesAuthAddSz);
                    }
                    if (ret == 0) {
                        ret = wc_AesGcmDecryptFinal(enc[i], bench_tag,
                            AES_AUTH_TAG_SZ);
                    }
                    if (!bench_async_handle(&ret, BENCH_ASYNC_GET_DEV(dec[i]),
                                            0, &times, &pending)) {
                        goto exit_aes_gcm_dec;
                    }
                }
            } /* for i */
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );

exit_aes_gcm_dec:
    bench_stats_sym_finish(decLabel, useDeviceID, count, bench_size,
                           start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
#endif /* HAVE_AES_DECRYPT */

    (void)decLabel;

exit:

    if (ret < 0) {
        printf("bench_aesgcm failed: %d\n", ret);
    }
#ifdef HAVE_AES_DECRYPT
    if (BENCH_AES_ARRAY_OK(dec)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_AesFree(dec[i]);
        }
        BENCH_FREE_AES_ARRAY(dec);
    }
#endif
    if (BENCH_AES_ARRAY_OK(enc)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_AesFree(enc[i]);
        }
        BENCH_FREE_AES_ARRAY(enc);
    }

    WC_FREE_VAR(bench_additional, HEAP_HINT);
    WC_FREE_VAR(bench_tag, HEAP_HINT);
}
#endif

void bench_aesgcm(int useDeviceID)
{
#define AES_GCM_STRING(n, dir)  AES_AAD_STRING("AES-" #n "-GCM-" #dir)
#if defined(WOLFSSL_AES_128) && !defined(WOLFSSL_AFALG_XILINX_AES) \
        && !defined(WOLFSSL_XILINX_CRYPT)                          \
        ||  defined(WOLFSSL_XILINX_CRYPT_VERSAL)
#ifdef HAVE_RENESAS_SYNC
    bench_aesgcm_internal(useDeviceID, bench_key1, 16, bench_iv, 12,
                          AES_GCM_STRING(128, enc), AES_GCM_STRING(128, dec));
#else
    bench_aesgcm_internal(useDeviceID, bench_key, 16, bench_iv, 12,
                          AES_GCM_STRING(128, enc), AES_GCM_STRING(128, dec));
#endif
#endif
#if defined(WOLFSSL_AES_192) && !defined(WOLFSSL_AFALG_XILINX_AES) \
        && !defined(WOLFSSL_XILINX_CRYPT)
    bench_aesgcm_internal(useDeviceID, bench_key, 24, bench_iv, 12,
                          AES_GCM_STRING(192, enc), AES_GCM_STRING(192, dec));
#endif
#ifdef WOLFSSL_AES_256
#ifdef HAVE_RENESAS_SYNC
    bench_aesgcm_internal(useDeviceID, bench_key2, 32, bench_iv, 12,
                          AES_GCM_STRING(256, enc), AES_GCM_STRING(256, dec));
#else
    bench_aesgcm_internal(useDeviceID, bench_key, 32, bench_iv, 12,
                          AES_GCM_STRING(256, enc), AES_GCM_STRING(256, dec));
#endif
#endif
#ifdef WC_BENCH_AES_IV_SWEEP
    /* Extra rows using a 16-byte IV alongside the 12-byte default above. */
#ifdef WOLFSSL_AES_128
    bench_aesgcm_internal(useDeviceID, bench_key, 16, bench_iv, 16,
        AES_AAD_STRING("AES-128-GCM-iv16-enc"),
        AES_AAD_STRING("AES-128-GCM-iv16-dec"));
#endif
#ifdef WOLFSSL_AES_256
    bench_aesgcm_internal(useDeviceID, bench_key, 32, bench_iv, 16,
        AES_AAD_STRING("AES-256-GCM-iv16-enc"),
        AES_AAD_STRING("AES-256-GCM-iv16-dec"));
#endif
#endif /* WC_BENCH_AES_IV_SWEEP */
#ifdef WOLFSSL_AESGCM_STREAM
#undef AES_GCM_STRING
#define AES_GCM_STRING(n, dir)  AES_AAD_STRING("AES-" #n "-GCM-STREAM-" #dir)
#if defined(WOLFSSL_AES_128) && !defined(WOLFSSL_AFALG_XILINX_AES) \
        && !defined(WOLFSSL_XILINX_CRYPT)                          \
        ||  defined(WOLFSSL_XILINX_CRYPT_VERSAL)
    bench_aesgcm_stream_internal(useDeviceID, bench_key, 16, bench_iv, 12,
        AES_GCM_STRING(128, enc), AES_GCM_STRING(128, dec));
#endif
#if defined(WOLFSSL_AES_192) && !defined(WOLFSSL_AFALG_XILINX_AES) \
        && !defined(WOLFSSL_XILINX_CRYPT)
    bench_aesgcm_stream_internal(useDeviceID, bench_key, 24, bench_iv, 12,
        AES_GCM_STRING(192, enc), AES_GCM_STRING(192, dec));
#endif
#ifdef WOLFSSL_AES_256
    bench_aesgcm_stream_internal(useDeviceID, bench_key, 32, bench_iv, 12,
        AES_GCM_STRING(256, enc), AES_GCM_STRING(256, dec));
#endif
#endif /* WOLFSSL_AESGCM_STREAM */
#undef AES_GCM_STRING
}

/* GMAC */
static void bench_gmac_internal(int useDeviceID, word32 ivSz,
    const char* gmacStr)
{
    int ret = 0, times, count = 0;
    Gmac gmac;
    double start;
    byte tag[AES_AUTH_TAG_SZ];
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

/* Implementations of /Dev/Crypto will error out if the size of Auth in is */
/* greater than the system's page size */
#if defined(WOLFSSL_DEVCRYPTO) && defined(WOLFSSL_AUTHSZ_BENCH)
    bench_size = WOLFSSL_AUTHSZ_BENCH;
#elif defined(WOLFSSL_DEVCRYPTO)
    bench_size = sysconf(_SC_PAGESIZE);
#endif

    /* init keys */
    XMEMSET(bench_plain, 0, bench_size);
    XMEMSET(tag, 0, sizeof(tag));
    XMEMSET(&gmac, 0, sizeof(Gmac)); /* clear context */
    (void)wc_AesInit((Aes*)&gmac, HEAP_HINT,
                useDeviceID ? devId: INVALID_DEVID);
#ifdef HAVE_RENESAS_SYNC
    wc_GmacSetKey(&gmac, bench_key1, 16);
#else
    wc_GmacSetKey(&gmac, bench_key, 16);
#endif
    bench_stats_start(&count, &start);
    do {
        for (times = 0; times < numBlocks; times++) {
            ret = wc_GmacUpdate(&gmac, bench_iv, ivSz, bench_plain, bench_size,
                tag, sizeof(tag));

        } /* for times */
        count += times;
        RECORD_MULTI_VALUE_STATS();
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );

    wc_AesFree((Aes*)&gmac);

    bench_stats_sym_finish(gmacStr, useDeviceID, count, bench_size, start,
                           ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
#if defined(WOLFSSL_DEVCRYPTO)
    if (ret != 0 && (bench_size > sysconf(_SC_PAGESIZE))) {
        printf("authIn Buffer Size[%d] greater than System Page Size[%ld]\n",
                        bench_size, sysconf(_SC_PAGESIZE));
    }
    bench_size = BENCH_SIZE;
#endif
}

void bench_gmac(int useDeviceID)
{
    /* determine GCM GHASH method */
#if defined(WOLFSSL_ARMASM)
    const char* gmacStr = "GMAC ARM ASM";
#elif defined(GCM_SMALL)
    const char* gmacStr = "GMAC Small";
#elif defined(GCM_TABLE)
    const char* gmacStr = "GMAC Table";
#elif defined(GCM_TABLE_4BIT)
    const char* gmacStr = "GMAC Table 4-bit";
#elif defined(GCM_WORD32)
    const char* gmacStr = "GMAC Word32";
#elif defined(GCM_INT_MUL)
    const char* gmacStr = "GMAC IntMul";
#else
    const char* gmacStr = "GMAC Default";
#endif

    bench_gmac_internal(useDeviceID, 12, gmacStr);

#ifdef WC_BENCH_AES_IV_SWEEP
    /* Extra row using a 16-byte IV alongside the 12-byte default above. The
     * stats list keeps the label by pointer, so it must outlive this call. */
    {
        static char gmacIvStr[40];
        (void)XSNPRINTF(gmacIvStr, sizeof(gmacIvStr), "%s-iv16", gmacStr);
        bench_gmac_internal(useDeviceID, 16, gmacIvStr);
    }
#endif /* WC_BENCH_AES_IV_SWEEP */
}

#endif /* HAVE_AESGCM */


#if defined(HAVE_AES_ECB) || (defined(HAVE_FIPS) && defined(WOLFSSL_AES_DIRECT))
static void bench_aesecb_internal(int useDeviceID,
                                  const byte* key, word32 keySz,
                                  const char* encLabel, const char* decLabel)
{
    int    ret = 0, i, count = 0, times, pending = 0;
    BENCH_DECLARE_AES_ARRAY(enc);
    double start;
    DECLARE_MULTI_VALUE_STATS_VARS()
#ifdef HAVE_FIPS
    const word32 benchSz = WC_AES_BLOCK_SIZE;
#else
    const word32 benchSz = bench_size;
#endif

    bench_stats_prepare();

    ret = BENCH_ALLOC_AES_ARRAY(enc);
    if (ret != 0)
        goto exit;

    /* init keys */
    for (i = 0; i < BENCH_MAX_PENDING; i++) {
        if ((ret = bench_AesEcbInit(enc[i], HEAP_HINT,
                                useDeviceID ? devId: INVALID_DEVID)) != 0) {
            printf("AesInit failed at L%d, ret = %d\n", __LINE__, ret);
            goto exit;
        }

        ret = wc_AesSetKey(enc[i], key, keySz, bench_iv, AES_ENCRYPTION);
        if (ret != 0) {
            printf("AesSetKey failed, ret = %d\n", ret);
            goto exit;
        }
    }

    bench_stats_start(&count, &start);
    do {
        int outer_loop_limit = (int)((bench_size / benchSz) * 10) + 1;
        for (times = 0;
             times < outer_loop_limit /* numBlocks */ || pending > 0;
            ) {
            bench_async_poll(&pending);

            /* while free pending slots in queue, submit ops */
            for (i = 0; i < BENCH_MAX_PENDING; i++) {
                if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(enc[i]), 0,
                                      &times, outer_loop_limit, &pending)) {
                #ifdef HAVE_FIPS
                    #if defined(WOLFSSL_KERNEL_MODE) || FIPS_VERSION_GE(6, 0)
                    ret = wc_AesEncryptDirect(enc[i], bench_cipher, bench_plain);
                    if (ret != 0)
                        goto exit_aes_enc;
                    #else
                    wc_AesEncryptDirect(enc[i], bench_cipher, bench_plain);
                    #endif
                #else
                    wc_AesEcbEncrypt(enc[i], bench_cipher, bench_plain,
                        benchSz);
                #endif
                    ret = 0;
                    if (!bench_async_handle(&ret, BENCH_ASYNC_GET_DEV(enc[i]),
                                            0, &times, &pending)) {
                        goto exit_aes_enc;
                    }
                }
            } /* for i */
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );

exit_aes_enc:
    bench_stats_sym_finish(encLabel, useDeviceID, count, benchSz,
                           start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

#ifdef HAVE_AES_DECRYPT
    /* init keys */
    for (i = 0; i < BENCH_MAX_PENDING; i++) {
        ret = wc_AesSetKey(enc[i], key, keySz, bench_iv, AES_DECRYPTION);
        if (ret != 0) {
            printf("AesSetKey failed, ret = %d\n", ret);
            goto exit;
        }
    }

    RESET_MULTI_VALUE_STATS_VARS();

    bench_stats_start(&count, &start);
    do {
        int outer_loop_limit = (int)(10 * (bench_size / benchSz)) + 1;
        for (times = 0; times < outer_loop_limit || pending > 0; ) {
            bench_async_poll(&pending);

            /* while free pending slots in queue, submit ops */
            for (i = 0; i < BENCH_MAX_PENDING; i++) {
                if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(enc[i]), 0,
                                      &times, outer_loop_limit, &pending)) {
                #ifdef HAVE_FIPS
                    #if defined(WOLFSSL_KERNEL_MODE) || FIPS_VERSION_GE(6, 0)
                    ret = wc_AesDecryptDirect(enc[i], bench_plain, bench_cipher);
                    if (ret != 0)
                        goto exit_aes_dec;
                    #else
                    wc_AesDecryptDirect(enc[i], bench_plain, bench_cipher);
                    #endif
                #else
                    wc_AesEcbDecrypt(enc[i], bench_plain, bench_cipher,
                        benchSz);
                #endif
                    ret = 0;
                    if (!bench_async_handle(&ret, BENCH_ASYNC_GET_DEV(enc[i]),
                                            0, &times, &pending)) {
                        goto exit_aes_dec;
                    }
                }
            } /* for i */
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );

exit_aes_dec:
    bench_stats_sym_finish(decLabel, useDeviceID, count, benchSz,
                           start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

#endif /* HAVE_AES_DECRYPT */

    (void)decLabel;

exit:

    if (BENCH_AES_ARRAY_OK(enc)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_AesFree(enc[i]);
        }
        BENCH_FREE_AES_ARRAY(enc);
    }
}

void bench_aesecb(int useDeviceID)
{
#ifdef WOLFSSL_AES_128
    bench_aesecb_internal(useDeviceID, bench_key, 16,
                 "AES-128-ECB-enc", "AES-128-ECB-dec");
#endif
#ifdef WOLFSSL_AES_192
    bench_aesecb_internal(useDeviceID, bench_key, 24,
                 "AES-192-ECB-enc", "AES-192-ECB-dec");
#endif
#ifdef WOLFSSL_AES_256
    bench_aesecb_internal(useDeviceID, bench_key, 32,
                 "AES-256-ECB-enc", "AES-256-ECB-dec");
#endif
}
#endif /* HAVE_AES_ECB || (HAVE_FIPS && WOLFSSL_AES_DIRECT) */

#ifdef WOLFSSL_AES_CFB
static void bench_aescfb_internal(int useDeviceID, const byte* key,
                                  word32 keySz, const byte* iv,
                                  const char* label_enc, const char* label_dec)
{
    Aes    enc;
    double start;
    int    i, ret, count;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    ret = wc_AesInit(&enc, HEAP_HINT, useDeviceID ? devId : INVALID_DEVID);
    if (ret != 0) {
        printf("AesInit failed at L%d, ret = %d\n", __LINE__, ret);
        return;
    }

    ret = wc_AesSetKey(&enc, key, keySz, iv, AES_ENCRYPTION);
    if (ret != 0) {
        printf("AesSetKey failed, ret = %d\n", ret);
        goto out;
    }

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            if((ret = wc_AesCfbEncrypt(&enc, bench_plain, bench_cipher,
                            bench_size)) != 0) {
                printf("wc_AesCfbEncrypt failed, ret = %d\n", ret);
                goto out;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );

    bench_stats_sym_finish(label_enc, useDeviceID, count, bench_size, start,
                           ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    ret = wc_AesSetKey(&enc, key, keySz, iv, AES_DECRYPTION);
    if (ret != 0) {
        printf("AesSetKey failed, ret = %d\n", ret);
        goto out;
    }

#ifdef HAVE_AES_DECRYPT
    RESET_MULTI_VALUE_STATS_VARS();

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            if((ret = wc_AesCfbDecrypt(&enc, bench_cipher, bench_plain,
                            bench_size)) != 0) {
                printf("wc_AesCfbDecrypt failed, ret = %d\n", ret);
                goto out;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );

    bench_stats_sym_finish(label_dec, useDeviceID, count, bench_size, start,
                           ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
#endif

     (void)label_dec;
out:

    wc_AesFree(&enc);
    return;
}

void bench_aescfb(int useDeviceID)
{
#ifdef WOLFSSL_AES_128
    bench_aescfb_internal(useDeviceID, bench_key, 16, bench_iv,
        "AES-128-CFB-enc", "AES-128-CFB-dec");
#endif
#ifdef WOLFSSL_AES_192
    bench_aescfb_internal(useDeviceID, bench_key, 24, bench_iv,
        "AES-192-CFB-enc", "AES-192-CFB-dec");
#endif
#ifdef WOLFSSL_AES_256
    bench_aescfb_internal(useDeviceID, bench_key, 32, bench_iv,
        "AES-256-CFB-enc", "AES-256-CFB-dec");
#endif
}
#endif /* WOLFSSL_AES_CFB */


#ifdef WOLFSSL_AES_OFB
static void bench_aesofb_internal(int useDeviceID, const byte* key,
                                  word32 keySz, const byte* iv,
                                  const char* label_enc, const char* label_dec)
{
    Aes    enc;
    double start;
    int    i, ret, count;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    ret = wc_AesInit(&enc, HEAP_HINT, useDeviceID ? devId : INVALID_DEVID);
    if (ret != 0) {
        printf("AesInit failed at L%d, ret = %d\n", __LINE__, ret);
        return;
    }

    ret = wc_AesSetKey(&enc, key, keySz, iv, AES_ENCRYPTION);
    if (ret != 0) {
        printf("AesSetKey failed, ret = %d\n", ret);
        goto out;
    }

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            if((ret = wc_AesOfbEncrypt(&enc, bench_plain, bench_cipher,
                            bench_size)) != 0) {
                printf("wc_AesOfbEncrypt failed, ret = %d\n", ret);
                goto out;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );

    bench_stats_sym_finish(label_enc, useDeviceID, count, bench_size, start,
                           ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    ret = wc_AesSetKey(&enc, key, keySz, iv, AES_DECRYPTION);
    if (ret != 0) {
        printf("AesSetKey failed, ret = %d\n", ret);
        goto out;
    }

#ifdef HAVE_AES_DECRYPT
    RESET_MULTI_VALUE_STATS_VARS();

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            if((ret = wc_AesOfbDecrypt(&enc, bench_cipher, bench_plain,
                            bench_size)) != 0) {
                printf("wc_AesOfbDecrypt failed, ret = %d\n", ret);
                goto out;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );

    bench_stats_sym_finish(label_dec, useDeviceID, count, bench_size, start,
                           ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
#endif

     (void)label_dec;
out:

    wc_AesFree(&enc);
    return;
}

void bench_aesofb(int useDeviceID)
{
#ifdef WOLFSSL_AES_128
    bench_aesofb_internal(useDeviceID, bench_key, 16, bench_iv,
        "AES-128-OFB-enc", "AES-128-OFB-dec");
#endif
#ifdef WOLFSSL_AES_192
    bench_aesofb_internal(useDeviceID, bench_key, 24, bench_iv,
        "AES-192-OFB-enc", "AES-192-OFB-dec");
#endif
#ifdef WOLFSSL_AES_256
    bench_aesofb_internal(useDeviceID, bench_key, 32, bench_iv,
        "AES-256-OFB-enc", "AES-256-OFB-dec");
#endif
}
#endif /* WOLFSSL_AES_OFB */


#ifdef WOLFSSL_AES_XTS
#if defined(WOLFSSL_AES_128) || defined(WOLFSSL_AES_256)
#ifdef WOLFSSL_AESXTS_STREAM
static void bench_aesxts_key(const byte* key, word32 keySz, const char* encLbl,
    const char* decLbl, const char* streamEncLbl, const char* streamDecLbl)
#else
static void bench_aesxts_key(const byte* key, word32 keySz, const char* encLbl,
    const char* decLbl)
#endif
{
    WC_DECLARE_VAR(aes, XtsAes, 1, HEAP_HINT);
    double start;
    int    i, count, ret;
#ifdef WOLFSSL_AESXTS_STREAM
    /* Chunk the one-shot buffer so the two numbers compare directly.  Must
     * be a block multiple: only the final Update() may be short. */
    #ifndef BENCH_XTS_CHUNK
        #ifdef BENCH_EMBEDDED
            #define BENCH_XTS_CHUNK 256
        #else
            #define BENCH_XTS_CHUNK (64*1024)
        #endif
    #endif
    struct XtsAesStreamData stream;
    word32 off;
    word32 chunk;
#endif
    DECLARE_MULTI_VALUE_STATS_VARS()

    static const unsigned char i1[] = {
        0x4f, 0xae, 0xf7, 0x11, 0x7c, 0xda, 0x59, 0xc6,
        0x6e, 0x4b, 0x92, 0x01, 0x3e, 0x76, 0x8a, 0xd5
    };

    bench_stats_prepare();

#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    aes = WC_ALLOC_XTS(HEAP_HINT);
    if (aes == NULL) {
        ret = MEMORY_E;
        goto exit;
    }
#endif


    ret = wc_AesXtsSetKey(aes, key, keySz, AES_ENCRYPTION,
            HEAP_HINT, devId);
    if (ret != 0) {
        printf("wc_AesXtsSetKey failed, ret = %d\n", ret);
        goto exit;
    }

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            if ((ret = wc_AesXtsEncrypt(aes, bench_cipher, bench_plain,
                            bench_size, i1, sizeof(i1))) != 0) {
                printf("wc_AesXtsEncrypt failed, ret = %d\n", ret);
                goto exit;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );

    bench_stats_sym_finish(encLbl, 0, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

#ifdef WOLFSSL_AESXTS_STREAM
    /* A bare size argument lowers bench_size and BENCH_EMBEDDED is 1 KiB, so
     * keep two chunks or this times one Update() and calls it streaming. */
    chunk = (word32)BENCH_XTS_CHUNK;
    if (chunk > (word32)bench_size / 2U) {
        chunk = ((word32)bench_size / 2U) & ~(word32)(WC_AES_BLOCK_SIZE - 1);
    }
    if (chunk < (word32)WC_AES_BLOCK_SIZE) {
        chunk = (word32)WC_AES_BLOCK_SIZE;
    }

    if ((word32)bench_size >= (word32)WC_AES_BLOCK_SIZE) {
        RESET_MULTI_VALUE_STATS_VARS();
        bench_stats_start(&count, &start);
        do {
            for (i = 0; i < numBlocks; i++) {
                if ((ret = wc_AesXtsEncryptInit(aes, i1, sizeof(i1),
                                &stream)) != 0) {
                    printf("wc_AesXtsEncryptInit failed, ret = %d\n", ret);
                    goto exit;
                }
                /* Stop a block short: Update()/Final() reject sz < 16. */
                for (off = 0;
                     off + chunk + (word32)WC_AES_BLOCK_SIZE <=
                         (word32)bench_size;
                     off += chunk) {
                    if ((ret = wc_AesXtsEncryptUpdate(aes, bench_cipher + off,
                                    bench_plain + off, chunk,
                                    &stream)) != 0) {
                        printf("wc_AesXtsEncryptUpdate failed, ret = %d\n",
                               ret);
                        goto exit;
                    }
                }
                if ((ret = wc_AesXtsEncryptFinal(aes, bench_cipher + off,
                                bench_plain + off,
                                (word32)bench_size - off, &stream)) != 0) {
                    printf("wc_AesXtsEncryptFinal failed, ret = %d\n", ret);
                    goto exit;
                }
                RECORD_MULTI_VALUE_STATS();
            }
            count += i;
        } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
               || runs < minimum_runs
#endif
               );

        bench_stats_sym_finish(streamEncLbl, 0, count, bench_size,
                               start, ret);
#ifdef MULTI_VALUE_STATISTICS
        bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
    }
#endif /* WOLFSSL_AESXTS_STREAM */
    wc_AesXtsFree(aes);

    /* decryption benchmark */
    ret = wc_AesXtsSetKey(aes, key, keySz, AES_DECRYPTION,
            HEAP_HINT, devId);
    if (ret != 0) {
        printf("wc_AesXtsSetKey failed, ret = %d\n", ret);
        goto exit;
    }

#ifdef HAVE_AES_DECRYPT
    RESET_MULTI_VALUE_STATS_VARS();

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            if ((ret = wc_AesXtsDecrypt(aes, bench_plain, bench_cipher,
                            bench_size, i1, sizeof(i1))) != 0) {
                printf("wc_AesXtsDecrypt failed, ret = %d\n", ret);
                goto exit;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );

    bench_stats_sym_finish(decLbl, 0, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

#ifdef WOLFSSL_AESXTS_STREAM
    if ((word32)bench_size >= (word32)WC_AES_BLOCK_SIZE) {
        RESET_MULTI_VALUE_STATS_VARS();
        bench_stats_start(&count, &start);
        do {
            for (i = 0; i < numBlocks; i++) {
                if ((ret = wc_AesXtsDecryptInit(aes, i1, sizeof(i1),
                                &stream)) != 0) {
                    printf("wc_AesXtsDecryptInit failed, ret = %d\n", ret);
                    goto exit;
                }
                /* Stop a block short: Update()/Final() reject sz < 16. */
                for (off = 0;
                     off + chunk + (word32)WC_AES_BLOCK_SIZE <=
                         (word32)bench_size;
                     off += chunk) {
                    if ((ret = wc_AesXtsDecryptUpdate(aes, bench_plain + off,
                                    bench_cipher + off, chunk,
                                    &stream)) != 0) {
                        printf("wc_AesXtsDecryptUpdate failed, ret = %d\n",
                               ret);
                        goto exit;
                    }
                }
                if ((ret = wc_AesXtsDecryptFinal(aes, bench_plain + off,
                                bench_cipher + off,
                                (word32)bench_size - off, &stream)) != 0) {
                    printf("wc_AesXtsDecryptFinal failed, ret = %d\n", ret);
                    goto exit;
                }
                RECORD_MULTI_VALUE_STATS();
            }
            count += i;
        } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
               || runs < minimum_runs
#endif
               );

        bench_stats_sym_finish(streamDecLbl, 0, count, bench_size,
                               start, ret);
#ifdef MULTI_VALUE_STATISTICS
        bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
    }
#endif /* WOLFSSL_AESXTS_STREAM */
#else
    (void)decLbl;
#ifdef WOLFSSL_AESXTS_STREAM
    (void)streamDecLbl;
#endif
#endif /* HAVE_AES_DECRYPT */

exit:

    wc_AesXtsFree(aes);
#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    WC_FREE_XTS(aes, HEAP_HINT);
#endif
}
#endif /* WOLFSSL_AES_128 || WOLFSSL_AES_256 */

void bench_aesxts(void)
{
#ifdef WOLFSSL_AES_128
    static const unsigned char k1[] = {
        0xa1, 0xb9, 0x0c, 0xba, 0x3f, 0x06, 0xac, 0x35,
        0x3b, 0x2c, 0x34, 0x38, 0x76, 0x08, 0x17, 0x62,
        0x09, 0x09, 0x23, 0x02, 0x6e, 0x91, 0x77, 0x18,
        0x15, 0xf2, 0x9d, 0xab, 0x01, 0x93, 0x2f, 0x2f
    };
#endif
#ifdef WOLFSSL_AES_256
    static const unsigned char k2[] = {
        0x1e, 0xa6, 0x61, 0xc5, 0x8d, 0x94, 0x3a, 0x0e,
        0x48, 0x01, 0xe4, 0x2f, 0x4b, 0x09, 0x47, 0x14,
        0x9e, 0x7f, 0x9f, 0x8e, 0x3e, 0x68, 0xd0, 0xc7,
        0x50, 0x52, 0x10, 0xbd, 0x31, 0x1a, 0x0e, 0x7c,
        0xd6, 0xe1, 0x3f, 0xfd, 0xf2, 0x41, 0x8d, 0x8d,
        0x19, 0x11, 0xc0, 0x04, 0xcd, 0xa5, 0x8d, 0xa3,
        0xd6, 0x19, 0xb7, 0xe2, 0xb9, 0x14, 0x1e, 0x58,
        0x31, 0x8e, 0xea, 0x39, 0x2c, 0xf4, 0x1b, 0x08
    };
#endif

#ifdef WOLFSSL_AES_128
    bench_aesxts_key(k1, (word32)sizeof(k1), "AES-128-XTS-enc",
        "AES-128-XTS-dec"
#ifdef WOLFSSL_AESXTS_STREAM
        , "AES-128-XTS-stream-enc", "AES-128-XTS-stream-dec"
#endif
        );
#endif
#ifdef WOLFSSL_AES_256
    bench_aesxts_key(k2, (word32)sizeof(k2), "AES-256-XTS-enc",
        "AES-256-XTS-dec"
#ifdef WOLFSSL_AESXTS_STREAM
        , "AES-256-XTS-stream-enc", "AES-256-XTS-stream-dec"
#endif
        );
#endif
#if !defined(WOLFSSL_AES_128) && !defined(WOLFSSL_AES_256)
    printf("AES-XTS benchmark needs WOLFSSL_AES_128 or WOLFSSL_AES_256\n");
#endif
}
#endif /* WOLFSSL_AES_XTS */


#ifdef WOLFSSL_AES_COUNTER
static void bench_aesctr_internal(const byte* key, word32 keySz,
                                  const byte* iv,  const char* label,
                                  int useDeviceID)
{
    Aes    enc;
    double start;
    int    i, count, ret = 0;
    DECLARE_MULTI_VALUE_STATS_VARS()
    const byte* in = bench_cipher;
    byte* out = bench_plain;

    bench_stats_prepare();

    if ((ret = wc_AesInit(&enc, HEAP_HINT,
        useDeviceID ? devId : INVALID_DEVID)) != 0) {
        printf("wc_AesInit failed, ret = %d\n", ret);
    }

    if (wc_AesSetKeyDirect(&enc, key, keySz, iv, AES_ENCRYPTION) < 0) {
        printf("wc_AesSetKeyDirect failed, ret = %d\n", ret);
        return;
    }

    if (cipher_same_buffer) {
        in = bench_plain;
    }

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            if((ret = wc_AesCtrEncrypt(&enc, out, in, bench_size)) != 0) {
                printf("wc_AesCtrEncrypt failed, ret = %d\n", ret);
                return;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );

    bench_stats_sym_finish(label, useDeviceID, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    wc_AesFree(&enc);
}

void bench_aesctr(int useDeviceID)
{
#ifdef WOLFSSL_AES_128
    bench_aesctr_internal(bench_key, 16, bench_iv, "AES-128-CTR", useDeviceID);
#endif
#ifdef WOLFSSL_AES_192
    bench_aesctr_internal(bench_key, 24, bench_iv, "AES-192-CTR", useDeviceID);
#endif
#ifdef WOLFSSL_AES_256
    bench_aesctr_internal(bench_key, 32, bench_iv, "AES-256-CTR", useDeviceID);
#endif
}
#endif /* WOLFSSL_AES_COUNTER */


#ifdef HAVE_AESCCM
static void bench_aesccm_internal(int useDeviceID, word32 nonceSz,
    const char* encLabel, const char* decLabel)
{
    Aes    enc;
    int    enc_inited = 0;
    double start;
    int    ret, i, count;
    DECLARE_MULTI_VALUE_STATS_VARS()

    WC_DECLARE_VAR(bench_additional, byte, AES_AUTH_ADD_SZ, HEAP_HINT);
    WC_DECLARE_VAR(bench_tag, byte, AES_AUTH_TAG_SZ, HEAP_HINT);

    bench_stats_prepare();

    WC_ALLOC_VAR(bench_additional, byte, AES_AUTH_ADD_SZ, HEAP_HINT);
    WC_ALLOC_VAR(bench_tag, byte, AES_AUTH_TAG_SZ, HEAP_HINT);

    XMEMSET(bench_tag, 0, AES_AUTH_TAG_SZ);
    XMEMSET(bench_additional, 0, AES_AUTH_ADD_SZ);

    if ((ret = wc_AesInit(&enc, HEAP_HINT,
        useDeviceID ? devId : INVALID_DEVID)) != 0)
    {
        printf("wc_AesInit failed, ret = %d\n", ret);
        goto exit;
    }

    if ((ret = wc_AesCcmSetKey(&enc, bench_key, 16)) != 0) {
        printf("wc_AesCcmSetKey failed, ret = %d\n", ret);
        goto exit;
    }
    enc_inited = 1;

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            ret |= wc_AesCcmEncrypt(&enc, bench_cipher, bench_plain, bench_size,
                bench_iv, nonceSz, bench_tag, AES_AUTH_TAG_SZ,
                bench_additional, 0);
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );

    bench_stats_sym_finish(encLabel, useDeviceID, count,
        bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
    if (ret != 0) {
        printf("wc_AesCcmEncrypt failed, ret = %d\n", ret);
        goto exit;
    }

#ifdef HAVE_AES_DECRYPT
    RESET_MULTI_VALUE_STATS_VARS();

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            ret |= wc_AesCcmDecrypt(&enc, bench_plain, bench_cipher, bench_size,
                bench_iv, nonceSz, bench_tag, AES_AUTH_TAG_SZ,
                bench_additional, 0);
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );

    bench_stats_sym_finish(decLabel, useDeviceID, count,
        bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
    if (ret != 0) {
        printf("wc_AesCcmEncrypt failed, ret = %d\n", ret);
        goto exit;
    }
#endif /* HAVE_AES_DECRYPT */

    (void)decLabel;

  exit:

    if (enc_inited)
        wc_AesFree(&enc);

    WC_FREE_VAR(bench_additional, HEAP_HINT);
    WC_FREE_VAR(bench_tag, HEAP_HINT);
}

void bench_aesccm(int useDeviceID)
{
#ifdef WC_BENCH_AES_IV_SWEEP
    /* One enc/dec row per nonce length from 7 to 13 bytes. The stats list
     * keeps these labels by pointer, so they must outlive this call. */
    word32 nsz;
    static char encLabel[7][28], decLabel[7][28];

    for (nsz = 7; nsz <= 13; nsz++) {
        /* CCM stores the message length in 15 - nonce bytes, so a long nonce
         * cannot describe a large block. Skip those pairs, not the nonce. */
        word32 lenSz = (word32)WC_AES_BLOCK_SIZE - 1U - nsz;
        if ((lenSz < sizeof(bench_size)) &&
            (bench_size >= ((word32)1 << (lenSz * 8)))) {
            printf("AES-CCM-n%u (Skipped: block size needs a shorter nonce)\n",
                (unsigned)nsz);
            continue;
        }
        (void)XSNPRINTF(encLabel[nsz - 7], sizeof(encLabel[0]),
            "AES-CCM-n%u-enc", (unsigned)nsz);
        (void)XSNPRINTF(decLabel[nsz - 7], sizeof(decLabel[0]),
            "AES-CCM-n%u-dec", (unsigned)nsz);
        bench_aesccm_internal(useDeviceID, nsz, encLabel[nsz - 7],
            decLabel[nsz - 7]);
    }
#else
    bench_aesccm_internal(useDeviceID, 12,
        AES_AAD_STRING("AES-CCM-enc"), AES_AAD_STRING("AES-CCM-dec"));
#endif /* WC_BENCH_AES_IV_SWEEP */
}
#endif /* HAVE_AESCCM */


#ifdef WOLFSSL_AES_SIV
static void bench_aessiv_internal(const byte* key, word32 keySz, const char*
                                  encLabel, const char* decLabel)
{
    int i;
    int ret = 0;
    byte assoc[WC_AES_BLOCK_SIZE];
    byte nonce[WC_AES_BLOCK_SIZE];
    byte siv[WC_AES_BLOCK_SIZE];
    int count = 0;
    double start;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            ret = wc_AesSivEncrypt(key, keySz, assoc, WC_AES_BLOCK_SIZE, nonce,
                                   WC_AES_BLOCK_SIZE, bench_plain, bench_size,
                                   siv, bench_cipher);
            if (ret != 0) {
                printf("wc_AesSivEncrypt failed (%d)\n", ret);
                return;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );

    bench_stats_sym_finish(encLabel, 0, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    RESET_MULTI_VALUE_STATS_VARS();

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            ret = wc_AesSivDecrypt(key, keySz, assoc, WC_AES_BLOCK_SIZE, nonce,
                                   WC_AES_BLOCK_SIZE, bench_cipher, bench_size,
                                   siv, bench_plain);
            if (ret != 0) {
                printf("wc_AesSivDecrypt failed (%d)\n", ret);
                return;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );

    bench_stats_sym_finish(decLabel, 0, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
}


void bench_aessiv(void)
{
    bench_aessiv_internal(bench_key, 32, "AES-256-SIV-enc", "AES-256-SIV-dec");
    bench_aessiv_internal(bench_key, 48, "AES-384-SIV-enc", "AES-384-SIV-dec");
    bench_aessiv_internal(bench_key, 64, "AES-512-SIV-enc", "AES-512-SIV-dec");
}
#endif /* WOLFSSL_AES_SIV */

/* The _ex calls take a keyed Aes, so they carry the device id. They are not in
 * the FIPS or selftest headers, so the whole benchmark follows them. */
#if defined(HAVE_AES_KEYWRAP) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
/* Wrap and unwrap one payload per operation. RFC 3394 needs a multiple of 8
 * and at least 16 bytes, so the payload is bench_size trimmed to fit. */
static void bench_aeskeywrap_internal(int useDeviceID, const byte* key,
                                      word32 keySz, int pad,
                                      const char* wrapLabel,
                                      const char* unwrapLabel)
{
    Aes    aes;
    word32 inSz  = (word32)((bench_size - 8) & ~7U);
    word32 outSz = inSz + 8;
    double start = 0;
    int    ret = 0, count = 0;
    DECLARE_MULTI_VALUE_STATS_VARS()

    if (bench_size < 24) {
        printf("%s (Skipped: block size too small)\n", wrapLabel);
        return;
    }

    bench_stats_prepare();

    /* Wrap: the key encryption key is set for encrypt. */
    ret = wc_AesInit(&aes, HEAP_HINT, useDeviceID ? devId : INVALID_DEVID);
    if (ret != 0) {
        printf("AesInit failed, ret = %d\n", ret);
        return;
    }
    ret = wc_AesSetKey(&aes, key, keySz, NULL, AES_ENCRYPTION);
    if (ret != 0) {
        printf("AesSetKey failed, ret = %d\n", ret);
        goto exit_wrap;
    }

    /* One wrap per pass so the timer stops this, not a block count. Key wrap
     * makes six AES passes, so a byte scaled count runs far too long. */
    bench_stats_start(&count, &start);
    do {
    #ifdef WOLFSSL_AES_KEYWRAP_PADDING
        if (pad) {
            ret = wc_AesKeyWrap_Pad_ex(&aes, bench_plain, inSz,
                                       bench_cipher, outSz, NULL);
        }
        else
    #endif
        {
            ret = wc_AesKeyWrap_ex(&aes, bench_plain, inSz,
                                   bench_cipher, outSz, NULL);
        }
        if (ret < 0) {
            printf("%s failed, ret = %d\n", wrapLabel, ret);
            goto exit_wrap;
        }
        RECORD_MULTI_VALUE_STATS();
        count++;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );
    ret = 0;

exit_wrap:
    bench_stats_sym_finish(wrapLabel, useDeviceID, count, inSz, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
    wc_AesFree(&aes);
    if (ret != 0) {
        return;
    }

    /* Unwrap: the same key encryption key, this time set for decrypt. */
    RESET_MULTI_VALUE_STATS_VARS();
    count = 0;
    ret = wc_AesInit(&aes, HEAP_HINT, useDeviceID ? devId : INVALID_DEVID);
    if (ret != 0) {
        printf("AesInit failed, ret = %d\n", ret);
        return;
    }
    ret = wc_AesSetKey(&aes, key, keySz, NULL, AES_DECRYPTION);
    if (ret != 0) {
        printf("AesSetKey failed, ret = %d\n", ret);
        goto exit_unwrap;
    }

    bench_stats_start(&count, &start);
    do {
    #ifdef WOLFSSL_AES_KEYWRAP_PADDING
        if (pad) {
            ret = wc_AesKeyUnWrap_Pad_ex(&aes, bench_cipher, outSz,
                                         bench_plain, inSz, NULL);
        }
        else
    #endif
        {
            ret = wc_AesKeyUnWrap_ex(&aes, bench_cipher, outSz,
                                     bench_plain, inSz, NULL);
        }
        if (ret < 0) {
            printf("%s failed, ret = %d\n", unwrapLabel, ret);
            goto exit_unwrap;
        }
        RECORD_MULTI_VALUE_STATS();
        count++;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );
    ret = 0;

exit_unwrap:
    bench_stats_sym_finish(unwrapLabel, useDeviceID, count, inSz, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
    wc_AesFree(&aes);
    (void)pad;
}

void bench_aeskeywrap(int useDeviceID)
{
#ifdef WOLFSSL_AES_128
    bench_aeskeywrap_internal(useDeviceID, bench_key, 16, 0,
        "AES-128-KW-wrap", "AES-128-KW-unwrap");
#endif
#ifdef WOLFSSL_AES_192
    bench_aeskeywrap_internal(useDeviceID, bench_key, 24, 0,
        "AES-192-KW-wrap", "AES-192-KW-unwrap");
#endif
#ifdef WOLFSSL_AES_256
    bench_aeskeywrap_internal(useDeviceID, bench_key, 32, 0,
        "AES-256-KW-wrap", "AES-256-KW-unwrap");
#endif
}

#ifdef WOLFSSL_AES_KEYWRAP_PADDING
void bench_aeskeywrap_pad(int useDeviceID)
{
#ifdef WOLFSSL_AES_128
    bench_aeskeywrap_internal(useDeviceID, bench_key, 16, 1,
        "AES-128-KWP-wrap", "AES-128-KWP-unwrap");
#endif
#ifdef WOLFSSL_AES_192
    bench_aeskeywrap_internal(useDeviceID, bench_key, 24, 1,
        "AES-192-KWP-wrap", "AES-192-KWP-unwrap");
#endif
#ifdef WOLFSSL_AES_256
    bench_aeskeywrap_internal(useDeviceID, bench_key, 32, 1,
        "AES-256-KWP-wrap", "AES-256-KWP-unwrap");
#endif
}
#endif /* WOLFSSL_AES_KEYWRAP_PADDING */
#endif /* HAVE_AES_KEYWRAP && !HAVE_FIPS && !HAVE_SELFTEST */

#ifdef WOLFSSL_AESGCM_SIV
static void bench_aesgcmsiv_internal(const byte* key, word32 keySz, const char*
                                     encLabel, const char* decLabel)
{
    int i;
    int ret = 0;
    byte nonce[12];
    byte additional[AES_AUTH_ADD_SZ];
    byte tag[WC_AES_BLOCK_SIZE];
    int count = 0;
    double start;
    DECLARE_MULTI_VALUE_STATS_VARS()

    XMEMSET(nonce, 0, sizeof(nonce));
    XMEMSET(additional, 0, sizeof(additional));

    bench_stats_prepare();

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            ret = wc_AesGcmSivEncrypt(key, keySz, nonce, sizeof(nonce),
                                      additional, aesAuthAddSz,
                                      bench_plain, bench_size, bench_cipher,
                                      tag, sizeof(tag));
            if (ret != 0) {
                printf("wc_AesGcmSivEncrypt failed (%d)\n", ret);
                return;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );

    bench_stats_sym_finish(encLabel, 0, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    RESET_MULTI_VALUE_STATS_VARS();

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            ret = wc_AesGcmSivDecrypt(key, keySz, nonce, sizeof(nonce),
                                      additional, aesAuthAddSz,
                                      bench_cipher, bench_size, bench_plain,
                                      tag, sizeof(tag));
            if (ret != 0) {
                printf("wc_AesGcmSivDecrypt failed (%d)\n", ret);
                return;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );

    bench_stats_sym_finish(decLabel, 0, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
}

void bench_aesgcmsiv(void)
{
    bench_aesgcmsiv_internal(bench_key, 16, "AES-128-GCM-SIV-enc",
                             "AES-128-GCM-SIV-dec");
    bench_aesgcmsiv_internal(bench_key, 32, "AES-256-GCM-SIV-enc",
                             "AES-256-GCM-SIV-dec");
}
#endif /* WOLFSSL_AESGCM_SIV */
#endif /* !NO_AES */


#ifdef HAVE_POLY1305
void bench_poly1305(void)
{
    Poly1305 enc;
    byte     mac[16];
    double   start;
    int      ret = 0, i, count;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    if (digest_stream) {
        ret = wc_Poly1305SetKey(&enc, bench_key, 32);
        if (ret != 0) {
            printf("Poly1305SetKey failed, ret = %d\n", ret);
            return;
        }

        bench_stats_start(&count, &start);
        do {
            for (i = 0; i < numBlocks; i++) {
                ret = wc_Poly1305Update(&enc, bench_plain, bench_size);
                if (ret != 0) {
                    printf("Poly1305Update failed: %d\n", ret);
                    break;
                }
                RECORD_MULTI_VALUE_STATS();
            }
            wc_Poly1305Final(&enc, mac);
            count += i;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
    else {
        bench_stats_start(&count, &start);
        do {
            for (i = 0; i < numBlocks; i++) {
                ret = wc_Poly1305SetKey(&enc, bench_key, 32);
                if (ret != 0) {
                    printf("Poly1305SetKey failed, ret = %d\n", ret);
                    return;
                }
                ret = wc_Poly1305Update(&enc, bench_plain, bench_size);
                if (ret != 0) {
                    printf("Poly1305Update failed: %d\n", ret);
                    break;
                }
                wc_Poly1305Final(&enc, mac);
                RECORD_MULTI_VALUE_STATS();
            }
            count += i;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
    bench_stats_sym_finish("POLY1305", 0, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
}
#endif /* HAVE_POLY1305 */


#ifdef HAVE_CAMELLIA
void bench_camellia(void)
{
    wc_Camellia cam;
    double   start;
    int      ret, i, count;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    ret = wc_CamelliaSetKey(&cam, bench_key, 16, bench_iv);
    if (ret != 0) {
        printf("CamelliaSetKey failed, ret = %d\n", ret);
        return;
    }

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            ret = wc_CamelliaCbcEncrypt(&cam, bench_cipher, bench_plain,
                                                            bench_size);
            if (ret < 0) {
                printf("CamelliaCbcEncrypt failed: %d\n", ret);
                return;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
   } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_sym_finish("Camellia", 0, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
}
#endif

#ifdef WOLFSSL_SM4_CBC
void bench_sm4_cbc(void)
{
    wc_Sm4 sm4;
    double start;
    int    ret;
    int    i;
    int    count;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    ret = wc_Sm4SetKey(&sm4, bench_key, SM4_KEY_SIZE);
    if (ret != 0) {
        printf("Sm4SetKey failed, ret = %d\n", ret);
        return;
    }
    ret = wc_Sm4SetIV(&sm4, bench_iv);
    if (ret != 0) {
        printf("Sm4SetIV failed, ret = %d\n", ret);
        return;
    }

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            ret = wc_Sm4CbcEncrypt(&sm4, bench_cipher, bench_plain, bench_size);
            if (ret < 0) {
                printf("Sm4CbcEncrypt failed: %d\n", ret);
                return;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_sym_finish("SM4-CBC-enc", 0, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    RESET_MULTI_VALUE_STATS_VARS();

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            ret = wc_Sm4CbcDecrypt(&sm4, bench_plain, bench_cipher, bench_size);
            if (ret < 0) {
                printf("Sm4CbcDecrypt failed: %d\n", ret);
                return;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_sym_finish("SM4-CBC-dec", 0, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
}
#endif

#ifdef WOLFSSL_SM4_GCM
void bench_sm4_gcm(void)
{
    wc_Sm4 sm4;
    double start;
    int    ret;
    int    i;
    int    count;
    DECLARE_MULTI_VALUE_STATS_VARS()

    WC_DECLARE_VAR(bench_additional, byte, AES_AUTH_ADD_SZ, HEAP_HINT);
    WC_DECLARE_VAR(bench_tag, byte, AES_AUTH_TAG_SZ, HEAP_HINT);

    bench_stats_prepare();

    WC_ALLOC_VAR(bench_additional, byte, AES_AUTH_ADD_SZ, HEAP_HINT);
    WC_ALLOC_VAR(bench_tag, byte, AES_AUTH_TAG_SZ, HEAP_HINT);

    ret = wc_Sm4GcmSetKey(&sm4, bench_key, SM4_KEY_SIZE);
    if (ret != 0) {
        printf("Sm4GcmSetKey failed, ret = %d\n", ret);
        goto exit;
    }

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            ret = wc_Sm4GcmEncrypt(&sm4, bench_cipher, bench_plain, bench_size,
                bench_iv, GCM_NONCE_MID_SZ, bench_tag, SM4_BLOCK_SIZE,
                bench_additional, aesAuthAddSz);
            if (ret < 0) {
                printf("Sm4GcmEncrypt failed: %d\n", ret);
                goto exit;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_sym_finish("SM4-GCM-enc", 0, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    RESET_MULTI_VALUE_STATS_VARS();

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            ret = wc_Sm4GcmDecrypt(&sm4, bench_plain, bench_cipher, bench_size,
                bench_iv, GCM_NONCE_MID_SZ, bench_tag, SM4_BLOCK_SIZE,
                bench_additional, aesAuthAddSz);
            if (ret < 0) {
                printf("Sm4GcmDecrypt failed: %d\n", ret);
                goto exit;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_sym_finish("SM4-GCM-dec", 0, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

exit:

    WC_FREE_VAR(bench_additional, HEAP_HINT);
    WC_FREE_VAR(bench_tag, HEAP_HINT);
}
#endif

#ifdef WOLFSSL_SM4_CCM
void bench_sm4_ccm(void)
{
    wc_Sm4 enc;
    double start;
    int    ret, i, count;
    DECLARE_MULTI_VALUE_STATS_VARS()

    WC_DECLARE_VAR(bench_additional, byte, AES_AUTH_ADD_SZ, HEAP_HINT);
    WC_DECLARE_VAR(bench_tag, byte, AES_AUTH_TAG_SZ, HEAP_HINT);

    bench_stats_prepare();

    WC_ALLOC_VAR(bench_additional, byte, AES_AUTH_ADD_SZ, HEAP_HINT);
    WC_ALLOC_VAR(bench_tag, byte, AES_AUTH_TAG_SZ, HEAP_HINT);

    XMEMSET(bench_tag, 0, AES_AUTH_TAG_SZ);
    XMEMSET(bench_additional, 0, AES_AUTH_ADD_SZ);

    if ((ret = wc_Sm4SetKey(&enc, bench_key, 16)) != 0) {
        printf("wc_Sm4SetKey failed, ret = %d\n", ret);
        goto exit;
    }

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            ret |= wc_Sm4CcmEncrypt(&enc, bench_cipher, bench_plain, bench_size,
                bench_iv, 12, bench_tag, AES_AUTH_TAG_SZ,
                bench_additional, 0);
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_sym_finish("SM4-CCM-enc", 0, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
    if (ret != 0) {
        printf("wc_Sm4Encrypt failed, ret = %d\n", ret);
        goto exit;
    }

    RESET_MULTI_VALUE_STATS_VARS();

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            ret |= wc_Sm4CcmDecrypt(&enc, bench_plain, bench_cipher, bench_size,
                bench_iv, 12, bench_tag, AES_AUTH_TAG_SZ,
                bench_additional, 0);
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_sym_finish("SM4-CCM-dec", 0, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
    if (ret != 0) {
        printf("wc_Sm4Decrypt failed, ret = %d\n", ret);
        goto exit;
    }

  exit:

    WC_FREE_VAR(bench_additional, HEAP_HINT);
    WC_FREE_VAR(bench_tag, HEAP_HINT);
}
#endif /* HAVE_AESCCM */
#ifndef NO_DES3
void bench_des(int useDeviceID)
{
    int    ret = 0, i, count = 0, times, pending = 0;
    WC_DECLARE_ARRAY(enc, Des3, BENCH_MAX_PENDING,
                     sizeof(Des3), HEAP_HINT);
    double start;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    WC_CALLOC_ARRAY(enc, Des3, BENCH_MAX_PENDING,
                     sizeof(Des3), HEAP_HINT);

    /* init keys */
    for (i = 0; i < BENCH_MAX_PENDING; i++) {
        if ((ret = wc_Des3Init(enc[i], HEAP_HINT,
                                useDeviceID ? devId : INVALID_DEVID)) != 0) {
            printf("Des3Init failed, ret = %d\n", ret);
            goto exit;
        }

        ret = wc_Des3_SetKey(enc[i], bench_key, bench_iv, DES_ENCRYPTION);
        if (ret != 0) {
            printf("Des3_SetKey failed, ret = %d\n", ret);
            goto exit;
        }
    }

    bench_stats_start(&count, &start);
    do {
        for (times = 0; times < numBlocks || pending > 0; ) {
            bench_async_poll(&pending);

            /* while free pending slots in queue, submit ops */
            for (i = 0; i < BENCH_MAX_PENDING; i++) {
                if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(enc[i]), 0,
                                      &times, numBlocks, &pending)) {
                    ret = wc_Des3_CbcEncrypt(enc[i],
                                             bench_cipher,
                                             bench_plain, bench_size);
                    if (!bench_async_handle(&ret, BENCH_ASYNC_GET_DEV(enc[i]),
                                            0, &times, &pending)) {
                        goto exit_3des;
                    }
                }
            } /* for i */
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

exit_3des:
    bench_stats_sym_finish("3DES", useDeviceID, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

exit:

    if (WC_ARRAY_OK(enc)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_Des3Free(enc[i]);
        }
        WC_FREE_ARRAY(enc, BENCH_MAX_PENDING, HEAP_HINT);
    }
}
#endif /* !NO_DES3 */


#ifndef NO_RC4
void bench_arc4(int useDeviceID)
{
    int    ret = 0, i, count = 0, times, pending = 0;
    WC_DECLARE_ARRAY(enc, Arc4, BENCH_MAX_PENDING,
                     sizeof(Arc4), HEAP_HINT);
    double start;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    WC_CALLOC_ARRAY(enc, Arc4, BENCH_MAX_PENDING,
                     sizeof(Arc4), HEAP_HINT);

    /* init keys */
    for (i = 0; i < BENCH_MAX_PENDING; i++) {
        if ((ret = wc_Arc4Init(enc[i], HEAP_HINT,
                            useDeviceID ? devId : INVALID_DEVID)) != 0) {
            printf("Arc4Init failed, ret = %d\n", ret);
            goto exit;
        }

        ret = wc_Arc4SetKey(enc[i], bench_key, 16);
        if (ret != 0) {
            printf("Arc4SetKey failed, ret = %d\n", ret);
            goto exit;
        }
    }

    bench_stats_start(&count, &start);
    do {
        for (times = 0; times < numBlocks || pending > 0; ) {
            bench_async_poll(&pending);

            /* while free pending slots in queue, submit ops */
            for (i = 0; i < BENCH_MAX_PENDING; i++) {
                if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(enc[i]), 0,
                                      &times, numBlocks, &pending)) {
                    ret = wc_Arc4Process(enc[i], bench_cipher, bench_plain,
                                         bench_size);
                    if (!bench_async_handle(&ret, BENCH_ASYNC_GET_DEV(enc[i]),
                                            0, &times, &pending)) {
                        goto exit_arc4;
                    }
                }
            } /* for i */
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

exit_arc4:
    bench_stats_sym_finish("ARC4", useDeviceID, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

exit:

    if (WC_ARRAY_OK(enc)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_Arc4Free(enc[i]);
        }
        WC_FREE_ARRAY(enc, BENCH_MAX_PENDING, HEAP_HINT);
    }
}
#endif /* !NO_RC4 */


#ifdef HAVE_CHACHA
void bench_chacha(void)
{
    WC_DECLARE_VAR(enc, ChaCha, 1, HEAP_HINT);
    double start;
    int    ret, i, count;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    WC_ALLOC_VAR(enc, ChaCha, 1, HEAP_HINT);

    XMEMSET(enc, 0, sizeof(ChaCha));
    wc_Chacha_SetKey(enc, bench_key, 16);

    if (encrypt_only) {
        ret = wc_Chacha_SetIV(enc, bench_iv, 0);
        if (ret < 0) {
            printf("wc_Chacha_SetIV error: %d\n", ret);
            goto exit;
        }
        bench_stats_start(&count, &start);
        do {
            for (i = 0; i < numBlocks; i++) {
                ret = wc_Chacha_Process(enc, bench_cipher, bench_plain,
                    bench_size);
                if (ret < 0) {
                    printf("wc_Chacha_Process error: %d\n", ret);
                    goto exit;
                }
                RECORD_MULTI_VALUE_STATS();
            }
            count += i;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
            || runs < minimum_runs
    #endif
            );
    }
    else {
        bench_stats_start(&count, &start);
        do {
            for (i = 0; i < numBlocks; i++) {
                ret = wc_Chacha_SetIV(enc, bench_iv, 0);
                if (ret < 0) {
                    printf("wc_Chacha_SetIV error: %d\n", ret);
                    goto exit;
                }
                ret = wc_Chacha_Process(enc, bench_cipher, bench_plain,
                    bench_size);
                if (ret < 0) {
                    printf("wc_Chacha_Process error: %d\n", ret);
                    goto exit;
                }
                RECORD_MULTI_VALUE_STATS();
            }
            count += i;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
            || runs < minimum_runs
    #endif
            );
    }

    bench_stats_sym_finish("CHACHA", 0, count, bench_size, start, 0);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

exit:
    WC_FREE_VAR(enc, HEAP_HINT);
}
#endif /* HAVE_CHACHA*/

#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
void bench_chacha20_poly1305_aead(void)
{
    double start;
    int    ret = 0, i, count;
    WC_DECLARE_VAR(chacha, ChaCha, 1, HEAP_HINT);   /* keyed once, reused per record: the TLS-record path */
    WC_DECLARE_VAR(poly, Poly1305, 1, HEAP_HINT);
    byte     nonce[CHACHA20_POLY1305_AEAD_IV_SIZE];
    DECLARE_MULTI_VALUE_STATS_VARS()

    WC_DECLARE_VAR(bench_additional, byte, AES_AUTH_ADD_SZ, HEAP_HINT);
    WC_DECLARE_VAR(authTag, byte, CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE, HEAP_HINT);

    bench_stats_prepare();

    WC_ALLOC_VAR(chacha, ChaCha, 1, HEAP_HINT);
    WC_ALLOC_VAR(poly, Poly1305, 1, HEAP_HINT);
    WC_ALLOC_VAR(bench_additional, byte, AES_AUTH_ADD_SZ, HEAP_HINT);
    WC_ALLOC_VAR(authTag, byte, CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE, HEAP_HINT);
    XMEMSET(bench_additional, 0, AES_AUTH_ADD_SZ);
    XMEMSET(authTag, 0, CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE);
    XMEMSET(nonce, 0, sizeof(nonce));

    /* One-shot encrypt (re-keys per call). */
    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            ret = wc_ChaCha20Poly1305_Encrypt(bench_key, bench_iv,
                bench_additional, aesAuthAddSz, bench_plain, bench_size,
                bench_cipher, authTag);
            if (ret < 0) {
                printf("wc_ChaCha20Poly1305_Encrypt error: %d\n", ret);
                goto exit;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
        || runs < minimum_runs
#endif
        );

    bench_stats_sym_finish("CHA-POLY-enc", 0, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
    RESET_MULTI_VALUE_STATS_VARS();

    /* Produce a valid ciphertext+tag once for the decrypt benchmarks. */
    ret = wc_ChaCha20Poly1305_Encrypt(bench_key, bench_iv, bench_additional,
        aesAuthAddSz, bench_plain, bench_size, bench_cipher, authTag);
    if (ret < 0) {
        printf("wc_ChaCha20Poly1305_Encrypt error: %d\n", ret);
        goto exit;
    }

    /* One-shot verify+decrypt. */
    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            ret = wc_ChaCha20Poly1305_Decrypt(bench_key, bench_iv,
                bench_additional, aesAuthAddSz, bench_cipher, bench_size,
                authTag, bench_plain);
            if (ret < 0) {
                printf("wc_ChaCha20Poly1305_Decrypt error: %d\n", ret);
                goto exit;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
        || runs < minimum_runs
#endif
        );

    bench_stats_sym_finish("CHA-POLY-dec", 0, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
    RESET_MULTI_VALUE_STATS_VARS();

    /* TLS-record path: ChaCha keyed once, only the nonce varies per record;
     * Encrypt_ex/Decrypt_ex use the single-pass stitch (no per-record
     * re-key). */
    ret = wc_Chacha_SetKey(chacha, bench_key,
                           CHACHA20_POLY1305_AEAD_KEYSIZE);
    if (ret != 0) {
        printf("wc_Chacha_SetKey error: %d\n", ret);
        goto exit;
    }

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            ret = wc_ChaCha20Poly1305_Encrypt_ex(chacha, poly, bench_cipher,
                bench_plain, bench_size, nonce, authTag, bench_additional,
                aesAuthAddSz);
            if (ret < 0) {
                printf("wc_ChaCha20Poly1305_Encrypt_ex error: %d\n", ret);
                goto exit;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
        || runs < minimum_runs
#endif
        );

    bench_stats_sym_finish("CHA-POLY-ex-enc", 0, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
    RESET_MULTI_VALUE_STATS_VARS();

    /* Valid ciphertext+tag for the Decrypt_ex benchmark. */
    ret = wc_ChaCha20Poly1305_Encrypt_ex(chacha, poly, bench_cipher,
        bench_plain, bench_size, nonce, authTag, bench_additional,
        aesAuthAddSz);
    if (ret < 0) {
        printf("wc_ChaCha20Poly1305_Encrypt_ex error: %d\n", ret);
        goto exit;
    }

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            ret = wc_ChaCha20Poly1305_Decrypt_ex(chacha, poly, bench_plain,
                bench_cipher, bench_size, nonce, authTag, bench_additional,
                aesAuthAddSz);
            if (ret < 0) {
                printf("wc_ChaCha20Poly1305_Decrypt_ex error: %d\n", ret);
                goto exit;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
        || runs < minimum_runs
#endif
        );

    bench_stats_sym_finish("CHA-POLY-ex-dec", 0, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
    RESET_MULTI_VALUE_STATS_VARS();

    /* Streaming AEAD interface over the FUSED stitch, "openssl speed -aead"
     * methodology: Init once (framing amortized), then loop UpdateData with the
     * whole buffer and NO per-chunk tag/Final.  wc_ChaCha20Poly1305_UpdateData
     * dispatches to the single-pass IFMA stitch for each 1024-aligned chunk
     * (>= CHACHA20_POLY1305_STITCH_MIN), so this is wolfSSL's fused cipher
     * throughput measured the same bare-loop way OpenSSL's cipher is - unlike a
     * two-pass Process+Update, and reachable through the public API.  Below the
     * stitch threshold (or a non-64-aligned bench_size) UpdateData stays
     * two-pass, which is the interface's real behaviour.  Re-Init before the
     * running dataLen would overflow CHACHA20_POLY1305_MAX. */
    {
    ChaChaPoly_Aead sAead;
    XMEMSET(&sAead, 0, sizeof(sAead));
    ret = wc_ChaCha20Poly1305_Init(&sAead, bench_key, nonce, 1);
    if (ret != 0) {
        printf("chacha20-poly1305 stream Init error: %d\n", ret);
        goto exit;
    }

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            if (sAead.dataLen > CHACHA20_POLY1305_MAX - bench_size) {
                XMEMSET(&sAead, 0, sizeof(sAead));
                ret = wc_ChaCha20Poly1305_Init(&sAead, bench_key, nonce, 1);
                if (ret != 0) {
                    printf("chacha20-poly1305 stream Init error: %d\n", ret);
                    goto exit;
                }
            }
            ret = wc_ChaCha20Poly1305_UpdateData(&sAead, bench_plain,
                                                 bench_cipher, bench_size);
            if (ret < 0) {
                printf("chacha20-poly1305 stream error: %d\n", ret);
                goto exit;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
        || runs < minimum_runs
#endif
        );

    bench_stats_sym_finish("CHA-POLY-stream", 0, count, bench_size, start, ret);
    }
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

exit:

    WC_FREE_VAR(authTag, HEAP_HINT);
    WC_FREE_VAR(bench_additional, HEAP_HINT);
    WC_FREE_VAR(poly, HEAP_HINT);
    WC_FREE_VAR(chacha, HEAP_HINT);
}
#endif /* HAVE_CHACHA && HAVE_POLY1305 */

#ifdef HAVE_ASCON

void bench_ascon_aead(void)
{
#define ASCON_AD (byte*)"ADADADADAD"
#define ASCON_AD_SZ XSTR_SIZEOF(ASCON_AD)
    double start;
    int    ret = 0, i, count;
    WC_DECLARE_VAR(authTag, byte, ASCON_AEAD128_TAG_SZ, HEAP_HINT);
    WC_DECLARE_VAR(enc, wc_AsconAEAD128, 1, HEAP_HINT);
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    WC_ALLOC_VAR(authTag, byte, ASCON_AEAD128_TAG_SZ, HEAP_HINT);
    XMEMSET(authTag, 0, ASCON_AEAD128_TAG_SZ);

    WC_ALLOC_VAR(enc, wc_AsconAEAD128, 1, HEAP_HINT);
    XMEMSET(enc, 0, sizeof(wc_AsconAEAD128));

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            ret = wc_AsconAEAD128_Init(enc);
            if (ret == 0)
                ret = wc_AsconAEAD128_SetKey(enc, bench_key);
            if (ret == 0)
                ret = wc_AsconAEAD128_SetNonce(enc, bench_iv);
            if (ret == 0)
                ret = wc_AsconAEAD128_SetAD(enc, ASCON_AD, ASCON_AD_SZ);
            if (ret == 0) {
                ret = wc_AsconAEAD128_EncryptUpdate(enc, bench_cipher,
                        bench_plain, bench_size);
            }
            if (ret == 0)
                ret = wc_AsconAEAD128_EncryptFinal(enc, authTag);
            wc_AsconAEAD128_Clear(enc);

            if (ret != 0) {
                printf("ASCON-AEAD error: %d\n", ret);
                goto exit;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
        || runs < minimum_runs
#endif
        );

    bench_stats_sym_finish("ASCON-AEAD", 0, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

exit:

    WC_FREE_VAR(authTag, HEAP_HINT);
    WC_FREE_VAR(enc, HEAP_HINT);
}

#endif /* HAVE_ASCON */

#ifndef NO_MD5
void bench_md5(int useDeviceID)
{
    WC_DECLARE_ARRAY(hash, wc_Md5, BENCH_MAX_PENDING,
                     sizeof(wc_Md5), HEAP_HINT);
    double start = 0;
    int    ret = 0, i, count = 0, times, pending = 0;
    DECLARE_MULTI_VALUE_STATS_VARS()
    WC_DECLARE_ARRAY(digest, byte, BENCH_MAX_PENDING,
                     WC_MD5_DIGEST_SIZE, HEAP_HINT);

    bench_stats_prepare();

    WC_CALLOC_ARRAY(hash, wc_Md5, BENCH_MAX_PENDING,
                     sizeof(wc_Md5), HEAP_HINT);
    WC_ALLOC_ARRAY(digest, byte, BENCH_MAX_PENDING,
                  WC_MD5_DIGEST_SIZE, HEAP_HINT);

    if (digest_stream) {
        /* init keys */
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            ret = wc_InitMd5_ex(hash[i], HEAP_HINT,
                        useDeviceID ? devId : INVALID_DEVID);
            if (ret != 0) {
                printf("InitMd5_ex failed, ret = %d\n", ret);
                goto exit;
            }
        #ifdef WOLFSSL_PIC32MZ_HASH
            wc_Md5SizeSet(hash[i], numBlocks * bench_size);
        #endif
        }

        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks || pending > 0; ) {
                bench_async_poll(&pending);

                /* while free pending slots in queue, submit ops */
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_Md5Update(hash[i], bench_plain,
                                           bench_size);
                        if (!bench_async_handle(&ret,
                                                BENCH_ASYNC_GET_DEV(hash[i]),
                                                0, &times, &pending)) {
                            goto exit_md5;
                        }
                    }
                } /* for i */
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;

            times = 0;
            do {
                bench_async_poll(&pending);

                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_Md5Final(hash[i], digest[i]);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0,
                                                &times, &pending)) {
                            goto exit_md5;
                        }
                    }
                } /* for i */
            } while (pending > 0);
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
        || runs < minimum_runs
    #endif
        );
    }
    else {
        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks; times++) {
                ret = wc_InitMd5_ex(hash[0], HEAP_HINT, INVALID_DEVID);
                if (ret == 0)
                    ret = wc_Md5Update(hash[0], bench_plain, bench_size);
                if (ret == 0)
                    ret = wc_Md5Final(hash[0], digest[0]);
                if (ret != 0)
                    goto exit_md5;
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
        || runs < minimum_runs
    #endif
        );
    }
exit_md5:
    bench_stats_sym_finish("MD5", useDeviceID, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

exit:

#ifdef WOLFSSL_ASYNC_CRYPT
    if (WC_ARRAY_OK(hash)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_Md5Free(hash[i]);
        }
    }
#endif

    WC_FREE_ARRAY(hash, BENCH_MAX_PENDING, HEAP_HINT);
    WC_FREE_ARRAY(digest, BENCH_MAX_PENDING, HEAP_HINT);
}
#endif /* !NO_MD5 */


#ifndef NO_SHA
void bench_sha(int useDeviceID)
{
    WC_DECLARE_ARRAY(hash, wc_Sha, BENCH_MAX_PENDING,
                     sizeof(wc_Sha), HEAP_HINT);
    double start;
    int    ret = 0, i, count = 0, times, pending = 0;
    DECLARE_MULTI_VALUE_STATS_VARS()
    WC_DECLARE_ARRAY(digest, byte, BENCH_MAX_PENDING,
                     WC_SHA_DIGEST_SIZE, HEAP_HINT);

    bench_stats_prepare();

    WC_CALLOC_ARRAY(hash, wc_Sha, BENCH_MAX_PENDING,
                     sizeof(wc_Sha), HEAP_HINT);
    WC_ALLOC_ARRAY(digest, byte, BENCH_MAX_PENDING,
                  WC_SHA_DIGEST_SIZE, HEAP_HINT);

    if (digest_stream) {
        /* init keys */
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            ret = wc_InitSha_ex(hash[i], HEAP_HINT,
                useDeviceID ? devId : INVALID_DEVID);
            if (ret != 0) {
                printf("InitSha failed, ret = %d\n", ret);
                goto exit;
            }
        #ifdef WOLFSSL_PIC32MZ_HASH
            wc_ShaSizeSet(hash[i], numBlocks * bench_size);
        #endif
        }

        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks || pending > 0; ) {
                bench_async_poll(&pending);

                /* while free pending slots in queue, submit ops */
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_ShaUpdate(hash[i], bench_plain,
                            bench_size);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0,
                                                &times, &pending)) {
                            goto exit_sha;
                        }
                    }
                } /* for i */
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;

            times = 0;
            do {
                bench_async_poll(&pending);

                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_ShaFinal(hash[i], digest[i]);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0,
                                                &times, &pending)) {
                            goto exit_sha;
                        }
                    }
                } /* for i */
            } while (pending > 0);
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
        || runs < minimum_runs
    #endif
        );
    }
    else {
        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks; times++) {
                ret = wc_InitSha_ex(hash[0], HEAP_HINT,
                    useDeviceID ? devId : INVALID_DEVID);
                if (ret == 0)
                    ret = wc_ShaUpdate(hash[0], bench_plain, bench_size);
                if (ret == 0)
                    ret = wc_ShaFinal(hash[0], digest[0]);
                if (ret != 0)
                    goto exit_sha;
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
        || runs < minimum_runs
    #endif
        );
    }
exit_sha:
    bench_stats_sym_finish("SHA", useDeviceID, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

exit:

    if (WC_ARRAY_OK(hash)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_ShaFree(hash[i]);
        }
        WC_FREE_ARRAY(hash, BENCH_MAX_PENDING, HEAP_HINT);
    }
    WC_FREE_ARRAY(digest, BENCH_MAX_PENDING, HEAP_HINT);
}
#endif /* NO_SHA */


#ifdef WOLFSSL_SHA224
void bench_sha224(int useDeviceID)
{
    WC_DECLARE_ARRAY(hash, wc_Sha224, BENCH_MAX_PENDING,
                     sizeof(wc_Sha224), HEAP_HINT);
    double start;
    int    ret = 0, i, count = 0, times, pending = 0;
    DECLARE_MULTI_VALUE_STATS_VARS()
    WC_DECLARE_ARRAY(digest, byte, BENCH_MAX_PENDING,
                     WC_SHA224_DIGEST_SIZE, HEAP_HINT);

    bench_stats_prepare();

    WC_CALLOC_ARRAY(hash, wc_Sha224, BENCH_MAX_PENDING,
                     sizeof(wc_Sha224), HEAP_HINT);
    WC_ALLOC_ARRAY(digest, byte, BENCH_MAX_PENDING,
                  WC_SHA224_DIGEST_SIZE, HEAP_HINT);

    if (digest_stream) {
        /* init keys */
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            ret = wc_InitSha224_ex(hash[i], HEAP_HINT,
                useDeviceID ? devId : INVALID_DEVID);
            if (ret != 0) {
                printf("InitSha224_ex failed, ret = %d\n", ret);
                goto exit;
            }
        }

        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks || pending > 0; ) {
                bench_async_poll(&pending);

                /* while free pending slots in queue, submit ops */
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_Sha224Update(hash[i], bench_plain,
                            bench_size);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0,
                                                &times, &pending)) {
                            goto exit_sha224;
                        }
                    }
                } /* for i */
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;

            times = 0;
            do {
                bench_async_poll(&pending);
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_Sha224Final(hash[i], digest[i]);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0,
                                                &times, &pending)) {
                            goto exit_sha224;
                        }
                    }
                } /* for i */
            } while (pending > 0);
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
        || runs < minimum_runs
    #endif
        );
    }
    else {
        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks; times++) {
                ret = wc_InitSha224_ex(hash[0], HEAP_HINT,
                    useDeviceID ? devId : INVALID_DEVID);
                if (ret == 0)
                    ret = wc_Sha224Update(hash[0], bench_plain, bench_size);
                if (ret == 0)
                    ret = wc_Sha224Final(hash[0], digest[0]);
                if (ret != 0)
                    goto exit_sha224;
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
        || runs < minimum_runs
    #endif
        );
    }
exit_sha224:
    bench_stats_sym_finish("SHA-224", useDeviceID, count,
                           bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

exit:

    if (WC_ARRAY_OK(hash)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_Sha224Free(hash[i]);
        }
        WC_FREE_ARRAY(hash, BENCH_MAX_PENDING, HEAP_HINT);
    }
    WC_FREE_ARRAY(digest, BENCH_MAX_PENDING, HEAP_HINT);
}
#endif


#ifndef NO_SHA256
void bench_sha256(int useDeviceID)
{
    WC_DECLARE_ARRAY(hash, wc_Sha256, BENCH_MAX_PENDING,
                     sizeof(wc_Sha256), HEAP_HINT);
    double start;
    int    ret = 0, i, count = 0, times, pending = 0;
    DECLARE_MULTI_VALUE_STATS_VARS()
    WC_DECLARE_ARRAY(digest, byte, BENCH_MAX_PENDING,
                     WC_SHA256_DIGEST_SIZE, HEAP_HINT);

    bench_stats_prepare();

    WC_CALLOC_ARRAY(hash, wc_Sha256, BENCH_MAX_PENDING,
                     sizeof(wc_Sha256), HEAP_HINT);
    WC_ALLOC_ARRAY(digest, byte, BENCH_MAX_PENDING,
                  WC_SHA256_DIGEST_SIZE, HEAP_HINT);

    if (digest_stream) {
        /* init keys */
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            ret = wc_InitSha256_ex(hash[i], HEAP_HINT,
                useDeviceID ? devId: INVALID_DEVID);
            if (ret != 0) {
                printf("InitSha256_ex failed, ret = %d\n", ret);
                goto exit;
            }
        }

        bench_stats_start(&count, &start);
        do {
            #ifdef WOLFSSL_PIC32MZ_HASH
            for (i = 0; i < BENCH_MAX_PENDING; i++) {
                wc_Sha256SizeSet(hash[i], numBlocks * bench_size);
            }
            #endif
            for (times = 0; times < numBlocks || pending > 0; ) {
                bench_async_poll(&pending);

                /* while free pending slots in queue, submit ops */
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_Sha256Update(hash[i], bench_plain,
                            bench_size);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0,
                                                &times, &pending)) {
                            goto exit_sha256;
                        }
                    }
                } /* for i */
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;

            times = 0;
            do {
                bench_async_poll(&pending);
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_Sha256Final(hash[i], digest[i]);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0,
                                                &times, &pending)) {
                            goto exit_sha256;
                        }
                    }
                } /* for i */
            } while (pending > 0);
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
    else {
        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks; times++) {
                ret = wc_InitSha256_ex(hash[0], HEAP_HINT,
                    useDeviceID ? devId: INVALID_DEVID);
                if (ret == 0)
                    ret = wc_Sha256Update(hash[0], bench_plain, bench_size);
                if (ret == 0)
                    ret = wc_Sha256Final(hash[0], digest[0]);
                if (ret != 0)
                    goto exit_sha256;
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
exit_sha256:
    bench_stats_sym_finish("SHA-256", useDeviceID, count, bench_size,
                           start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
exit:
    if (WC_ARRAY_OK(hash)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_Sha256Free(hash[i]);
        }
        WC_FREE_ARRAY(hash, BENCH_MAX_PENDING, HEAP_HINT);
    }
    WC_FREE_ARRAY(digest, BENCH_MAX_PENDING, HEAP_HINT);
}
#endif

#ifdef WOLFSSL_SHA384
void bench_sha384(int useDeviceID)
{
    WC_DECLARE_ARRAY(hash, wc_Sha384, BENCH_MAX_PENDING,
                     sizeof(wc_Sha384), HEAP_HINT);
    double start;
    int    ret = 0, i, count = 0, times, pending = 0;
    DECLARE_MULTI_VALUE_STATS_VARS()
    WC_DECLARE_ARRAY(digest, byte, BENCH_MAX_PENDING,
                     WC_SHA384_DIGEST_SIZE, HEAP_HINT);

    bench_stats_prepare();

    WC_CALLOC_ARRAY(hash, wc_Sha384, BENCH_MAX_PENDING,
                     sizeof(wc_Sha384), HEAP_HINT);
    WC_ALLOC_ARRAY(digest, byte, BENCH_MAX_PENDING,
                  WC_SHA384_DIGEST_SIZE, HEAP_HINT);

    if (digest_stream) {
        /* init keys */
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            ret = wc_InitSha384_ex(hash[i], HEAP_HINT,
                useDeviceID ? devId : INVALID_DEVID);
            if (ret != 0) {
                printf("InitSha384_ex failed, ret = %d\n", ret);
                goto exit;
            }
        }

        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks || pending > 0; ) {
                bench_async_poll(&pending);

                /* while free pending slots in queue, submit ops */
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_Sha384Update(hash[i], bench_plain,
                            bench_size);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0,
                                                &times, &pending)) {
                            goto exit_sha384;
                        }
                    }
                } /* for i */
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;

            times = 0;
            do {
                bench_async_poll(&pending);
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_Sha384Final(hash[i], digest[i]);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0,
                                                &times, &pending)) {
                            goto exit_sha384;
                        }
                    }
                } /* for i */
            } while (pending > 0);
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
    else {
        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks; times++) {
                ret = wc_InitSha384_ex(hash[0], HEAP_HINT,
                    useDeviceID ? devId : INVALID_DEVID);
                if (ret == 0)
                    ret = wc_Sha384Update(hash[0], bench_plain, bench_size);
                if (ret == 0)
                    ret = wc_Sha384Final(hash[0], digest[0]);
                if (ret != 0)
                    goto exit_sha384;
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
exit_sha384:
    bench_stats_sym_finish("SHA-384", useDeviceID, count, bench_size,
                           start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

exit:

    if (WC_ARRAY_OK(hash)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_Sha384Free(hash[i]);
        }
        WC_FREE_ARRAY(hash, BENCH_MAX_PENDING, HEAP_HINT);
    }
    WC_FREE_ARRAY(digest, BENCH_MAX_PENDING, HEAP_HINT);
}
#endif

#ifdef WOLFSSL_SHA512
void bench_sha512(int useDeviceID)
{
    WC_DECLARE_ARRAY(hash, wc_Sha512, BENCH_MAX_PENDING,
                     sizeof(wc_Sha512), HEAP_HINT);
    double start;
    int    ret = 0, i, count = 0, times, pending = 0;
    DECLARE_MULTI_VALUE_STATS_VARS()
    WC_DECLARE_ARRAY(digest, byte, BENCH_MAX_PENDING,
                     WC_SHA512_DIGEST_SIZE, HEAP_HINT);

    bench_stats_prepare();

    WC_CALLOC_ARRAY(hash, wc_Sha512, BENCH_MAX_PENDING,
                     sizeof(wc_Sha512), HEAP_HINT);
    WC_ALLOC_ARRAY(digest, byte, BENCH_MAX_PENDING,
                  WC_SHA512_DIGEST_SIZE, HEAP_HINT);

    if (digest_stream) {
        /* init keys */
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            ret = wc_InitSha512_ex(hash[i], HEAP_HINT,
                useDeviceID ? devId : INVALID_DEVID);
            if (ret != 0) {
                printf("InitSha512_ex failed, ret = %d\n", ret);
                goto exit;
            }
        }

        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks || pending > 0; ) {
                bench_async_poll(&pending);

                /* while free pending slots in queue, submit ops */
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_Sha512Update(hash[i], bench_plain,
                            bench_size);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0,
                                                &times, &pending)) {
                            goto exit_sha512;
                        }
                    }
                } /* for i */
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;

            times = 0;
            do {
                bench_async_poll(&pending);
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_Sha512Final(hash[i], digest[i]);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0,
                                                &times, &pending)) {
                            goto exit_sha512;
                        }
                    }
                } /* for i */
            } while (pending > 0);
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
    else {
        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks; times++) {
                ret = wc_InitSha512_ex(hash[0], HEAP_HINT,
                    useDeviceID ? devId : INVALID_DEVID);
                if (ret == 0)
                    ret = wc_Sha512Update(hash[0], bench_plain, bench_size);
                if (ret == 0)
                    ret = wc_Sha512Final(hash[0], digest[0]);
                if (ret != 0)
                    goto exit_sha512;
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
exit_sha512:
    bench_stats_sym_finish("SHA-512", useDeviceID, count, bench_size,
                           start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

exit:

    if (WC_ARRAY_OK(hash)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_Sha512Free(hash[i]);
        }
        WC_FREE_ARRAY(hash, BENCH_MAX_PENDING, HEAP_HINT);
    }
    WC_FREE_ARRAY(digest, BENCH_MAX_PENDING, HEAP_HINT);
}

#if !defined(WOLFSSL_NOSHA512_224) && \
   (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5, 3)) && !defined(HAVE_SELFTEST)
void bench_sha512_224(int useDeviceID)
{
    WC_DECLARE_ARRAY(hash, wc_Sha512_224, BENCH_MAX_PENDING,
                     sizeof(wc_Sha512_224), HEAP_HINT);
    double start;
    int    ret = 0, i, count = 0, times, pending = 0;
    DECLARE_MULTI_VALUE_STATS_VARS()
    WC_DECLARE_ARRAY(digest, byte, BENCH_MAX_PENDING,
                     WC_SHA512_224_DIGEST_SIZE, HEAP_HINT);

    bench_stats_prepare();

    WC_CALLOC_ARRAY(hash, wc_Sha512_224, BENCH_MAX_PENDING,
                     sizeof(wc_Sha512_224), HEAP_HINT);
    WC_ALLOC_ARRAY(digest, byte, BENCH_MAX_PENDING,
                  WC_SHA512_224_DIGEST_SIZE, HEAP_HINT);

    if (digest_stream) {
        /* init keys */
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            ret = wc_InitSha512_224_ex(hash[i], HEAP_HINT,
                useDeviceID ? devId : INVALID_DEVID);
            if (ret != 0) {
                printf("InitSha512_224_ex failed, ret = %d\n", ret);
                goto exit;
            }
        }

        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks || pending > 0; ) {
                bench_async_poll(&pending);

                /* while free pending slots in queue, submit ops */
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_Sha512_224Update(hash[i], bench_plain,
                            bench_size);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0,
                                                &times, &pending)) {
                            goto exit_sha512_224;
                        }
                    }
                } /* for i */
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;

            times = 0;
            do {
                bench_async_poll(&pending);
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_Sha512_224Final(hash[i], digest[i]);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0,
                                                &times, &pending)) {
                            goto exit_sha512_224;
                        }
                    }
                } /* for i */
            } while (pending > 0);
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
    else {
        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks; times++) {
                ret = wc_InitSha512_224_ex(hash[0], HEAP_HINT,
                    useDeviceID ? devId : INVALID_DEVID);
                if (ret == 0)
                    ret = wc_Sha512_224Update(hash[0], bench_plain, bench_size);
                if (ret == 0)
                    ret = wc_Sha512_224Final(hash[0], digest[0]);
                if (ret != 0)
                    goto exit_sha512_224;
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
exit_sha512_224:
    bench_stats_sym_finish("SHA-512/224", useDeviceID, count, bench_size,
                           start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

exit:

    if (WC_ARRAY_OK(hash)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_Sha512_224Free(hash[i]);
        }
        WC_FREE_ARRAY(hash, BENCH_MAX_PENDING, HEAP_HINT);
    }
    WC_FREE_ARRAY(digest, BENCH_MAX_PENDING, HEAP_HINT);
}
#endif /* WOLFSSL_NOSHA512_224 && !FIPS ... */

#if !defined(WOLFSSL_NOSHA512_256) && \
   (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5, 3)) && !defined(HAVE_SELFTEST)
void bench_sha512_256(int useDeviceID)
{
    WC_DECLARE_ARRAY(hash, wc_Sha512_256, BENCH_MAX_PENDING,
                     sizeof(wc_Sha512_256), HEAP_HINT);
    double start;
    int    ret = 0, i, count = 0, times, pending = 0;
    DECLARE_MULTI_VALUE_STATS_VARS()
    WC_DECLARE_ARRAY(digest, byte, BENCH_MAX_PENDING,
                     WC_SHA512_256_DIGEST_SIZE, HEAP_HINT);

    bench_stats_prepare();

    WC_CALLOC_ARRAY(hash, wc_Sha512_256, BENCH_MAX_PENDING,
                     sizeof(wc_Sha512_256), HEAP_HINT);
    WC_ALLOC_ARRAY(digest, byte, BENCH_MAX_PENDING,
                  WC_SHA512_256_DIGEST_SIZE, HEAP_HINT);

    if (digest_stream) {
        /* init keys */
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            ret = wc_InitSha512_256_ex(hash[i], HEAP_HINT,
                useDeviceID ? devId : INVALID_DEVID);
            if (ret != 0) {
                printf("InitSha512_256_ex failed, ret = %d\n", ret);
                goto exit;
            }
        }

        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks || pending > 0; ) {
                bench_async_poll(&pending);

                /* while free pending slots in queue, submit ops */
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_Sha512_256Update(hash[i], bench_plain,
                            bench_size);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0,
                                                &times, &pending)) {
                            goto exit_sha512_256;
                        }
                    }
                } /* for i */
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;

            times = 0;
            do {
                bench_async_poll(&pending);
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_Sha512_256Final(hash[i], digest[i]);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0,
                                                &times, &pending)) {
                            goto exit_sha512_256;
                        }
                    }
                } /* for i */
            } while (pending > 0);
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
    else {
        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks; times++) {
                ret = wc_InitSha512_256_ex(hash[0], HEAP_HINT,
                    useDeviceID ? devId : INVALID_DEVID);
                if (ret == 0)
                    ret = wc_Sha512_256Update(hash[0], bench_plain, bench_size);
                if (ret == 0)
                    ret = wc_Sha512_256Final(hash[0], digest[0]);
                if (ret != 0)
                    goto exit_sha512_256;
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
exit_sha512_256:
    bench_stats_sym_finish("SHA-512/256", useDeviceID, count, bench_size,
                           start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

exit:

    if (WC_ARRAY_OK(hash)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_Sha512_256Free(hash[i]);
        }
        WC_FREE_ARRAY(hash, BENCH_MAX_PENDING, HEAP_HINT);
    }
    WC_FREE_ARRAY(digest, BENCH_MAX_PENDING, HEAP_HINT);
}
#endif /* WOLFSSL_NOSHA512_256 && !FIPS ... */

#endif /* WOLFSSL_SHA512 */


#ifdef WOLFSSL_SHA3
#ifndef WOLFSSL_NOSHA3_224
void bench_sha3_224(int useDeviceID)
{
    WC_DECLARE_ARRAY(hash, wc_Sha3, BENCH_MAX_PENDING,
                     sizeof(wc_Sha3), HEAP_HINT);
    double start;
    int    ret = 0, i, count = 0, times, pending = 0;
    DECLARE_MULTI_VALUE_STATS_VARS()
    WC_DECLARE_ARRAY(digest, byte, BENCH_MAX_PENDING,
                     WC_SHA3_224_DIGEST_SIZE, HEAP_HINT);

    bench_stats_prepare();

    WC_CALLOC_ARRAY(hash, wc_Sha3, BENCH_MAX_PENDING,
                     sizeof(wc_Sha3), HEAP_HINT);
    WC_ALLOC_ARRAY(digest, byte, BENCH_MAX_PENDING,
                  WC_SHA3_224_DIGEST_SIZE, HEAP_HINT);

    if (digest_stream) {
        /* init keys */
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            ret = wc_InitSha3_224(hash[i], HEAP_HINT,
                useDeviceID ? devId : INVALID_DEVID);
            if (ret != 0) {
                printf("InitSha3_224 failed, ret = %d\n", ret);
                goto exit;
            }
        }

        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks || pending > 0; ) {
                bench_async_poll(&pending);

                /* while free pending slots in queue, submit ops */
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_Sha3_224_Update(hash[i], bench_plain,
                            bench_size);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0,
                                                &times, &pending)) {
                            goto exit_sha3_224;
                        }
                    }
                } /* for i */
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;

            times = 0;
            do {
                bench_async_poll(&pending);
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_Sha3_224_Final(hash[i], digest[i]);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0,
                                                &times, &pending)) {
                            goto exit_sha3_224;
                        }
                    }
                } /* for i */
            } while (pending > 0);
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
    else {
        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks; times++) {
                ret = wc_InitSha3_224(hash[0], HEAP_HINT,
                    useDeviceID ? devId : INVALID_DEVID);
                if (ret == 0)
                    ret = wc_Sha3_224_Update(hash[0], bench_plain, bench_size);
                if (ret == 0)
                    ret = wc_Sha3_224_Final(hash[0], digest[0]);
                if (ret != 0)
                    goto exit_sha3_224;
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
exit_sha3_224:
    bench_stats_sym_finish("SHA3-224", useDeviceID, count, bench_size,
                           start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

exit:

    if (WC_ARRAY_OK(hash)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_Sha3_224_Free(hash[i]);
        }
        WC_FREE_ARRAY(hash, BENCH_MAX_PENDING, HEAP_HINT);
    }
    WC_FREE_ARRAY(digest, BENCH_MAX_PENDING, HEAP_HINT);
}
#endif /* WOLFSSL_NOSHA3_224 */

#ifndef WOLFSSL_NOSHA3_256
void bench_sha3_256(int useDeviceID)
{
    WC_DECLARE_ARRAY(hash, wc_Sha3, BENCH_MAX_PENDING,
                     sizeof(wc_Sha3), HEAP_HINT);
    double start;
    DECLARE_MULTI_VALUE_STATS_VARS()
    int    ret = 0, i, count = 0, times, pending = 0;
    WC_DECLARE_ARRAY(digest, byte, BENCH_MAX_PENDING,
                     WC_SHA3_256_DIGEST_SIZE, HEAP_HINT);

    bench_stats_prepare();

    WC_CALLOC_ARRAY(hash, wc_Sha3, BENCH_MAX_PENDING,
                     sizeof(wc_Sha3), HEAP_HINT);
    WC_ALLOC_ARRAY(digest, byte, BENCH_MAX_PENDING,
                  WC_SHA3_256_DIGEST_SIZE, HEAP_HINT);

    if (digest_stream) {
        /* init keys */
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            ret = wc_InitSha3_256(hash[i], HEAP_HINT,
                useDeviceID ? devId : INVALID_DEVID);
            if (ret != 0) {
                printf("InitSha3_256 failed, ret = %d\n", ret);
                goto exit;
            }
        }

        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks || pending > 0; ) {
                bench_async_poll(&pending);

                /* while free pending slots in queue, submit ops */
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_Sha3_256_Update(hash[i], bench_plain,
                            bench_size);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0,
                                                &times, &pending)) {
                            goto exit_sha3_256;
                        }
                    }
                } /* for i */
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;

            times = 0;
            do {
                bench_async_poll(&pending);
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_Sha3_256_Final(hash[i], digest[i]);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0,
                                                &times, &pending)) {
                            goto exit_sha3_256;
                        }
                    }
                } /* for i */
            } while (pending > 0);
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
    else {
        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks; times++) {
                ret = wc_InitSha3_256(hash[0], HEAP_HINT,
                    useDeviceID ? devId : INVALID_DEVID);
                if (ret == 0)
                    ret = wc_Sha3_256_Update(hash[0], bench_plain, bench_size);
                if (ret == 0)
                    ret = wc_Sha3_256_Final(hash[0], digest[0]);
                if (ret != 0)
                    goto exit_sha3_256;
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
exit_sha3_256:
    bench_stats_sym_finish("SHA3-256", useDeviceID, count, bench_size,
                           start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

exit:

    if (WC_ARRAY_OK(hash)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_Sha3_256_Free(hash[i]);
        }
        WC_FREE_ARRAY(hash, BENCH_MAX_PENDING, HEAP_HINT);
    }
    WC_FREE_ARRAY(digest, BENCH_MAX_PENDING, HEAP_HINT);
}
#endif /* WOLFSSL_NOSHA3_256 */

#ifndef WOLFSSL_NOSHA3_384
void bench_sha3_384(int useDeviceID)
{
    WC_DECLARE_ARRAY(hash, wc_Sha3, BENCH_MAX_PENDING,
                     sizeof(wc_Sha3), HEAP_HINT);
    double start;
    int    ret = 0, i, count = 0, times, pending = 0;
    DECLARE_MULTI_VALUE_STATS_VARS()
    WC_DECLARE_ARRAY(digest, byte, BENCH_MAX_PENDING,
                     WC_SHA3_384_DIGEST_SIZE, HEAP_HINT);

    bench_stats_prepare();

    WC_CALLOC_ARRAY(hash, wc_Sha3, BENCH_MAX_PENDING,
                     sizeof(wc_Sha3), HEAP_HINT);
    WC_ALLOC_ARRAY(digest, byte, BENCH_MAX_PENDING,
                  WC_SHA3_384_DIGEST_SIZE, HEAP_HINT);

    if (digest_stream) {
        /* init keys */
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            ret = wc_InitSha3_384(hash[i], HEAP_HINT,
                useDeviceID ? devId : INVALID_DEVID);
            if (ret != 0) {
                printf("InitSha3_384 failed, ret = %d\n", ret);
                goto exit;
            }
        }

        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks || pending > 0; ) {
                bench_async_poll(&pending);

                /* while free pending slots in queue, submit ops */
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_Sha3_384_Update(hash[i], bench_plain,
                            bench_size);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0,
                                                &times, &pending)) {
                            goto exit_sha3_384;
                        }
                    }
                } /* for i */
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;

            times = 0;
            do {
                bench_async_poll(&pending);
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_Sha3_384_Final(hash[i], digest[i]);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0,
                                                &times, &pending)) {
                            goto exit_sha3_384;
                        }
                    }
                } /* for i */
            } while (pending > 0);
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
    else {
        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks; times++) {
                ret = wc_InitSha3_384(hash[0], HEAP_HINT,
                    useDeviceID ? devId : INVALID_DEVID);
                if (ret == 0)
                    ret = wc_Sha3_384_Update(hash[0], bench_plain, bench_size);
                if (ret == 0)
                    ret = wc_Sha3_384_Final(hash[0], digest[0]);
                if (ret != 0)
                    goto exit_sha3_384;
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
exit_sha3_384:
    bench_stats_sym_finish("SHA3-384", useDeviceID, count, bench_size,
                           start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

exit:

    if (WC_ARRAY_OK(hash)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_Sha3_384_Free(hash[i]);
        }
        WC_FREE_ARRAY(hash, BENCH_MAX_PENDING, HEAP_HINT);
    }
    WC_FREE_ARRAY(digest, BENCH_MAX_PENDING, HEAP_HINT);
}
#endif /* WOLFSSL_NOSHA3_384 */

#ifndef WOLFSSL_NOSHA3_512
void bench_sha3_512(int useDeviceID)
{
    WC_DECLARE_ARRAY(hash, wc_Sha3, BENCH_MAX_PENDING,
                     sizeof(wc_Sha3), HEAP_HINT);
    double start;
    int    ret = 0, i, count = 0, times, pending = 0;
    DECLARE_MULTI_VALUE_STATS_VARS()
    WC_DECLARE_ARRAY(digest, byte, BENCH_MAX_PENDING,
                     WC_SHA3_512_DIGEST_SIZE, HEAP_HINT);

    bench_stats_prepare();

    WC_CALLOC_ARRAY(hash, wc_Sha3, BENCH_MAX_PENDING,
                     sizeof(wc_Sha3), HEAP_HINT);
    WC_ALLOC_ARRAY(digest, byte, BENCH_MAX_PENDING,
                  WC_SHA3_512_DIGEST_SIZE, HEAP_HINT);

    if (digest_stream) {
        /* init keys */
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            ret = wc_InitSha3_512(hash[i], HEAP_HINT,
                useDeviceID ? devId : INVALID_DEVID);
            if (ret != 0) {
                printf("InitSha3_512 failed, ret = %d\n", ret);
                goto exit;
            }
        }

        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks || pending > 0; ) {
                bench_async_poll(&pending);

                /* while free pending slots in queue, submit ops */
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_Sha3_512_Update(hash[i], bench_plain,
                            bench_size);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0,
                                                &times, &pending)) {
                            goto exit_sha3_512;
                        }
                    }
                } /* for i */
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;

            times = 0;
            do {
                bench_async_poll(&pending);
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_Sha3_512_Final(hash[i], digest[i]);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0,
                                                &times, &pending)) {
                            goto exit_sha3_512;
                        }
                    }
                } /* for i */
            } while (pending > 0);
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
    else {
        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks; times++) {
                ret = wc_InitSha3_512(hash[0], HEAP_HINT,
                    useDeviceID ? devId : INVALID_DEVID);
                if (ret == 0)
                    ret = wc_Sha3_512_Update(hash[0], bench_plain, bench_size);
                if (ret == 0)
                    ret = wc_Sha3_512_Final(hash[0], digest[0]);
                if (ret != 0)
                    goto exit_sha3_512;
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
exit_sha3_512:
    bench_stats_sym_finish("SHA3-512", useDeviceID, count, bench_size,
                           start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

exit:

    if (WC_ARRAY_OK(hash)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_Sha3_512_Free(hash[i]);
        }
        WC_FREE_ARRAY(hash, BENCH_MAX_PENDING, HEAP_HINT);
    }
    WC_FREE_ARRAY(digest, BENCH_MAX_PENDING, HEAP_HINT);
}
#endif /* WOLFSSL_NOSHA3_512 */

#ifdef WOLFSSL_SHAKE128
void bench_shake128(int useDeviceID)
{
    WC_DECLARE_ARRAY(hash, wc_Shake, BENCH_MAX_PENDING,
                     sizeof(wc_Shake), HEAP_HINT);
    double start;
    int    ret = 0, i, count = 0, times, pending = 0;
    DECLARE_MULTI_VALUE_STATS_VARS()
    WC_DECLARE_ARRAY(digest, byte, BENCH_MAX_PENDING,
                     WC_SHA3_128_BLOCK_SIZE, HEAP_HINT);

    bench_stats_prepare();

    WC_CALLOC_ARRAY(hash, wc_Shake, BENCH_MAX_PENDING,
                     sizeof(wc_Shake), HEAP_HINT);
    WC_ALLOC_ARRAY(digest, byte, BENCH_MAX_PENDING,
                  WC_SHA3_128_BLOCK_SIZE, HEAP_HINT);

    if (digest_stream) {
        /* init keys */
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            ret = wc_InitShake128(hash[i], HEAP_HINT,
                useDeviceID ? devId : INVALID_DEVID);
            if (ret != 0) {
                printf("InitShake128 failed, ret = %d\n", ret);
                goto exit;
            }
        }

        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks || pending > 0; ) {
                bench_async_poll(&pending);

                /* while free pending slots in queue, submit ops */
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_Shake128_Update(hash[i], bench_plain,
                            bench_size);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0,
                                                &times, &pending)) {
                            goto exit_shake128;
                        }
                    }
                } /* for i */
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;

            times = 0;
            do {
                bench_async_poll(&pending);
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_Shake128_Final(hash[i], digest[i],
                            WC_SHA3_128_BLOCK_SIZE);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0,
                                                &times, &pending)) {
                            goto exit_shake128;
                        }
                    }
                } /* for i */
            } while (pending > 0);
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
    else {
        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks; times++) {
                ret = wc_InitShake128(hash[0], HEAP_HINT,
                    useDeviceID ? devId : INVALID_DEVID);
                if (ret == 0)
                    ret = wc_Shake128_Update(hash[0], bench_plain, bench_size);
                if (ret == 0)
                    ret = wc_Shake128_Final(hash[0], digest[0],
                        WC_SHA3_128_BLOCK_SIZE);
                if (ret != 0)
                    goto exit_shake128;
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
exit_shake128:
    bench_stats_sym_finish("SHAKE128", useDeviceID, count, bench_size,
                           start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

exit:

    if (WC_ARRAY_OK(hash)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_Shake128_Free(hash[i]);
        }
        WC_FREE_ARRAY(hash, BENCH_MAX_PENDING, HEAP_HINT);
    }
    WC_FREE_ARRAY(digest, BENCH_MAX_PENDING, HEAP_HINT);
}
#endif /* WOLFSSL_SHAKE128 */

#ifdef WOLFSSL_SHAKE256
/* How many output bytes the SHAKE256 benchmark asks for each call.
 * Set it smaller if your hardware limits the output size. */
#ifndef BENCH_SHAKE256_XOF_SZ
    #define BENCH_SHAKE256_XOF_SZ WC_SHA3_256_BLOCK_SIZE
#endif
void bench_shake256(int useDeviceID)
{
    WC_DECLARE_ARRAY(hash, wc_Shake, BENCH_MAX_PENDING,
                     sizeof(wc_Shake), HEAP_HINT);
    double start;
    int    ret = 0, i, count = 0, times, pending = 0;
    DECLARE_MULTI_VALUE_STATS_VARS()
    WC_DECLARE_ARRAY(digest, byte, BENCH_MAX_PENDING,
                     BENCH_SHAKE256_XOF_SZ, HEAP_HINT);

    bench_stats_prepare();

    WC_CALLOC_ARRAY(hash, wc_Shake, BENCH_MAX_PENDING,
                     sizeof(wc_Shake), HEAP_HINT);
    WC_ALLOC_ARRAY(digest, byte, BENCH_MAX_PENDING,
                  BENCH_SHAKE256_XOF_SZ, HEAP_HINT);

    if (digest_stream) {
        /* init keys */
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            ret = wc_InitShake256(hash[i], HEAP_HINT,
                useDeviceID ? devId : INVALID_DEVID);
            if (ret != 0) {
                printf("InitShake256 failed, ret = %d\n", ret);
                goto exit;
            }
        }

        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks || pending > 0; ) {
                bench_async_poll(&pending);

                /* while free pending slots in queue, submit ops */
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_Shake256_Update(hash[i], bench_plain,
                            bench_size);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0,
                                                &times, &pending)) {
                            goto exit_shake256;
                        }
                    }
                } /* for i */
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;

            times = 0;
            do {
                bench_async_poll(&pending);
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                          0, &times, numBlocks, &pending)) {
                        ret = wc_Shake256_Final(hash[i], digest[i],
                            BENCH_SHAKE256_XOF_SZ);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0,
                                                &times, &pending)) {
                            goto exit_shake256;
                        }
                    }
                } /* for i */
            } while (pending > 0);
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
    else {
        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks; times++) {
                ret = wc_InitShake256(hash[0], HEAP_HINT,
                    useDeviceID ? devId : INVALID_DEVID);
                if (ret == 0)
                    ret = wc_Shake256_Update(hash[0], bench_plain, bench_size);
                if (ret == 0)
                    ret = wc_Shake256_Final(hash[0], digest[0],
                        BENCH_SHAKE256_XOF_SZ);
                if (ret != 0)
                    goto exit_shake256;
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
exit_shake256:
    bench_stats_sym_finish("SHAKE256", useDeviceID, count, bench_size,
                           start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

exit:

    if (WC_ARRAY_OK(hash)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_Shake256_Free(hash[i]);
        }
        WC_FREE_ARRAY(hash, BENCH_MAX_PENDING, HEAP_HINT);
    }
    WC_FREE_ARRAY(digest, BENCH_MAX_PENDING, HEAP_HINT);
}
#endif /* WOLFSSL_SHAKE256 */

#ifdef WOLFSSL_KMAC
/* Benchmark one KMAC variant (is256 selects KMAC256 over KMAC128). */
/* KMAC is a software-only construction (no device offload), so results are
 * always reported as a software run. */
static void bench_kmac_helper(int is256, const char* outMsg)
{
    wc_Kmac kmac;
    byte    key[32];
    byte    digest[32];
    double  start;
    int     ret = 0, i, count;
    DECLARE_MULTI_VALUE_STATS_VARS()

    XMEMSET(key, 0, sizeof(key));

    bench_stats_prepare();

    bench_stats_start(&count, &start);
    do {
#ifdef WOLFSSL_KMAC128
        if (!is256) {
            ret = wc_InitKmac128(&kmac, key, (word32)sizeof(key), NULL, 0,
                HEAP_HINT, INVALID_DEVID);
        }
#endif
#ifdef WOLFSSL_KMAC256
        if (is256) {
            ret = wc_InitKmac256(&kmac, key, (word32)sizeof(key), NULL, 0,
                HEAP_HINT, INVALID_DEVID);
        }
#endif
        if (ret != 0) {
            printf("InitKmac failed, ret = %d\n", ret);
            return;
        }

        for (i = 0; i < numBlocks; i++) {
#ifdef WOLFSSL_KMAC128
            if (!is256) {
                ret = wc_Kmac128_Update(&kmac, bench_plain, bench_size);
            }
#endif
#ifdef WOLFSSL_KMAC256
            if (is256) {
                ret = wc_Kmac256_Update(&kmac, bench_plain, bench_size);
            }
#endif
            if (ret != 0) {
                printf("KmacUpdate failed, ret = %d\n", ret);
                /* Free zeroizes the key-derived state before bailing. */
#ifdef WOLFSSL_KMAC128
                if (!is256) {
                    wc_Kmac128_Free(&kmac);
                }
#endif
#ifdef WOLFSSL_KMAC256
                if (is256) {
                    wc_Kmac256_Free(&kmac);
                }
#endif
                return;
            }
            RECORD_MULTI_VALUE_STATS();
        }
#ifdef WOLFSSL_KMAC128
        if (!is256) {
            ret = wc_Kmac128_Final(&kmac, digest, (word32)sizeof(digest));
            /* Free zeroizes the key-derived state. */
            wc_Kmac128_Free(&kmac);
        }
#endif
#ifdef WOLFSSL_KMAC256
        if (is256) {
            ret = wc_Kmac256_Final(&kmac, digest, (word32)sizeof(digest));
            wc_Kmac256_Free(&kmac);
        }
#endif
        if (ret != 0) {
            printf("KmacFinal failed, ret = %d\n", ret);
            return;
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_sym_finish(outMsg, 0, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
}

void bench_kmac(int useDeviceID)
{
#ifdef WOLFSSL_KMAC128
    bench_kmac_helper(0, "KMAC128");
#endif
#ifdef WOLFSSL_KMAC256
    bench_kmac_helper(1, "KMAC256");
#endif
    (void)useDeviceID;
}
#endif /* WOLFSSL_KMAC */

#if defined(WOLFSSL_CSHAKE128) || defined(WOLFSSL_CSHAKE256)
/* Benchmark one cSHAKE variant (is256 selects cSHAKE256 over cSHAKE128). */
static void bench_cshake_helper(int is256, const char* outMsg)
{
    wc_Cshake cshake;
    static const byte custom[15] = {
        'E', 'm', 'a', 'i', 'l', ' ', 'S', 'i',
        'g', 'n', 'a', 't', 'u', 'r', 'e'
    };
    byte   digest[32];
    double start;
    int    ret = 0, i, count;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    bench_stats_start(&count, &start);
    do {
#ifdef WOLFSSL_CSHAKE128
        if (!is256) {
            ret = wc_InitCshake128(&cshake, NULL, 0, custom,
                (word32)sizeof(custom), HEAP_HINT, INVALID_DEVID);
        }
#endif
#ifdef WOLFSSL_CSHAKE256
        if (is256) {
            ret = wc_InitCshake256(&cshake, NULL, 0, custom,
                (word32)sizeof(custom), HEAP_HINT, INVALID_DEVID);
        }
#endif
        if (ret != 0) {
            printf("InitCshake failed, ret = %d\n", ret);
            return;
        }

        for (i = 0; i < numBlocks; i++) {
#ifdef WOLFSSL_CSHAKE128
            if (!is256) {
                ret = wc_Cshake128_Update(&cshake, bench_plain, bench_size);
            }
#endif
#ifdef WOLFSSL_CSHAKE256
            if (is256) {
                ret = wc_Cshake256_Update(&cshake, bench_plain, bench_size);
            }
#endif
            if (ret != 0) {
                printf("CshakeUpdate failed, ret = %d\n", ret);
                /* Free zeroizes the absorbed state before bailing. */
#ifdef WOLFSSL_CSHAKE128
                if (!is256) {
                    wc_Cshake128_Free(&cshake);
                }
#endif
#ifdef WOLFSSL_CSHAKE256
                if (is256) {
                    wc_Cshake256_Free(&cshake);
                }
#endif
                return;
            }
            RECORD_MULTI_VALUE_STATS();
        }
#ifdef WOLFSSL_CSHAKE128
        if (!is256) {
            ret = wc_Cshake128_Final(&cshake, digest, (word32)sizeof(digest));
            wc_Cshake128_Free(&cshake);
        }
#endif
#ifdef WOLFSSL_CSHAKE256
        if (is256) {
            ret = wc_Cshake256_Final(&cshake, digest, (word32)sizeof(digest));
            wc_Cshake256_Free(&cshake);
        }
#endif
        if (ret != 0) {
            printf("CshakeFinal failed, ret = %d\n", ret);
            return;
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_sym_finish(outMsg, 0, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
}

void bench_cshake(int useDeviceID)
{
#ifdef WOLFSSL_CSHAKE128
    bench_cshake_helper(0, "CSHAKE128");
#endif
#ifdef WOLFSSL_CSHAKE256
    bench_cshake_helper(1, "CSHAKE256");
#endif
    (void)useDeviceID;
}
#endif /* WOLFSSL_CSHAKE128 || WOLFSSL_CSHAKE256 */
#endif

#ifdef WOLFSSL_SM3
void bench_sm3(int useDeviceID)
{
    WC_DECLARE_ARRAY(hash, wc_Sm3, BENCH_MAX_PENDING,
                     sizeof(wc_Sm3), HEAP_HINT);
    double start;
    int    ret = 0, i, count = 0, times, pending = 0;
    DECLARE_MULTI_VALUE_STATS_VARS()
    WC_DECLARE_ARRAY(digest, byte, BENCH_MAX_PENDING, WC_SM3_DIGEST_SIZE,
        HEAP_HINT);

    bench_stats_prepare();

    WC_CALLOC_ARRAY(hash, wc_Sm3, BENCH_MAX_PENDING,
                     sizeof(wc_Sm3), HEAP_HINT);
    WC_ALLOC_ARRAY(digest, byte, BENCH_MAX_PENDING, WC_SM3_DIGEST_SIZE,
        HEAP_HINT);

    if (digest_stream) {
        /* init keys */
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            ret = wc_InitSm3(hash[i], HEAP_HINT,
                useDeviceID ? devId: INVALID_DEVID);
            if (ret != 0) {
                printf("InitSm3 failed, ret = %d\n", ret);
                goto exit;
            }
        }

        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks || pending > 0; ) {
                bench_async_poll(&pending);

                /* while free pending slots in queue, submit ops */
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                              0, &times, numBlocks, &pending)) {
                        ret = wc_Sm3Update(hash[i], bench_plain,
                            bench_size);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0, &times, &pending)) {
                            goto exit_sm3;
                        }
                    }
                } /* for i */
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;

            times = 0;
            do {
                bench_async_poll(&pending);
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(hash[i]),
                                              0, &times, numBlocks, &pending)) {
                        ret = wc_Sm3Final(hash[i], digest[i]);
                        if (!bench_async_handle(&ret,
                            BENCH_ASYNC_GET_DEV(hash[i]), 0, &times, &pending)) {
                            goto exit_sm3;
                        }
                    }
                } /* for i */
            } while (pending > 0);
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
    else {
        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks; times++) {
                ret = wc_InitSm3(hash[0], HEAP_HINT,
                    useDeviceID ? devId: INVALID_DEVID);
                if (ret == 0)
                    ret = wc_Sm3Update(hash[0], bench_plain, bench_size);
                if (ret == 0)
                    ret = wc_Sm3Final(hash[0], digest[0]);
                if (ret != 0)
                    goto exit_sm3;
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
exit_sm3:
    bench_stats_sym_finish("SM3", useDeviceID, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

exit:

    if (WC_ARRAY_OK(hash)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_Sm3Free(hash[i]);
        }
        WC_FREE_ARRAY(hash, BENCH_MAX_PENDING, HEAP_HINT);
    }
    WC_FREE_ARRAY(digest, BENCH_MAX_PENDING, HEAP_HINT);
}
#endif


#ifdef WOLFSSL_RIPEMD
void bench_ripemd(void)
{
    RipeMd hash;
    byte   digest[RIPEMD_DIGEST_SIZE];
    double start;
    int    i, count, ret = 0;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    if (digest_stream) {
        ret = wc_InitRipeMd(&hash);
        if (ret != 0) {
            printf("wc_InitRipeMd failed, retval %d\n", ret);
            return;
        }

        bench_stats_start(&count, &start);
        do {
            for (i = 0; i < numBlocks; i++) {
                ret = wc_RipeMdUpdate(&hash, bench_plain, bench_size);
                if (ret != 0) {
                    printf("wc_RipeMdUpdate failed, retval %d\n", ret);
                    return;
                }
                RECORD_MULTI_VALUE_STATS();
            }
            ret = wc_RipeMdFinal(&hash, digest);
            if (ret != 0) {
                printf("wc_RipeMdFinal failed, retval %d\n", ret);
                return;
            }

            count += i;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
    else {
        bench_stats_start(&count, &start);
        do {
            for (i = 0; i < numBlocks; i++) {
                ret = wc_InitRipeMd(&hash);
                if (ret != 0) {
                    printf("wc_InitRipeMd failed, retval %d\n", ret);
                    return;
                }
                ret = wc_RipeMdUpdate(&hash, bench_plain, bench_size);
                if (ret != 0) {
                    printf("wc_RipeMdUpdate failed, retval %d\n", ret);
                    return;
                }
                ret = wc_RipeMdFinal(&hash, digest);
                if (ret != 0) {
                    printf("wc_RipeMdFinal failed, retval %d\n", ret);
                    return;
                }
                RECORD_MULTI_VALUE_STATS();
            }
            count += i;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
    bench_stats_sym_finish("RIPEMD", 0, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    return;
}
#endif


#ifdef HAVE_BLAKE2B
void bench_blake2b(void)
{
    Blake2b b2b;
    byte    digest[64];
    double  start;
    int     ret = 0, i, count;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    if (digest_stream) {
        ret = wc_InitBlake2b(&b2b, 64);
        if (ret != 0) {
            printf("InitBlake2b failed, ret = %d\n", ret);
            return;
        }

        bench_stats_start(&count, &start);
        do {
            for (i = 0; i < numBlocks; i++) {
                ret = wc_Blake2bUpdate(&b2b, bench_plain, bench_size);
                if (ret != 0) {
                    printf("Blake2bUpdate failed, ret = %d\n", ret);
                    return;
                }
                RECORD_MULTI_VALUE_STATS();
            }
            ret = wc_Blake2bFinal(&b2b, digest, 64);
            if (ret != 0) {
                printf("Blake2bFinal failed, ret = %d\n", ret);
                return;
            }
            count += i;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
    else {
        bench_stats_start(&count, &start);
        do {
            for (i = 0; i < numBlocks; i++) {
                ret = wc_InitBlake2b(&b2b, 64);
                if (ret != 0) {
                    printf("InitBlake2b failed, ret = %d\n", ret);
                    return;
                }
                ret = wc_Blake2bUpdate(&b2b, bench_plain, bench_size);
                if (ret != 0) {
                    printf("Blake2bUpdate failed, ret = %d\n", ret);
                    return;
                }
                ret = wc_Blake2bFinal(&b2b, digest, 64);
                if (ret != 0) {
                    printf("Blake2bFinal failed, ret = %d\n", ret);
                    return;
                }
                RECORD_MULTI_VALUE_STATS();
            }
            count += i;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
    bench_stats_sym_finish("BLAKE2b", 0, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
}
#endif

#if defined(HAVE_BLAKE2S)
void bench_blake2s(void)
{
    Blake2s b2s;
    byte    digest[32];
    double  start;
    int     ret = 0, i, count;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    if (digest_stream) {
        ret = wc_InitBlake2s(&b2s, 32);
        if (ret != 0) {
            printf("InitBlake2s failed, ret = %d\n", ret);
            return;
        }

        bench_stats_start(&count, &start);
        do {
            for (i = 0; i < numBlocks; i++) {
                ret = wc_Blake2sUpdate(&b2s, bench_plain, bench_size);
                if (ret != 0) {
                    printf("Blake2sUpdate failed, ret = %d\n", ret);
                    return;
                }
                RECORD_MULTI_VALUE_STATS();
            }
            ret = wc_Blake2sFinal(&b2s, digest, 32);
            if (ret != 0) {
                printf("Blake2sFinal failed, ret = %d\n", ret);
                return;
            }
            count += i;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
    else {
        bench_stats_start(&count, &start);
        do {
            for (i = 0; i < numBlocks; i++) {
                ret = wc_InitBlake2s(&b2s, 32);
                if (ret != 0) {
                    printf("InitBlake2b failed, ret = %d\n", ret);
                    return;
                }
                ret = wc_Blake2sUpdate(&b2s, bench_plain, bench_size);
                if (ret != 0) {
                    printf("Blake2bUpdate failed, ret = %d\n", ret);
                    return;
                }
                ret = wc_Blake2sFinal(&b2s, digest, 32);
                if (ret != 0) {
                    printf("Blake2sFinal failed, ret = %d\n", ret);
                    return;
                }
                RECORD_MULTI_VALUE_STATS();
            }
            count += i;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
    bench_stats_sym_finish("BLAKE2s", 0, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
}
#endif

#ifdef HAVE_ASCON
void bench_ascon_hash(void)
{
    wc_AsconHash256 ascon;
    byte    digest[ASCON_HASH256_SZ];
    double  start;
    int     ret = 0, i, count;

    bench_stats_prepare();

    if (digest_stream) {
        ret = wc_AsconHash256_Init(&ascon);
        if (ret != 0) {
            printf("wc_AsconHash256_Init failed, ret = %d\n", ret);
            return;
        }

        bench_stats_start(&count, &start);
        do {
            for (i = 0; i < numBlocks; i++) {
                ret = wc_AsconHash256_Update(&ascon, bench_plain, bench_size);
                if (ret != 0) {
                    printf("wc_AsconHash256_Update failed, ret = %d\n", ret);
                    return;
                }
            }
            ret = wc_AsconHash256_Final(&ascon, digest);
            if (ret != 0) {
                printf("wc_AsconHash256_Final failed, ret = %d\n", ret);
                return;
            }
            count += i;
        } while (bench_stats_check(start));
    }
    else {
        bench_stats_start(&count, &start);
        do {
            for (i = 0; i < numBlocks; i++) {
                ret = wc_AsconHash256_Init(&ascon);
                if (ret != 0) {
                    printf("wc_AsconHash256_Init failed, ret = %d\n", ret);
                    return;
                }
                ret = wc_AsconHash256_Update(&ascon, bench_plain, bench_size);
                if (ret != 0) {
                    printf("wc_AsconHash256_Update failed, ret = %d\n", ret);
                    return;
                }
                ret = wc_AsconHash256_Final(&ascon, digest);
                if (ret != 0) {
                    printf("wc_AsconHash256_Final failed, ret = %d\n", ret);
                    return;
                }
            }
            count += i;
        } while (bench_stats_check(start));
    }
    bench_stats_sym_finish("ASCON hash", 0, count, bench_size, start, ret);
}
#endif

#ifdef WOLFSSL_CMAC

#if defined(WOLFSSL_AES_128) || defined(WOLFSSL_AES_256)
static void bench_cmac_helper(word32 keySz, const char* outMsg, int useDeviceID)
{
    Cmac    cmac;
    byte    digest[WC_AES_BLOCK_SIZE];
    word32  digestSz = sizeof(digest);
    double  start;
    int     ret, i, count;
    DECLARE_MULTI_VALUE_STATS_VARS()
#ifdef WOLFSSL_SECO_CAAM
    unsigned int keyID;
    int keyGroup = 1; /* group one was chosen arbitrarily */
    int keyInfo = CAAM_KEY_TRANSIENT;
    int keyType = CAAM_KEYTYPE_AES128;
    byte pubKey[AES_256_KEY_SIZE];

    if (keySz == AES_256_KEY_SIZE) {
        keyType = CAAM_KEYTYPE_AES256;
    }

    if (useDeviceID &&
            wc_SECO_GenerateKey(CAAM_GENERATE_KEY, keyGroup, pubKey, 0, keyType,
            keyInfo, &keyID) != 0) {
        printf("Error generating key in hsm\n");
        return;
    }
#endif
    (void)useDeviceID;

    bench_stats_prepare();

    bench_stats_start(&count, &start);
    do {
    #ifdef HAVE_FIPS
        ret = wc_InitCmac(&cmac, bench_key, keySz, WC_CMAC_AES, NULL);
    #else
        ret = bench_CmacInit(&cmac, bench_key, keySz, WC_CMAC_AES, NULL,
            HEAP_HINT, useDeviceID ? devId : INVALID_DEVID);
    #endif
        if (ret != 0) {
            printf("InitCmac failed, ret = %d\n", ret);
            return;
        }
    #ifdef WOLFSSL_SECO_CAAM
        if (useDeviceID) {
            wc_SECO_CMACSetKeyID(&cmac, keyID);
        }
    #endif

        for (i = 0; i < numBlocks; i++) {
            ret = wc_CmacUpdate(&cmac, bench_plain, bench_size);
            if (ret != 0) {
                printf("CmacUpdate failed, ret = %d\n", ret);
                return;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        /* Note: final force zero's the Cmac struct */
        ret = wc_CmacFinal(&cmac, digest, &digestSz);
        if (ret != 0) {
            printf("CmacFinal failed, ret = %d\n", ret);
            return;
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_sym_finish(outMsg, useDeviceID, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
}
#endif

void bench_cmac(int useDeviceID)
{
#ifdef WOLFSSL_AES_128
    bench_cmac_helper(16, "AES-128-CMAC", useDeviceID);
#endif
#ifdef WOLFSSL_AES_256
    bench_cmac_helper(32, "AES-256-CMAC", useDeviceID);
#endif
    (void)useDeviceID;
}
#endif /* WOLFSSL_CMAC */

#ifdef HAVE_SCRYPT

#ifdef WOLFSSL_KERNEL_MODE
    #error wc_scrypt benchmarking with cost 14 is not kernel-compatible (requires 16 MB contiguous allocation)
#endif

void bench_scrypt(void)
{
    byte   derived[64];
    double start;
    int    ret, i, count;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < scryptCnt; i++) {
            ret = wc_scrypt(derived, (byte*)"pleaseletmein", 13,
                            (byte*)"SodiumChloride", 14, 14, 8, 1,
                            sizeof(derived));
            if (ret != 0) {
                printf("scrypt failed, ret = %d\n", ret);
                goto exit;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

exit:
    bench_stats_asym_finish("scrypt", 17, "", 0, count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
}

#endif /* HAVE_SCRYPT */

#ifdef HAVE_ARGON2

/* RFC 9106 section 4 second recommended option: t=3, p=4, m=2^16 KiB (64 MiB).
 * That much memory is out of reach on the targets BENCH_EMBEDDED describes,
 * and a 64 MiB contiguous allocation cannot be satisfied by a kernel
 * allocator at all - four times the size that already makes scrypt cost 14
 * kernel-incompatible above. Both benchmark a small configuration instead;
 * the number it produces is not comparable with the recommended one. */
#ifndef BENCH_ARGON2_MEM
    #if defined(BENCH_EMBEDDED) || defined(WOLFSSL_KERNEL_MODE)
        #define BENCH_ARGON2_MEM 32
    #else
        #define BENCH_ARGON2_MEM 65536
    #endif
#endif

void bench_argon2(void)
{
    byte   derived[32];
    double start;
    int    ret = 0, i, count;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < argon2Cnt; i++) {
            ret = wc_Argon2(WC_ARGON2_ID, derived, sizeof(derived),
                            (byte*)"pleaseletmein", 13,
                            (byte*)"SodiumChloride", 14,
                            4, BENCH_ARGON2_MEM, 3);
            if (ret != 0) {
                printf("argon2 failed, ret = %d\n", ret);
                goto exit;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

exit:
    bench_stats_asym_finish("argon2", 17, "", 0, count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
}

#endif /* HAVE_ARGON2 */

#ifndef NO_HMAC

static void bench_hmac(int useDeviceID, int type, int digestSz,
                       const byte* key, word32 keySz, const char* label)
{
    WC_DECLARE_ARRAY(hmac, Hmac, BENCH_MAX_PENDING,
                     sizeof(Hmac), HEAP_HINT);
    double start;
    int    ret = 0, i, count = 0, times, pending = 0;
    DECLARE_MULTI_VALUE_STATS_VARS()
#ifdef WOLFSSL_ASYNC_CRYPT
    WC_DECLARE_ARRAY(digest, byte, BENCH_MAX_PENDING,
                     WC_MAX_DIGEST_SIZE, HEAP_HINT);
    WC_ALLOC_ARRAY(digest, byte, BENCH_MAX_PENDING,
                  WC_MAX_DIGEST_SIZE, HEAP_HINT);
#else
    byte digest[BENCH_MAX_PENDING][WC_MAX_DIGEST_SIZE];
#endif

    (void)digestSz;

    bench_stats_prepare();

    WC_CALLOC_ARRAY(hmac, Hmac, BENCH_MAX_PENDING,
                     sizeof(Hmac), HEAP_HINT);

    /* init keys */
    for (i = 0; i < BENCH_MAX_PENDING; i++) {
        ret = wc_HmacInit(hmac[i], HEAP_HINT,
                useDeviceID ? devId : INVALID_DEVID);
        if (ret != 0) {
            printf("wc_HmacInit failed for %s, ret = %d\n", label, ret);
            goto exit;
        }

        ret = wc_HmacSetKey(hmac[i], type, key, keySz);
        if (ret != 0) {
            printf("wc_HmacSetKey failed for %s, ret = %d\n", label, ret);
            goto exit;
        }
    }

    if (mac_stream) {
        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks || pending > 0; ) {
                bench_async_poll(&pending);

                /* while free pending slots in queue, submit ops */
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret,
                                          BENCH_ASYNC_GET_DEV(hmac[i]), 0,
                                          &times, numBlocks, &pending)) {
                        ret = wc_HmacUpdate(hmac[i], bench_plain, bench_size);
                        if (!bench_async_handle(&ret,
                                                BENCH_ASYNC_GET_DEV(hmac[i]),
                                                0, &times, &pending)) {
                            goto exit_hmac;
                        }
                    }
                } /* for i */
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;

            times = 0;
            do {
                bench_async_poll(&pending);

                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret,
                                          BENCH_ASYNC_GET_DEV(hmac[i]), 0,
                                          &times, numBlocks, &pending)) {
                        ret = wc_HmacFinal(hmac[i], digest[i]);
                        if (!bench_async_handle(&ret,
                                                BENCH_ASYNC_GET_DEV(hmac[i]),
                                                0, &times, &pending)) {
                            goto exit_hmac;
                        }
                    }
                } /* for i */
            } while (pending > 0);
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }
    else {
        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < numBlocks || pending > 0; ) {
                bench_async_poll(&pending);

                /* while free pending slots in queue, submit ops */
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret,
                                          BENCH_ASYNC_GET_DEV(hmac[i]), 0,
                                          &times, numBlocks, &pending)) {
                        ret = wc_HmacUpdate(hmac[i], bench_plain, bench_size);
                        if (!bench_async_handle(&ret,
                                                BENCH_ASYNC_GET_DEV(hmac[i]),
                                                0, &times, &pending)) {
                            goto exit_hmac;
                        }
                    }
                    if (bench_async_check(&ret,
                                          BENCH_ASYNC_GET_DEV(hmac[i]), 0,
                                          &times, numBlocks, &pending)) {
                        ret = wc_HmacFinal(hmac[i], digest[i]);
                        if (!bench_async_handle(&ret,
                                                BENCH_ASYNC_GET_DEV(hmac[i]),
                                                0, &times, &pending)) {
                            goto exit_hmac;
                        }
                    }
                } /* for i */
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );
    }

exit_hmac:
    bench_stats_sym_finish(label, useDeviceID, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

exit:

    for (i = 0; i < BENCH_MAX_PENDING; i++) {
        wc_HmacFree(hmac[i]);
    }

    WC_FREE_ARRAY(hmac, BENCH_MAX_PENDING, HEAP_HINT);
#ifdef WOLFSSL_ASYNC_CRYPT
    WC_FREE_ARRAY(digest, BENCH_MAX_PENDING, HEAP_HINT);
#endif
}

#ifndef NO_MD5

void bench_hmac_md5(int useDeviceID)
{
    WOLFSSL_SMALL_STACK_STATIC const byte key[] = {
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b };

    bench_hmac(useDeviceID, WC_MD5, WC_MD5_DIGEST_SIZE, key, sizeof(key),
               "HMAC-MD5");
}

#endif /* NO_MD5 */

#ifndef NO_SHA

void bench_hmac_sha(int useDeviceID)
{
    WOLFSSL_SMALL_STACK_STATIC const byte key[] = {
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b };

    bench_hmac(useDeviceID, WC_SHA, WC_SHA_DIGEST_SIZE, key, sizeof(key),
               "HMAC-SHA");
}

#endif /* NO_SHA */

#ifdef WOLFSSL_SHA224

void bench_hmac_sha224(int useDeviceID)
{
    WOLFSSL_SMALL_STACK_STATIC const byte key[] = {
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b };

    bench_hmac(useDeviceID, WC_SHA224,
               WC_SHA224_DIGEST_SIZE, key, sizeof(key),
               "HMAC-SHA224");
}

#endif /* WOLFSSL_SHA224 */

#ifndef NO_SHA256

void bench_hmac_sha256(int useDeviceID)
{
    WOLFSSL_SMALL_STACK_STATIC const byte key[] = {
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b };

    bench_hmac(useDeviceID, WC_SHA256, WC_SHA256_DIGEST_SIZE, key, sizeof(key),
               "HMAC-SHA256");
}

#endif /* NO_SHA256 */

#ifdef WOLFSSL_SHA384

void bench_hmac_sha384(int useDeviceID)
{
    WOLFSSL_SMALL_STACK_STATIC const byte key[] = {
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b };

    bench_hmac(useDeviceID, WC_SHA384, WC_SHA384_DIGEST_SIZE, key, sizeof(key),
               "HMAC-SHA384");
}

#endif /* WOLFSSL_SHA384 */

#ifdef WOLFSSL_SHA512

void bench_hmac_sha512(int useDeviceID)
{
    WOLFSSL_SMALL_STACK_STATIC const byte key[] = {
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b };

    bench_hmac(useDeviceID, WC_SHA512, WC_SHA512_DIGEST_SIZE, key, sizeof(key),
               "HMAC-SHA512");
}

#endif /* WOLFSSL_SHA512 */

#ifdef WOLFSSL_SHA3
#ifndef WOLFSSL_NOSHA3_256
void bench_hmac_sha3_256(int useDeviceID)
{
    WOLFSSL_SMALL_STACK_STATIC const byte key[] = {
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b };

    bench_hmac(useDeviceID, WC_SHA3_256, WC_SHA3_256_DIGEST_SIZE, key,
               sizeof(key), "HMAC-SHA3-256");
}
#endif /* !WOLFSSL_NOSHA3_256 */

#ifndef WOLFSSL_NOSHA3_384
void bench_hmac_sha3_384(int useDeviceID)
{
    WOLFSSL_SMALL_STACK_STATIC const byte key[] = {
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b };

    bench_hmac(useDeviceID, WC_SHA3_384, WC_SHA3_384_DIGEST_SIZE, key,
               sizeof(key), "HMAC-SHA3-384");
}
#endif /* !WOLFSSL_NOSHA3_384 */

#ifndef WOLFSSL_NOSHA3_512
void bench_hmac_sha3_512(int useDeviceID)
{
    WOLFSSL_SMALL_STACK_STATIC const byte key[] = {
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                   0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b };

    bench_hmac(useDeviceID, WC_SHA3_512, WC_SHA3_512_DIGEST_SIZE, key,
               sizeof(key), "HMAC-SHA3-512");
}
#endif /* !WOLFSSL_NOSHA3_512 */
#endif /* WOLFSSL_SHA3 */

#if !defined(NO_PWDBASED) && defined(HAVE_PBKDF2)
void bench_pbkdf2(void)
{
    double start;
    int    ret = 0, count = 0;
    const char* passwd32 = "passwordpasswordpasswordpassword";
    WOLFSSL_SMALL_STACK_STATIC const byte salt32[] = {
                            0x78, 0x57, 0x8E, 0x5a, 0x5d, 0x63, 0xcb, 0x06,
                            0x78, 0x57, 0x8E, 0x5a, 0x5d, 0x63, 0xcb, 0x06,
                            0x78, 0x57, 0x8E, 0x5a, 0x5d, 0x63, 0xcb, 0x06,
                            0x78, 0x57, 0x8E, 0x5a, 0x5d, 0x63, 0xcb, 0x06 };
    byte derived[32];
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    bench_stats_start(&count, &start);
    PRIVATE_KEY_UNLOCK();
    do {
        ret = wc_PBKDF2(derived, (const byte*)passwd32, (int)XSTRLEN(passwd32),
            salt32, (int)sizeof(salt32), 1000, 32, WC_SHA256);
        count++;
        RECORD_MULTI_VALUE_STATS();
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );
    PRIVATE_KEY_LOCK();

    bench_stats_sym_finish("PBKDF2", 32, count, 32, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
}
#endif /* !NO_PWDBASED && HAVE_PBKDF2 */

#endif /* NO_HMAC */

#ifdef WOLFSSL_SIPHASH
void bench_siphash(void)
{
    double start;
    int    ret = 0, count;
    const char* passwd16 = "passwordpassword";
    byte out[16];
    int    i;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            ret = wc_SipHash((const byte*)passwd16, bench_plain, bench_size,
                out, 8);
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_sym_finish("SipHash-8", 1, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    RESET_MULTI_VALUE_STATS_VARS();

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < numBlocks; i++) {
            ret = wc_SipHash((const byte*)passwd16, bench_plain, bench_size,
                out, 16);
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_sym_finish("SipHash-16", 1, count, bench_size, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
}
#endif

#ifdef WC_SRTP_KDF
void bench_srtpkdf(void)
{
    double start;
    int count;
    int ret = 0;
    byte keyE[32];
    byte keyA[20];
    byte keyS[14];
    const byte *key = bench_key_buf;
    const byte salt[14] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                           0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e };
    const byte idx[6] = { 0x55, 0xAA, 0x55, 0xAA, 0x55, 0xAA };
    int kdrIdx = 0;
    int i;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    bench_stats_start(&count, &start);
    PRIVATE_KEY_UNLOCK();
    do {
        for (i = 0; i < numBlocks * 1000; i++) {
            ret = wc_SRTP_KDF(key, AES_128_KEY_SIZE, salt, sizeof(salt),
                kdrIdx, idx, keyE, AES_128_KEY_SIZE, keyA, sizeof(keyA),
                keyS, sizeof(keyS));
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );
    PRIVATE_KEY_LOCK();
    bench_stats_asym_finish("KDF", 128, "SRTP", 0, count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    RESET_MULTI_VALUE_STATS_VARS();

    bench_stats_start(&count, &start);
    PRIVATE_KEY_UNLOCK();
    do {
        for (i = 0; i < numBlocks * 1000; i++) {
            ret = wc_SRTP_KDF(key, AES_256_KEY_SIZE, salt, sizeof(salt),
                kdrIdx, idx, keyE, AES_256_KEY_SIZE, keyA, sizeof(keyA),
                keyS, sizeof(keyS));
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );
    PRIVATE_KEY_LOCK();
    bench_stats_asym_finish("KDF", 256, "SRTP", 0, count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    RESET_MULTI_VALUE_STATS_VARS();

    bench_stats_start(&count, &start);
    PRIVATE_KEY_UNLOCK();
    do {
        for (i = 0; i < numBlocks * 1000; i++) {
            ret = wc_SRTCP_KDF(key, AES_128_KEY_SIZE, salt, sizeof(salt),
                kdrIdx, idx, keyE, AES_128_KEY_SIZE, keyA, sizeof(keyA),
                keyS, sizeof(keyS));
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );
    PRIVATE_KEY_LOCK();
    bench_stats_asym_finish("KDF", 128, "SRTCP", 0, count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    RESET_MULTI_VALUE_STATS_VARS();

    bench_stats_start(&count, &start);
    PRIVATE_KEY_UNLOCK();
    do {
        for (i = 0; i < numBlocks * 1000; i++) {
            ret = wc_SRTCP_KDF(key, AES_256_KEY_SIZE, salt, sizeof(salt),
                kdrIdx, idx, keyE, AES_256_KEY_SIZE, keyA, sizeof(keyA),
                keyS, sizeof(keyS));
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );
    PRIVATE_KEY_LOCK();
    bench_stats_asym_finish("KDF", 256, "SRTCP", 0, count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

}
#endif

#if !defined(NO_RSA) && !defined(WC_NO_RNG)

#if defined(WOLFSSL_KEY_GEN) && !defined(WOLFSSL_RSA_PUBLIC_ONLY)
static void bench_rsaKeyGen_helper(int useDeviceID, word32 keySz)
{
    WC_DECLARE_ARRAY(genKey, RsaKey, BENCH_MAX_PENDING,
                     sizeof(RsaKey), HEAP_HINT);
    double start = 0;
    int    ret = 0, i, count = 0, times, pending = 0;
    const long rsa_e_val = WC_RSA_EXPONENT;
    const char**desc = bench_desc_words[lng_index];
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    WC_CALLOC_ARRAY(genKey, RsaKey, BENCH_MAX_PENDING,
                     sizeof(RsaKey), HEAP_HINT);

    bench_stats_start(&count, &start);
    do {
        /* while free pending slots in queue, submit ops */
        for (times = 0; times < genTimes || pending > 0; ) {
            bench_async_poll(&pending);

            for (i = 0; i < BENCH_MAX_PENDING; i++) {
                if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(genKey[i]),
                                      0, &times, genTimes, &pending)) {
                    wc_FreeRsaKey(genKey[i]);
                    ret = wc_InitRsaKey_ex(genKey[i], HEAP_HINT, devId);
                    if (ret < 0) {
                        goto exit;
                    }

                    ret = wc_MakeRsaKey(genKey[i], (int)keySz, rsa_e_val,
                                        &gRng);
                    if (!bench_async_handle(&ret,
                        BENCH_ASYNC_GET_DEV(genKey[i]), 0,
                                            &times, &pending)) {
                        goto exit;
                    }
                }
            } /* for i */
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

exit:
    bench_stats_asym_finish("RSA", (int)keySz, desc[2], useDeviceID, count,
                            start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    /* cleanup */
    for (i = 0; i < BENCH_MAX_PENDING; i++) {
        wc_FreeRsaKey(genKey[i]);
    }

    WC_FREE_ARRAY(genKey, BENCH_MAX_PENDING, HEAP_HINT);
}

void bench_rsaKeyGen(int useDeviceID)
{
    int    k;

#if !defined(RSA_MAX_SIZE) || !defined(RSA_MIN_SIZE)
    static const word32  keySizes[2] = {1024, 2048 };
#elif RSA_MAX_SIZE >= 4096
    #if (!defined(WOLFSSL_SP_MATH) || defined(WOLFSSL_SP_MATH_ALL)) &&      \
        (RSA_MIN_SIZE <= 1024)
        static const word32  keySizes[4] = {1024, 2048, 3072, 4096 };
    #else
        static const word32  keySizes[3] = {2048, 3072, 4096};
    #endif
#elif RSA_MAX_SIZE >= 3072
    #if (!defined(WOLFSSL_SP_MATH) || defined(WOLFSSL_SP_MATH_ALL)) &&      \
        (RSA_MIN_SIZE <= 1024)
        static const word32  keySizes[3] = {1024, 2048, 3072 };
    #else
        static const word32  keySizes[2] = {2048, 3072 };
    #endif
#elif RSA_MAX_SIZE >= 2048
    #if (!defined(WOLFSSL_SP_MATH) || defined(WOLFSSL_SP_MATH_ALL)) &&      \
        (RSA_MIN_SIZE <= 1024)
        static const word32  keySizes[2] = {1024, 2048 };
    #else
        static const word32  keySizes[1] = {2048};
    #endif
#else
    #if (!defined(WOLFSSL_SP_MATH) || defined(WOLFSSL_SP_MATH_ALL)) &&      \
        (RSA_MIN_SIZE <= 1024)
        static const word32  keySizes[1] = {1024 };
    #else
        #error No candidate RSA key sizes to benchmark.
    #endif
#endif

    for (k = 0; k < (int)(sizeof(keySizes)/sizeof(int)); k++) {
        bench_rsaKeyGen_helper(useDeviceID, keySizes[k]);
    }
}


void bench_rsaKeyGen_size(int useDeviceID, word32 keySz)
{
    bench_rsaKeyGen_helper(useDeviceID, keySz);
}
#endif /* WOLFSSL_KEY_GEN && !WOLFSSL_RSA_PUBLIC_ONLY */

#if !defined(USE_CERT_BUFFERS_1024) && !defined(USE_CERT_BUFFERS_2048) && \
    !defined(USE_CERT_BUFFERS_3072) && !defined(USE_CERT_BUFFERS_4096)
    #if defined(WOLFSSL_MDK_SHELL)
        static char *certRSAname = "certs/rsa2048.der";
        /* set by shell command */
        static void set_Bench_RSA_File(char * cert) { certRSAname = cert ; }
    #elif defined(FREESCALE_MQX)
        static char *certRSAname = "a:\\certs\\rsa2048.der";
    #else
        static const char *certRSAname = "certs/rsa2048.der";
    #endif
#endif

#define RSA_BUF_SIZE 384  /* for up to 3072 bit */

#if defined(WOLFSSL_RSA_VERIFY_INLINE) || defined(WOLFSSL_RSA_PUBLIC_ONLY)
#if defined(USE_CERT_BUFFERS_2048)
static const unsigned char rsa_2048_sig[] = {
    0x8c, 0x9e, 0x37, 0xbf, 0xc3, 0xa6, 0xba, 0x1c,
    0x53, 0x22, 0x40, 0x4b, 0x8b, 0x0d, 0x3c, 0x0e,
    0x2e, 0x8c, 0x31, 0x2c, 0x47, 0xbf, 0x03, 0x48,
    0x18, 0x46, 0x73, 0x8d, 0xd7, 0xdd, 0x17, 0x64,
    0x0d, 0x7f, 0xdc, 0x74, 0xed, 0x80, 0xc3, 0xe8,
    0x9a, 0x18, 0x33, 0xd4, 0xe6, 0xc5, 0xe1, 0x54,
    0x75, 0xd1, 0xbb, 0x40, 0xde, 0xa8, 0xb9, 0x1b,
    0x14, 0xe8, 0xc1, 0x39, 0xeb, 0xa0, 0x69, 0x8a,
    0xc6, 0x9b, 0xef, 0x53, 0xb5, 0x23, 0x2b, 0x78,
    0x06, 0x43, 0x37, 0x11, 0x81, 0x84, 0x73, 0x33,
    0x33, 0xfe, 0xf7, 0x5d, 0x2b, 0x84, 0xd6, 0x83,
    0xd6, 0xdd, 0x55, 0x33, 0xef, 0xd1, 0xf7, 0x12,
    0xb0, 0xc2, 0x0e, 0xb1, 0x78, 0xd4, 0xa8, 0xa3,
    0x25, 0xeb, 0xed, 0x9a, 0xb3, 0xee, 0xc3, 0x7e,
    0xce, 0x13, 0x18, 0x86, 0x31, 0xe1, 0xef, 0x01,
    0x0f, 0x6e, 0x67, 0x24, 0x74, 0xbd, 0x0b, 0x7f,
    0xa9, 0xca, 0x6f, 0xaa, 0x83, 0x28, 0x90, 0x40,
    0xf1, 0xb5, 0x10, 0x0e, 0x26, 0x03, 0x05, 0x5d,
    0x87, 0xb4, 0xe0, 0x4c, 0x98, 0xd8, 0xc6, 0x42,
    0x89, 0x77, 0xeb, 0xb6, 0xd4, 0xe6, 0x26, 0xf3,
    0x31, 0x25, 0xde, 0x28, 0x38, 0x58, 0xe8, 0x2c,
    0xf4, 0x56, 0x7c, 0xb6, 0xfd, 0x99, 0xb0, 0xb0,
    0xf4, 0x83, 0xb6, 0x74, 0xa9, 0x5b, 0x9f, 0xe8,
    0xe9, 0xf1, 0xa1, 0x2a, 0xbd, 0xf6, 0x83, 0x28,
    0x09, 0xda, 0xa6, 0xd6, 0xcd, 0x61, 0x60, 0xf7,
    0x13, 0x4e, 0x46, 0x57, 0x38, 0x1e, 0x11, 0x92,
    0x6b, 0x6b, 0xcf, 0xd3, 0xf4, 0x8b, 0x66, 0x03,
    0x25, 0xa3, 0x7a, 0x2f, 0xce, 0xc1, 0x85, 0xa5,
    0x48, 0x91, 0x8a, 0xb3, 0x4f, 0x5d, 0x98, 0xb1,
    0x69, 0x58, 0x47, 0x69, 0x0c, 0x52, 0xdc, 0x42,
    0x4c, 0xef, 0xe8, 0xd4, 0x4d, 0x6a, 0x33, 0x7d,
    0x9e, 0xd2, 0x51, 0xe6, 0x41, 0xbf, 0x4f, 0xa2
};
#elif defined(USE_CERT_BUFFERS_3072)
static const unsigned char rsa_3072_sig[] = {
    0x1a, 0xd6, 0x0d, 0xfd, 0xe3, 0x41, 0x95, 0x76,
    0x27, 0x16, 0x7d, 0xc7, 0x94, 0x16, 0xca, 0xa8,
    0x26, 0x08, 0xbe, 0x78, 0x87, 0x72, 0x4c, 0xd9,
    0xa7, 0xfc, 0x33, 0x77, 0x2d, 0x53, 0x07, 0xb5,
    0x8c, 0xce, 0x48, 0x17, 0x9b, 0xff, 0x9f, 0x9b,
    0x17, 0xc4, 0xbb, 0x72, 0xed, 0xdb, 0xa0, 0x34,
    0x69, 0x5b, 0xc7, 0x4e, 0xbf, 0xec, 0x13, 0xc5,
    0x98, 0x71, 0x9a, 0x4e, 0x18, 0x0e, 0xcb, 0xe7,
    0xc6, 0xd5, 0x21, 0x31, 0x7c, 0x0d, 0xae, 0x14,
    0x2b, 0x87, 0x4f, 0x77, 0x95, 0x2e, 0x26, 0xe2,
    0x83, 0xfe, 0x49, 0x1e, 0x87, 0x19, 0x4a, 0x63,
    0x73, 0x75, 0xf1, 0xf5, 0x71, 0xd2, 0xce, 0xd4,
    0x39, 0x2b, 0xd9, 0xe0, 0x76, 0x70, 0xc8, 0xf8,
    0xed, 0xdf, 0x90, 0x57, 0x17, 0xb9, 0x16, 0xf6,
    0xe9, 0x49, 0x48, 0xce, 0x5a, 0x8b, 0xe4, 0x84,
    0x7c, 0xf3, 0x31, 0x68, 0x97, 0x45, 0x68, 0x38,
    0x50, 0x3a, 0x70, 0xbd, 0xb3, 0xd3, 0xd2, 0xe0,
    0x56, 0x5b, 0xc2, 0x0c, 0x2c, 0x10, 0x70, 0x7b,
    0xd4, 0x99, 0xf9, 0x38, 0x31, 0xb1, 0x86, 0xa0,
    0x07, 0xf1, 0xf6, 0x53, 0xb0, 0x44, 0x82, 0x40,
    0xd2, 0xab, 0x0e, 0x71, 0x5d, 0xe1, 0xea, 0x3a,
    0x77, 0xc9, 0xef, 0xfe, 0x54, 0x65, 0xa3, 0x49,
    0xfd, 0xa5, 0x33, 0xaa, 0x16, 0x1a, 0x38, 0xe7,
    0xaa, 0xb7, 0x13, 0xb2, 0x3b, 0xc7, 0x00, 0x87,
    0x12, 0xfe, 0xfd, 0xf4, 0x55, 0x6d, 0x1d, 0x4a,
    0x0e, 0xad, 0xd0, 0x4c, 0x55, 0x91, 0x60, 0xd9,
    0xef, 0x74, 0x69, 0x22, 0x8c, 0x51, 0x65, 0xc2,
    0x04, 0xac, 0xd3, 0x8d, 0xf7, 0x35, 0x29, 0x13,
    0x6d, 0x61, 0x7c, 0x39, 0x2f, 0x41, 0x4c, 0xdf,
    0x38, 0xfd, 0x1a, 0x7d, 0x42, 0xa7, 0x6f, 0x3f,
    0x3d, 0x9b, 0xd1, 0x97, 0xab, 0xc0, 0xa7, 0x28,
    0x1c, 0xc0, 0x02, 0x26, 0xeb, 0xce, 0xf9, 0xe1,
    0x34, 0x45, 0xaf, 0xbf, 0x8d, 0xb8, 0xe0, 0xff,
    0xd9, 0x6f, 0x77, 0xf3, 0xf7, 0xed, 0x6a, 0xbb,
    0x03, 0x52, 0xfb, 0x38, 0xfc, 0xea, 0x9f, 0xc9,
    0x98, 0xed, 0x21, 0x45, 0xaf, 0x43, 0x2b, 0x64,
    0x96, 0x82, 0x30, 0xe9, 0xb4, 0x36, 0x89, 0x77,
    0x07, 0x4a, 0xc6, 0x1f, 0x38, 0x7a, 0xee, 0xb6,
    0x86, 0xf6, 0x2f, 0x03, 0xec, 0xa2, 0xe5, 0x48,
    0xe5, 0x5a, 0xf5, 0x1c, 0xd2, 0xd9, 0xd8, 0x2d,
    0x9d, 0x06, 0x07, 0xc9, 0x8b, 0x5d, 0xe0, 0x0f,
    0x5e, 0x0c, 0x53, 0x27, 0xff, 0x23, 0xee, 0xca,
    0x5e, 0x4d, 0xf1, 0x95, 0x77, 0x78, 0x1f, 0xf2,
    0x44, 0x5b, 0x7d, 0x01, 0x49, 0x61, 0x6f, 0x6d,
    0xbf, 0xf5, 0x19, 0x06, 0x39, 0xe9, 0xe9, 0x29,
    0xde, 0x47, 0x5e, 0x2e, 0x1f, 0x68, 0xf4, 0x32,
    0x5e, 0xe9, 0xd0, 0xa7, 0xb4, 0x2a, 0x45, 0xdf,
    0x15, 0x7d, 0x0d, 0x5b, 0xef, 0xc6, 0x23, 0xac
};
#else
    #error Not Supported Yet!
#endif
#endif /* WOLFSSL_RSA_VERIFY_INLINE || WOLFSSL_RSA_PUBLIC_ONLY */

static void bench_rsa_helper(int useDeviceID,
                             WC_ARRAY_ARG(rsaKey,
                                          RsaKey,
                                          BENCH_MAX_PENDING,
                                          sizeof(RsaKey)),
                             word32 rsaKeySz)
{
    int         ret = 0, i, times, count = 0, pending = 0;
    word32      idx = 0;
#ifndef WOLFSSL_RSA_VERIFY_ONLY
    const char* messageStr = TEST_STRING;
    const int   len = (int)TEST_STRING_SZ;
#endif
    double      start = 0.0F;
    const char**desc = bench_desc_words[lng_index];
    DECLARE_MULTI_VALUE_STATS_VARS()
#ifndef WOLFSSL_RSA_VERIFY_ONLY
    WC_DECLARE_VAR(message, byte, TEST_STRING_SZ, HEAP_HINT);
#endif
    WC_DECLARE_HEAP_ARRAY(enc, byte, BENCH_MAX_PENDING,
                                 rsaKeySz/8, HEAP_HINT);

#if !defined(WOLFSSL_RSA_VERIFY_ONLY) || !defined(WOLFSSL_RSA_PUBLIC_ONLY)
    WC_DECLARE_HEAP_ARRAY(out, byte, BENCH_MAX_PENDING,
                                    rsaKeySz/8, HEAP_HINT);
#else
    byte* out[BENCH_MAX_PENDING];
#endif

    bench_stats_prepare();

#if !defined(WOLFSSL_RSA_VERIFY_ONLY) || !defined(WOLFSSL_RSA_PUBLIC_ONLY)
    WC_CALLOC_HEAP_ARRAY(out, byte, BENCH_MAX_PENDING,
                                    rsaKeySz/8, HEAP_HINT);
    if (out[0] == NULL) {
        ret = MEMORY_E;
        goto exit;
    }
#else
    XMEMSET(out, 0, sizeof(out));
#endif

    WC_CALLOC_HEAP_ARRAY(enc, byte, BENCH_MAX_PENDING,
                                 rsaKeySz/8, HEAP_HINT);
    if (enc[0] == NULL) {
        ret = MEMORY_E;
        goto exit;
    }

#ifndef WOLFSSL_RSA_VERIFY_ONLY
    WC_ALLOC_VAR(message, byte, TEST_STRING_SZ, HEAP_HINT);
    XMEMCPY(message, messageStr, len);
#endif

    if (!rsa_sign_verify) {
#ifndef WOLFSSL_RSA_VERIFY_ONLY
        /* begin public RSA */
        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < ntimes || pending > 0; ) {
                bench_async_poll(&pending);

                /* while free pending slots in queue, submit ops */
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret,
                                          BENCH_ASYNC_GET_DEV(rsaKey[i]),
                                          1, &times, ntimes, &pending)) {
                        ret = wc_RsaPublicEncrypt(message, (word32)len, enc[i],
                                                  rsaKeySz/8, rsaKey[i],
                                                  GLOBAL_RNG);
                        if (!bench_async_handle(&ret,
                                                BENCH_ASYNC_GET_DEV(
                                                rsaKey[i]), 1, &times,
                                                &pending)) {
                            goto exit_rsa_verify;
                        }
                    }
                } /* for i */
            RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );

exit_rsa_verify:
        bench_stats_asym_finish("RSA", (int)rsaKeySz, desc[0],
                                useDeviceID, count, start, ret);
    #ifdef MULTI_VALUE_STATISTICS
        bench_multi_value_stats(max, min, sum, squareSum, runs);
    #endif
#endif /* !WOLFSSL_RSA_VERIFY_ONLY */

#ifndef WOLFSSL_RSA_PUBLIC_ONLY
        if (ret < 0) {
            goto exit;
        }

        RESET_MULTI_VALUE_STATS_VARS();

        /* capture resulting encrypt length */
        idx = (word32)(rsaKeySz/8);

        /* begin private async RSA */
        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < ntimes || pending > 0; ) {
                bench_async_poll(&pending);

                /* while free pending slots in queue, submit ops */
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret,
                                          BENCH_ASYNC_GET_DEV(rsaKey[i]),
                                          1, &times, ntimes, &pending)) {
                        ret = wc_RsaPrivateDecrypt(enc[i], idx, out[i],
                                                   rsaKeySz/8, rsaKey[i]);
                        if (!bench_async_handle(&ret,
                                           BENCH_ASYNC_GET_DEV(rsaKey[i]),
                                                1, &times, &pending)) {
                            goto exit_rsa_pub;
                        }
                    }
                } /* for i */
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );

exit_rsa_pub:
        bench_stats_asym_finish("RSA", (int)rsaKeySz, desc[1],
                                useDeviceID, count, start, ret);
    #ifdef MULTI_VALUE_STATISTICS
        bench_multi_value_stats(max, min, sum, squareSum, runs);
    #endif
#endif /* !WOLFSSL_RSA_PUBLIC_ONLY */
    }
    else {
#if !defined(WOLFSSL_RSA_PUBLIC_ONLY) && !defined(WOLFSSL_RSA_VERIFY_ONLY)
        /* begin RSA sign */
        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < ntimes || pending > 0; ) {
                bench_async_poll(&pending);

                /* while free pending slots in queue, submit ops */
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret,
                                          BENCH_ASYNC_GET_DEV(rsaKey[i]),
                                          1, &times, ntimes, &pending)) {
                        ret = wc_RsaSSL_Sign(message, len, enc[i],
                                            rsaKeySz/8, rsaKey[i], GLOBAL_RNG);
                        if (!bench_async_handle(&ret,
                                           BENCH_ASYNC_GET_DEV(rsaKey[i]),
                                           1, &times, &pending)) {
                            goto exit_rsa_sign;
                        }
                    }
                } /* for i */
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
    #endif
           );

exit_rsa_sign:
        bench_stats_asym_finish("RSA", (int)rsaKeySz, desc[4], useDeviceID,
                                count, start, ret);
    #ifdef MULTI_VALUE_STATISTICS
        bench_multi_value_stats(max, min, sum, squareSum, runs);
    #endif
        if (ret < 0) {
            goto exit;
        }

        RESET_MULTI_VALUE_STATS_VARS();

#endif /* !WOLFSSL_RSA_PUBLIC_ONLY && !WOLFSSL_RSA_VERIFY_ONLY */

        /* capture resulting encrypt length */
        idx = rsaKeySz/8;

        /* begin RSA verify */
        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < ntimes || pending > 0; ) {
                bench_async_poll(&pending);

                /* while free pending slots in queue, submit ops */
                for (i = 0; i < BENCH_MAX_PENDING; i++) {
                    if (bench_async_check(&ret,
                                          BENCH_ASYNC_GET_DEV(rsaKey[i]),
                                          1, &times, ntimes, &pending)) {
                    #if !defined(WOLFSSL_RSA_VERIFY_INLINE) && \
                        !defined(WOLFSSL_RSA_PUBLIC_ONLY)
                            ret = wc_RsaSSL_Verify(enc[i], idx, out[i],
                                                      rsaKeySz/8, rsaKey[i]);
                    #elif defined(USE_CERT_BUFFERS_2048)
                        XMEMCPY(enc[i], rsa_2048_sig, sizeof(rsa_2048_sig));
                        idx = sizeof(rsa_2048_sig);
                        out[i] = NULL;
                        ret = wc_RsaSSL_VerifyInline(enc[i], idx,
                                                     &out[i], rsaKey[i]);
                        if (ret > 0) {
                            ret = 0;
                        }

                    #elif defined(USE_CERT_BUFFERS_3072)
                        XMEMCPY(enc[i], rsa_3072_sig, sizeof(rsa_3072_sig));
                        idx = sizeof(rsa_3072_sig);
                        out[i] = NULL;
                        ret = wc_RsaSSL_VerifyInline(enc[i], idx,
                                                     &out[i], rsaKey[i]);
                        if (ret > 0)
                            ret = 0;
                    #endif
                        if (!bench_async_handle(&ret,
                                              BENCH_ASYNC_GET_DEV(rsaKey[i]),
                                              1, &times, &pending)) {
                            goto exit_rsa_verifyinline;
                        }
                    }
                } /* for i */
                RECORD_MULTI_VALUE_STATS();
            } /* for times */
            count += times;
        } while (bench_stats_check(start)
    #ifdef MULTI_VALUE_STATISTICS
          || runs < minimum_runs
    #endif
           );

exit_rsa_verifyinline:
        bench_stats_asym_finish("RSA", (int)rsaKeySz, desc[5],
                                 useDeviceID, count,  start, ret);
    #ifdef MULTI_VALUE_STATISTICS
        bench_multi_value_stats(max, min, sum, squareSum, runs);
    #endif
    }

exit:

    WC_FREE_HEAP_ARRAY(enc, BENCH_MAX_PENDING, HEAP_HINT);
#if !defined(WOLFSSL_RSA_VERIFY_ONLY) || !defined(WOLFSSL_RSA_PUBLIC_ONLY)
    WC_FREE_HEAP_ARRAY(out, BENCH_MAX_PENDING, HEAP_HINT);
#endif
#ifndef WOLFSSL_RSA_VERIFY_ONLY
    WC_FREE_VAR(message, HEAP_HINT);
#endif
}

/* Off by default: define WOLFSSL_BENCH_RSA_PAD to build this extra sweep. */
#if defined(WOLFSSL_BENCH_RSA_PAD) && \
    !defined(WOLFSSL_RSA_PUBLIC_ONLY) && !defined(WOLFSSL_RSA_VERIFY_ONLY) && \
    !defined(WOLFSSL_RSA_VERIFY_INLINE) && !defined(WC_NO_RNG) && \
    !defined(NO_ASN) && \
    defined(WC_RSA_PSS) && !defined(NO_SHA256) && \
    (defined(WC_RSA_DIRECT) || defined(WC_RSA_NO_PADDING) || \
     defined(OPENSSL_EXTRA)) && \
    !defined(WC_NO_RSA_OAEP) && \
    (defined(USE_CERT_BUFFERS_2048) || defined(USE_CERT_BUFFERS_3072) || \
     defined(USE_CERT_BUFFERS_4096))
/* Time EXPR in a runtime-bounded loop and print one ops/sec row. Expands
 * only in bench_rsa_pad, where the referenced locals are in scope. */
#define RSA_PAD_BENCH(DESC, EXPR) do { \
    ret = 0; \
    bench_stats_start(&count, &start); \
    do { \
        for (times = 0; times < ntimes; times++) { \
            ret = (EXPR); \
            if (ret < 0) break; \
        } \
        count += times; \
    } while (bench_stats_check(start) && ret >= 0); \
    bench_stats_asym_finish("RSA", (int)keySz, DESC, useDeviceID, count, \
                            start, ret); \
} while (0)

/* Benchmark RSA raw, PKCS#1 v1.5, PSS and OAEP for each enabled key size.
 * Keys are static test DER (no keygen); each size runs software then HW. */
void bench_rsa_pad(void)
{
    static const word32 rsaPadSizes[] = {
    /* Gate each size on the math backend's RSA range like bench_rsaKeyGen,
     * so a capped SP build emits no guaranteed "key setup failed" rows. */
    #if defined(USE_CERT_BUFFERS_2048) && RSA_MAX_SIZE >= 2048 && \
        RSA_MIN_SIZE <= 2048
        2048,
    #endif
    #if defined(USE_CERT_BUFFERS_3072) && RSA_MAX_SIZE >= 3072 && \
        RSA_MIN_SIZE <= 3072
        3072,
    #endif
    #if defined(USE_CERT_BUFFERS_4096) && RSA_MAX_SIZE >= 4096 && \
        RSA_MIN_SIZE <= 4096
        4096,
    #endif
        /* sentinel: keeps the ISO C initializer valid when no size fits */
        0U
    };
    word32 s;

    for (s = 0; rsaPadSizes[s] != 0U; s++) {
        word32 keySz = rsaPadSizes[s];
        word32 bytes = keySz / 8;
        const byte* der = NULL;
        word32 derSz = 0;
        int    pass;
        byte   digest[WC_SHA256_DIGEST_SIZE];
        byte*  msg = (byte*)XMALLOC(bytes, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        byte*  enc = (byte*)XMALLOC(bytes, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        byte*  out = (byte*)XMALLOC(bytes, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);

        if (msg == NULL || enc == NULL || out == NULL) {
            printf("RSA-pad %u: out of memory\n", (unsigned int)keySz);
            goto next;
        }
        XMEMSET(digest, 0x2b, sizeof(digest));
        XMEMSET(msg, 0x5a, bytes); /* top byte < modulus, so valid raw input */
        /* Zero the producer/consumer buffers so a failed producer row
         * cannot leave a consumer row reading indeterminate heap. */
        XMEMSET(enc, 0, bytes);
        XMEMSET(out, 0, bytes);

        /* Pick the static private key DER for this size. Only enabled sizes are
         * in the table above, so only their symbols are referenced. */
    #ifdef USE_CERT_BUFFERS_2048
        if (keySz == 2048) {
            der = rsa_key_der_2048; derSz = (word32)sizeof_rsa_key_der_2048;
        }
    #endif
    #ifdef USE_CERT_BUFFERS_3072
        if (keySz == 3072) {
            der = rsa_key_der_3072; derSz = (word32)sizeof_rsa_key_der_3072;
        }
    #endif
    #ifdef USE_CERT_BUFFERS_4096
        if (keySz == 4096) {
            der = client_key_der_4096;
            derSz = (word32)sizeof_client_key_der_4096;
        }
    #endif

        /* pass 0 = software, pass 1 = hardware (device id). */
        for (pass = 0; pass < 2; pass++) {
            int    useDeviceID = (pass == 1);
            int    devIdArg = useDeviceID ? devId : INVALID_DEVID;
            RsaKey key;
            int    ret, count, times, keyInit = 0;
            double start = 0.0;
            word32 outLen, idx;

        #ifdef NO_SW_BENCH
            if (!useDeviceID) continue;
        #endif
        #ifndef BENCH_DEVID
            if (useDeviceID) continue;
        #endif

            ret = wc_InitRsaKey_ex(&key, HEAP_HINT, devIdArg);
            if (ret == 0) {
                keyInit = 1;
                idx = 0;
                ret = wc_RsaPrivateKeyDecode(der, &idx, &key, derSz);
            }
        #ifdef WC_RSA_BLINDING
            /* Private-decrypt uses the key's own RNG for blinding (no rng arg),
             * so bind it or OAEP decrypt returns MISSING_RNG_E. */
            if (ret == 0)
                ret = wc_RsaSetRNG(&key, &gRng);
        #endif
            if (ret != 0) {
                printf("RSA-pad %u: key setup failed %d\n",
                    (unsigned int)keySz, ret);
                if (keyInit)
                    wc_FreeRsaKey(&key);
                continue;
            }

            outLen = bytes;
            RSA_PAD_BENCH("raw-public", wc_RsaDirect(msg, bytes, enc, &outLen,
                &key, RSA_PUBLIC_ENCRYPT, &gRng));
            outLen = bytes;
            RSA_PAD_BENCH("raw-private", wc_RsaDirect(enc, bytes, out, &outLen,
                &key, RSA_PRIVATE_DECRYPT, &gRng));
            /* Raw modexp has no structural self-check, so verify the
             * round trip: a device-pass cache/DMA fault would time garbage. */
            if (ret >= 0 && XMEMCMP(out, msg, bytes) != 0) {
                printf("RSA-pad %u: raw round trip MISMATCH\n",
                    (unsigned int)keySz);
            }

            RSA_PAD_BENCH("pkcs-sign", wc_RsaSSL_Sign(digest,
                (word32)sizeof(digest), enc, bytes, &key, &gRng));
            RSA_PAD_BENCH("pkcs-verify", wc_RsaSSL_Verify(enc, bytes, out,
                bytes, &key));

            /* PKCS#1 v1.5 enc/dec; distinct descriptors keep bench_stats_add
             * from aliasing bench_rsa's public/private rows (desc-keyed). */
            RSA_PAD_BENCH("pkcs1-enc", wc_RsaPublicEncrypt(digest,
                (word32)sizeof(digest), enc, bytes, &key, &gRng));
            RSA_PAD_BENCH("pkcs1-dec", wc_RsaPrivateDecrypt(enc, bytes, out,
                bytes, &key));

            RSA_PAD_BENCH("pss-sign", wc_RsaPSS_Sign(digest,
                (word32)sizeof(digest), enc, bytes, WC_HASH_TYPE_SHA256,
                WC_MGF1SHA256, &key, &gRng));
            RSA_PAD_BENCH("pss-verify", wc_RsaPSS_Verify(enc, bytes, out, bytes,
                WC_HASH_TYPE_SHA256, WC_MGF1SHA256, &key));

            RSA_PAD_BENCH("oaep-enc", wc_RsaPublicEncrypt_ex(digest,
                (word32)sizeof(digest), enc, bytes, &key, &gRng,
                WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, NULL, 0));
            RSA_PAD_BENCH("oaep-dec", wc_RsaPrivateDecrypt_ex(enc, bytes, out,
                bytes, &key, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256,
                WC_MGF1SHA256, NULL, 0));

            wc_FreeRsaKey(&key);
        }

    next:
        XFREE(msg, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(enc, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(out, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    }
}
#undef RSA_PAD_BENCH
#endif /* WOLFSSL_BENCH_RSA_PAD && !PUBLIC_ONLY && !VERIFY_ONLY && CERT_BUFS */

void bench_rsa(int useDeviceID)
{
    int         i;
    WC_DECLARE_ARRAY(rsaKey, RsaKey, BENCH_MAX_PENDING,
                     sizeof(RsaKey), HEAP_HINT);
    int         ret = 0;
    word32      rsaKeySz = 0;
    const byte* tmp;
    size_t      bytes;
#if !defined(WOLFSSL_RSA_PUBLIC_ONLY) && !defined(WOLFSSL_RSA_VERIFY_ONLY)
    word32      idx;
#endif

    WC_CALLOC_ARRAY(rsaKey, RsaKey, BENCH_MAX_PENDING,
                     sizeof(RsaKey), HEAP_HINT);

#ifdef USE_CERT_BUFFERS_1024
    tmp = rsa_key_der_1024;
    bytes = (size_t)sizeof_rsa_key_der_1024;
    rsaKeySz = 1024;
#elif defined(USE_CERT_BUFFERS_2048)
    tmp = rsa_key_der_2048;
    bytes = (size_t)sizeof_rsa_key_der_2048;
    rsaKeySz = 2048;
#elif defined(USE_CERT_BUFFERS_3072)
    tmp = rsa_key_der_3072;
    bytes = (size_t)sizeof_rsa_key_der_3072;
    rsaKeySz = 3072;
#elif defined(USE_CERT_BUFFERS_4096)
    tmp = client_key_der_4096;
    bytes = (size_t)sizeof_client_key_der_4096;
    rsaKeySz = 4096;
#else
    #error "need a cert buffer size"
#endif /* USE_CERT_BUFFERS */

    /* init keys */
    for (i = 0; i < BENCH_MAX_PENDING; i++) {
        /* setup an async context for each key */
        ret = bench_RsaInit(rsaKey[i], HEAP_HINT,
            useDeviceID ? devId : INVALID_DEVID);
        if (ret < 0) {
            goto exit;
        }

#if !defined(WOLFSSL_RSA_PUBLIC_ONLY) && !defined(WOLFSSL_RSA_VERIFY_ONLY)
    #ifdef WC_RSA_BLINDING
        ret = wc_RsaSetRNG(rsaKey[i], &gRng);
        if (ret != 0)
            goto exit;
    #endif
#endif

#if !defined(WOLFSSL_RSA_PUBLIC_ONLY) && !defined(WOLFSSL_RSA_VERIFY_ONLY)
        /* decode the private key */
        idx = 0;
        if ((ret = wc_RsaPrivateKeyDecode(tmp, &idx,
                                          rsaKey[i], (word32)bytes)) != 0) {
            printf("wc_RsaPrivateKeyDecode failed! %d\n", ret);
            goto exit;
        }
#elif defined(WOLFSSL_PUBLIC_MP)
        /* get offset to public portion of the RSA key */
    #ifdef USE_CERT_BUFFERS_1024
        bytes = 11;
    #elif defined(USE_CERT_BUFFERS_2048) || defined(USE_CERT_BUFFERS_3072)
        bytes = 12;
    #endif
        ret = mp_read_unsigned_bin(&rsaKey[i]->n, &tmp[bytes], rsaKeySz/8);
        if (ret != 0) {
            printf("wc_RsaPrivateKeyDecode failed! %d\n", ret);
            goto exit;
        }
        ret = mp_set_int(&rsaKey[i]->e, WC_RSA_EXPONENT);
        if (ret != 0) {
            printf("wc_RsaPrivateKeyDecode failed! %d\n", ret);
            goto exit;
        }
#else
        /* Note: To benchmark public only define WOLFSSL_PUBLIC_MP */
        rsaKeySz = 0;
#endif
#if defined(WOLFSSL_KEY_GEN) && defined(WOLFSSL_MICROCHIP_TA100)
        /* Create new keys since you cannot import a private key to TA100 */
        ret = wc_MakeRsaKey(rsaKey[i], rsaKeySz, WC_RSA_EXPONENT, &gRng);
        if (ret) {
            goto exit;
        }
#endif
    }

    if (rsaKeySz > 0) {
        bench_rsa_helper(useDeviceID, rsaKey, rsaKeySz);
    }

    (void)bytes;
    (void)tmp;

exit:
    /* cleanup */
    if (WC_ARRAY_OK(rsaKey)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_FreeRsaKey(rsaKey[i]);
        }
        WC_FREE_ARRAY(rsaKey, BENCH_MAX_PENDING, HEAP_HINT);
    }
}


#if defined(WOLFSSL_KEY_GEN) && !defined(WOLFSSL_RSA_PUBLIC_ONLY)
/* bench any size of RSA key */
void bench_rsa_key(int useDeviceID, word32 rsaKeySz)
{
    int     ret = 0, i, pending = 0;
    WC_DECLARE_ARRAY(rsaKey, RsaKey, BENCH_MAX_PENDING,
                     sizeof(RsaKey), HEAP_HINT);
    int isPending[BENCH_MAX_PENDING];
    long    exp = 65537L;

    /* clear for done cleanup */
    XMEMSET(isPending, 0, sizeof(isPending));

    WC_CALLOC_ARRAY(rsaKey, RsaKey, BENCH_MAX_PENDING,
                     sizeof(RsaKey), HEAP_HINT);

    /* init keys */
    do {
        pending = 0;
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            if (!isPending[i]) { /* if making the key is pending then just call
                                  * wc_MakeRsaKey again */
                /* setup an async context for each key */
                if (wc_InitRsaKey_ex(rsaKey[i], HEAP_HINT,
                        useDeviceID ? devId : INVALID_DEVID) < 0) {
                    goto exit;
                }

            #ifdef WC_RSA_BLINDING
                ret = wc_RsaSetRNG(rsaKey[i], &gRng);
                if (ret != 0)
                    goto exit;
            #endif
            }

            /* create the RSA key */
            ret = wc_MakeRsaKey(rsaKey[i], (int)rsaKeySz, exp, &gRng);
            if (ret == WC_NO_ERR_TRACE(WC_PENDING_E)) {
                isPending[i] = 1;
                pending      = 1;
            }
            else if (ret != 0) {
                printf("wc_MakeRsaKey failed! %d\n", ret);
                goto exit;
            }
        } /* for i */
    } while (pending > 0);

    bench_rsa_helper(useDeviceID, rsaKey, rsaKeySz);
exit:

    /* cleanup */
    if (WC_ARRAY_OK(rsaKey)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_FreeRsaKey(rsaKey[i]);
        }
        WC_FREE_ARRAY(rsaKey, BENCH_MAX_PENDING, HEAP_HINT);
    }
}
#endif /* WOLFSSL_KEY_GEN */
#endif /* !NO_RSA && !WC_NO_RNG */


#if !defined(NO_DH) && !defined(WC_NO_RNG)

#if !defined(USE_CERT_BUFFERS_1024) && !defined(USE_CERT_BUFFERS_2048) && \
    !defined(USE_CERT_BUFFERS_3072) && !defined(USE_CERT_BUFFERS_4096)
    #if defined(WOLFSSL_MDK_SHELL)
        static char *certDHname = "certs/dh2048.der";
        /* set by shell command */
        void set_Bench_DH_File(char * cert) { certDHname = cert ; }
    #elif defined(FREESCALE_MQX)
        static char *certDHname = "a:\\certs\\dh2048.der";
    #elif defined(NO_ASN)
        /* do nothing, but don't need a file */
    #else
        static const char *certDHname = "certs/dh2048.der";
    #endif
#endif

#ifdef HAVE_FFDHE_4096
#define BENCH_DH_KEY_SIZE  512 /* for 4096 bit */
#else
#define BENCH_DH_KEY_SIZE  384 /* for 3072 bit */
#endif
#define BENCH_DH_PRIV_SIZE (BENCH_DH_KEY_SIZE/8)

void bench_dh(int useDeviceID)
{
    int    ret = 0, i;
    int    count = 0, times, pending = 0;
    const byte* tmp = NULL;
    double start = 0.0F;
    WC_DECLARE_ARRAY(dhKey, DhKey, BENCH_MAX_PENDING,
                     sizeof(DhKey), HEAP_HINT);
    int    dhKeySz = BENCH_DH_KEY_SIZE * 8; /* used in printf */
    const char**desc = bench_desc_words[lng_index];
#ifndef NO_ASN
    size_t bytes = 0;
    word32 idx;
#endif
    word32 pubSz[BENCH_MAX_PENDING];
    word32 privSz[BENCH_MAX_PENDING];
    word32 pubSz2 = BENCH_DH_KEY_SIZE;
    word32 privSz2 = BENCH_DH_PRIV_SIZE;
    word32 agreeSz[BENCH_MAX_PENDING];
#if defined(HAVE_FFDHE_2048) || defined(HAVE_FFDHE_3072) || defined(HAVE_FFDHE_4096)
#ifdef HAVE_PUBLIC_FFDHE
    const DhParams *params = NULL;
#else
    int paramName = 0;
#endif
#endif
    DECLARE_MULTI_VALUE_STATS_VARS()

    WC_DECLARE_ARRAY(pub, byte, BENCH_MAX_PENDING,
                     BENCH_DH_KEY_SIZE, HEAP_HINT);
    WC_DECLARE_VAR(pub2, byte,
                     BENCH_DH_KEY_SIZE, HEAP_HINT);
    WC_DECLARE_ARRAY(agree, byte, BENCH_MAX_PENDING,
                     BENCH_DH_KEY_SIZE, HEAP_HINT);
    WC_DECLARE_ARRAY(priv, byte, BENCH_MAX_PENDING,
                     BENCH_DH_PRIV_SIZE, HEAP_HINT);
    WC_DECLARE_VAR(priv2, byte,
                     BENCH_DH_PRIV_SIZE, HEAP_HINT);

    bench_stats_prepare();

    /* old scan-build misfires -Wmaybe-uninitialized on these. */
    XMEMSET(pub, 0, sizeof(pub));
    XMEMSET(agree, 0, sizeof(agree));
    XMEMSET(priv, 0, sizeof(priv));

    WC_CALLOC_ARRAY(dhKey, DhKey, BENCH_MAX_PENDING,
                     sizeof(DhKey), HEAP_HINT);
    WC_ALLOC_ARRAY(pub, byte,
                  BENCH_MAX_PENDING, BENCH_DH_KEY_SIZE, HEAP_HINT);
    WC_ALLOC_ARRAY(agree, byte,
                  BENCH_MAX_PENDING, BENCH_DH_KEY_SIZE, HEAP_HINT);
    WC_ALLOC_ARRAY(priv, byte,
                  BENCH_MAX_PENDING, BENCH_DH_PRIV_SIZE, HEAP_HINT);

    WC_ALLOC_VAR(pub2, byte, BENCH_DH_KEY_SIZE, HEAP_HINT);
    WC_ALLOC_VAR(priv2, byte, BENCH_DH_PRIV_SIZE, HEAP_HINT);

    (void)tmp;

    if (!use_ffdhe) {
#if defined(NO_ASN)
        dhKeySz = 1024;
        /* do nothing, but don't use default FILE */
#elif defined(USE_CERT_BUFFERS_1024)
        tmp = dh_key_der_1024;
        bytes = (size_t)sizeof_dh_key_der_1024;
        dhKeySz = 1024;
#elif defined(USE_CERT_BUFFERS_2048)
        tmp = dh_key_der_2048;
        bytes = (size_t)sizeof_dh_key_der_2048;
        dhKeySz = 2048;
#elif defined(USE_CERT_BUFFERS_3072)
        tmp = dh_key_der_3072;
        bytes = (size_t)sizeof_dh_key_der_3072;
        dhKeySz = 3072;
#elif defined(USE_CERT_BUFFERS_4096)
        tmp = dh_key_der_4096;
        bytes = (size_t)sizeof_dh_key_der_4096;
        dhKeySz = 4096;
#else
    #error "need to define a cert buffer size"
#endif /* USE_CERT_BUFFERS */
    }
#ifdef HAVE_FFDHE_2048
    else if (use_ffdhe == 2048) {
#ifdef HAVE_PUBLIC_FFDHE
        params = wc_Dh_ffdhe2048_Get();
#else
        paramName = WC_FFDHE_2048;
#endif
        dhKeySz = 2048;
    }
#endif
#ifdef HAVE_FFDHE_3072
    else if (use_ffdhe == 3072) {
#ifdef HAVE_PUBLIC_FFDHE
        params = wc_Dh_ffdhe3072_Get();
#else
        paramName = WC_FFDHE_3072;
#endif
        dhKeySz = 3072;
    }
#endif
#ifdef HAVE_FFDHE_4096
    else if (use_ffdhe == 4096) {
#ifdef HAVE_PUBLIC_FFDHE
        params = wc_Dh_ffdhe4096_Get();
#else
        paramName = WC_FFDHE_4096;
#endif
        dhKeySz = 4096;
    }
#endif

    /* init keys */
    for (i = 0; i < BENCH_MAX_PENDING; i++) {
        /* setup an async context for each key */
        ret = wc_InitDhKey_ex(dhKey[i], HEAP_HINT,
                        useDeviceID ? devId : INVALID_DEVID);
        if (ret != 0)
            goto exit;

        /* setup key */
        if (!use_ffdhe) {
    #ifdef NO_ASN
            ret = wc_DhSetKey(dhKey[i], dh_p,
                              sizeof(dh_p), dh_g, sizeof(dh_g));
    #else
            idx = 0;
            ret = wc_DhKeyDecode(tmp, &idx, dhKey[i], (word32)bytes);
    #endif
        }
    #if defined(HAVE_FFDHE_2048) || defined(HAVE_FFDHE_3072) || \
        defined(HAVE_FFDHE_4096)
    #ifdef HAVE_PUBLIC_FFDHE
        else if (params != NULL) {
            ret = wc_DhSetKey(dhKey[i], params->p, params->p_len,
                              params->g, params->g_len);
        }
    #else
        else if (paramName != 0) {
            ret = wc_DhSetNamedKey(dhKey[i], paramName);
        }
    #endif
    #endif
        if (ret != 0) {
            printf("DhKeyDecode failed %d, can't benchmark\n", ret);
            goto exit;
        }
    }

    /* Key Gen */
    bench_stats_start(&count, &start);
    PRIVATE_KEY_UNLOCK();
    do {
        /* while free pending slots in queue, submit ops */
        for (times = 0; times < genTimes || pending > 0; ) {
            bench_async_poll(&pending);

            for (i = 0; i < BENCH_MAX_PENDING; i++) {
                if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(dhKey[i]),
                                      0, &times, genTimes, &pending)) {
                    privSz[i] = BENCH_DH_PRIV_SIZE;
                    pubSz[i] = BENCH_DH_KEY_SIZE;
                    ret = wc_DhGenerateKeyPair(dhKey[i], &gRng,
                                               priv[i], &privSz[i],
                                               pub[i], &pubSz[i]);
                    if (!bench_async_handle(&ret,
                                            BENCH_ASYNC_GET_DEV(dhKey[i]),
                                            0, &times, &pending)) {
                        /* on err we must fall through to next finish
                         * for restore vector register. */
                        goto exit_dh_gen;
                    }
                }
            } /* for i */
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

exit_dh_gen:
    PRIVATE_KEY_LOCK();
    bench_stats_asym_finish("DH", dhKeySz, desc[2],
                            useDeviceID, count, start, ret);

    if (ret < 0) {
        goto exit;
    }

#if defined(WOLFSSL_USE_SAVE_VECTOR_REGISTERS)
    SAVE_VECTOR_REGISTERS(WOLFSSL_DEBUG_PRINTF("ERROR: SAVE_VECTOR_REGISTERS "
                          "failed for benchmark run."); goto exit; );
#endif

#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    RESET_MULTI_VALUE_STATS_VARS();

    /* Generate key to use as other public */
    PRIVATE_KEY_UNLOCK();
    ret = wc_DhGenerateKeyPair(dhKey[0], &gRng,
                               priv2, &privSz2, pub2, &pubSz2);

    PRIVATE_KEY_LOCK();
#ifdef WOLFSSL_ASYNC_CRYPT
    ret = wc_AsyncWait(ret, &dhKey[0]->asyncDev, WC_ASYNC_FLAG_NONE);
#endif
#if defined(WOLFSSL_USE_SAVE_VECTOR_REGISTERS)
    RESTORE_VECTOR_REGISTERS();
#endif

    if (ret < 0) {
        goto exit;
    }

    /* Key Agree */
    bench_stats_start(&count, &start);
    PRIVATE_KEY_UNLOCK();
    do {
        for (times = 0; times < agreeTimes || pending > 0; ) {
            bench_async_poll(&pending);

            /* while free pending slots in queue, submit ops */
            for (i = 0; i < BENCH_MAX_PENDING; i++) {
                if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(dhKey[i]),
                                      0, &times, agreeTimes, &pending)) {
                    ret = wc_DhAgree(dhKey[i], agree[i], &agreeSz[i], priv[i],
                                     privSz[i], pub2, pubSz2);
                    if (!bench_async_handle(&ret,
                        BENCH_ASYNC_GET_DEV(dhKey[i]), 0, &times, &pending)) {
                        /* on err we must fall through to next finish
                         * for restore vector register. */
                        goto exit_agree;
                    }
                }
            } /* for i */
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

exit_agree:
    PRIVATE_KEY_LOCK();
    bench_stats_asym_finish("DH", dhKeySz, desc[3],
    useDeviceID, count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
exit:

    /* cleanup */
    if (WC_ARRAY_OK(dhKey)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_FreeDhKey(dhKey[i]);
        }
        WC_FREE_ARRAY(dhKey, BENCH_MAX_PENDING, HEAP_HINT);
    }
    WC_FREE_ARRAY(pub, BENCH_MAX_PENDING, HEAP_HINT);
    WC_FREE_VAR(pub2, HEAP_HINT);
    WC_FREE_ARRAY(priv, BENCH_MAX_PENDING, HEAP_HINT);
    WC_FREE_VAR(priv2, HEAP_HINT);
    WC_FREE_ARRAY(agree, BENCH_MAX_PENDING, HEAP_HINT);
}
#endif /* !NO_DH && !WC_NO_RNG */

#ifdef WOLFSSL_HAVE_MLKEM
static void bench_mlkem_keygen(int type, const char* name, int keySize,
    MlKemKey* key)
{
#ifndef WOLFSSL_MLKEM_NO_MAKE_KEY
    int ret = 0, times, count, pending = 0;
    double start;
    const char**desc = bench_desc_words[lng_index];
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    /* MLKEM Make Key */
    bench_stats_start(&count, &start);
    do {
        /* while free pending slots in queue, submit ops */
        for (times = 0; times < agreeTimes || pending > 0; times++) {
            wc_MlKemKey_Free(key);
            ret = wc_MlKemKey_Init(key, type, HEAP_HINT, INVALID_DEVID);
            if (ret != 0)
                goto exit;

#ifdef MLKEM_NONDETERMINISTIC
            ret = wc_MlKemKey_MakeKey(key, &gRng);
#else
            {
                unsigned char rand[WC_ML_KEM_MAKEKEY_RAND_SZ] = {0,};
                ret = wc_MlKemKey_MakeKeyWithRandom(key, rand, sizeof(rand));
            }
#endif
            if (ret != 0)
                goto exit;
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

exit:
    bench_stats_asym_finish(name, keySize, desc[2], 0, count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
#else
   (void)type;
   (void)name;
   (void)keySize;
   (void)key;
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY */
}

#if !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
static void bench_mlkem_encap(int type, const char* name, int keySize,
    MlKemKey* key1, MlKemKey* key2)
{
    int ret = 0, times, count, pending = 0;
    double start;
    const char**desc = bench_desc_words[lng_index];
    WC_DECLARE_VAR(ct, byte, WC_ML_KEM_MAX_CIPHER_TEXT_SIZE, HEAP_HINT);
    WC_DECLARE_VAR(ss, byte, WC_ML_KEM_SS_SZ, HEAP_HINT);
    WC_DECLARE_VAR(pub, byte, WC_ML_KEM_MAX_PUBLIC_KEY_SIZE, HEAP_HINT);
    word32 pubLen;
    word32 ctSz;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    WC_ALLOC_VAR(ct, byte, WC_ML_KEM_MAX_CIPHER_TEXT_SIZE, HEAP_HINT);
    WC_ALLOC_VAR(ss, byte, WC_ML_KEM_SS_SZ, HEAP_HINT);
    WC_ALLOC_VAR(pub, byte, WC_ML_KEM_MAX_PUBLIC_KEY_SIZE, HEAP_HINT);

    ret = wc_MlKemKey_PublicKeySize(key1, &pubLen);
    if (ret != 0) {
        goto exit;
    }
    ret = wc_MlKemKey_EncodePublicKey(key1, pub, pubLen);
    if (ret != 0) {
        goto exit;
    }
    ret = wc_MlKemKey_Init(key2, type, HEAP_HINT, INVALID_DEVID);
    if (ret != 0) {
        goto exit;
    }
    ret = wc_MlKemKey_DecodePublicKey(key2, pub, pubLen);
    if (ret != 0) {
        goto exit;
    }

    ret = wc_MlKemKey_CipherTextSize(key2, &ctSz);
    if (ret != 0) {
        goto exit;
    }

#ifndef WOLFSSL_MLKEM_NO_ENCAPSULATE
    /* MLKEM Encapsulate */
    bench_stats_start(&count, &start);
    do {
        /* while free pending slots in queue, submit ops */
        for (times = 0; times < agreeTimes || pending > 0; times++) {
#ifdef MLKEM_NONDETERMINISTIC
            ret = wc_MlKemKey_Encapsulate(key2, ct, ss, &gRng);
#else
            unsigned char rand[WC_ML_KEM_ENC_RAND_SZ] = {0,};
            ret = wc_MlKemKey_EncapsulateWithRandom(key2, ct, ss, rand,
                sizeof(rand));
#endif
            if (ret != 0)
                goto exit_encap;
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

exit_encap:
    bench_stats_asym_finish(name, keySize, desc[9], 0, count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
#endif

#ifndef WOLFSSL_MLKEM_NO_DECAPSULATE
    RESET_MULTI_VALUE_STATS_VARS();

    /* MLKEM Decapsulate */
    PRIVATE_KEY_UNLOCK();
    bench_stats_start(&count, &start);
    do {
        /* while free pending slots in queue, submit ops */
        for (times = 0; times < agreeTimes || pending > 0; times++) {
            ret = wc_MlKemKey_Decapsulate(key1, ss, ct, ctSz);
            if (ret != 0)
                goto exit_decap;
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

exit_decap:
    PRIVATE_KEY_LOCK();
    bench_stats_asym_finish(name, keySize, desc[13], 0, count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

#endif

exit:

    WC_FREE_VAR(ct, HEAP_HINT);
    WC_FREE_VAR(ss, HEAP_HINT);
    WC_FREE_VAR(pub, HEAP_HINT);

    if (ret != 0)
        printf("error: bench_mlkem_encap() failed with code %d.\n", ret);

    return;
}
#endif

void bench_mlkem(int type)
{
#ifdef WOLFSSL_SMALL_STACK
    MlKemKey *key1 = NULL;
    MlKemKey *key2 = NULL;
#else
    MlKemKey key1[1];
    MlKemKey key2[1];
#endif
    const char* name = NULL;
    int keySize = 0;

    switch (type) {
#ifndef WOLFSSL_NO_ML_KEM
#ifdef WOLFSSL_WC_ML_KEM_512
    case WC_ML_KEM_512:
        name = "ML-KEM 512 ";
        keySize = 128;
        break;
#endif
#ifdef WOLFSSL_WC_ML_KEM_768
    case WC_ML_KEM_768:
        name = "ML-KEM 768 ";
        keySize = 192;
        break;
#endif
#ifdef WOLFSSL_WC_ML_KEM_1024
    case WC_ML_KEM_1024:
        name = "ML-KEM 1024";
        keySize = 256;
        break;
#endif
#endif
#ifdef WOLFSSL_MLKEM_KYBER
#ifdef WOLFSSL_KYBER512
    case KYBER512:
        name = "KYBER512 ";
        keySize = 128;
        break;
#endif
#ifdef WOLFSSL_KYBER768
    case KYBER768:
        name = "KYBER768 ";
        keySize = 192;
        break;
#endif
#ifdef WOLFSSL_KYBER1024
    case KYBER1024:
        name = "KYBER1024";
        keySize = 256;
        break;
#endif
#endif
    default:
        return;
    }

#ifdef WOLFSSL_SMALL_STACK
    key1 = (MlKemKey *)XMALLOC(sizeof(*key1), HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    if (key1 == NULL)
        return;
    key2 = (MlKemKey *)XMALLOC(sizeof(*key2), HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    if (key2 == NULL) {
        XFREE(key1, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        return;
    }
#endif

    /* Zero the key objects so the wc_MlKemKey_Free calls below, and the one at
     * the top of bench_mlkem_keygen's loop, are safe even if a benchmark helper
     * returns before initializing its key. */
    XMEMSET(key1, 0, sizeof(*key1));
    XMEMSET(key2, 0, sizeof(*key2));

    bench_mlkem_keygen(type, name, keySize, key1);
#if !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
    bench_mlkem_encap(type, name, keySize, key1, key2);
#endif

    wc_MlKemKey_Free(key2);
    wc_MlKemKey_Free(key1);

    WC_FREE_VAR_EX(key1, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(key2, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
}
#endif

#ifdef WOLFSSL_HAVE_FRODOKEM
static void bench_frodokem_keygen(int type, const char* name, int keySize,
    FrodoKemKey* key)
{
#ifndef WOLFSSL_FRODOKEM_NO_MAKE_KEY
    int ret = 0, times, count, pending = 0;
    double start;
    const char**desc = bench_desc_words[lng_index];
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    /* FrodoKEM Make Key */
    bench_stats_start(&count, &start);
    do {
        /* while free pending slots in queue, submit ops */
        for (times = 0; times < agreeTimes || pending > 0; times++) {
            ret = wc_FrodoKemKey_Init(key, type, HEAP_HINT, INVALID_DEVID);
            if (ret != 0)
                goto exit;
            ret = wc_FrodoKemKey_MakeKey(key, &gRng);
            wc_FrodoKemKey_Free(key);
            if (ret != 0)
                goto exit;
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

exit:
    bench_stats_asym_finish(name, keySize, desc[2], 0, count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
#else
   (void)type;
   (void)name;
   (void)keySize;
   (void)key;
#endif /* !WOLFSSL_FRODOKEM_NO_MAKE_KEY */
}

#if !defined(WOLFSSL_FRODOKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_FRODOKEM_NO_DECAPSULATE)
static void bench_frodokem_encap(int type, const char* name, int keySize,
    FrodoKemKey* key1, FrodoKemKey* key2)
{
#ifndef WOLFSSL_FRODOKEM_NO_MAKE_KEY
    int ret = 0, times, count, pending = 0;
    double start;
    const char**desc = bench_desc_words[lng_index];
    WC_DECLARE_VAR(ct, byte, FRODOKEM_MAX_CIPHER_TEXT_SIZE, HEAP_HINT);
    WC_DECLARE_VAR(ss, byte, FRODOKEM_MAX_LENSEC, HEAP_HINT);
    WC_DECLARE_VAR(pub, byte, FRODOKEM_MAX_PUBLIC_KEY_SIZE, HEAP_HINT);
    word32 pubLen;
    word32 ctSz;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    WC_ALLOC_VAR(ct, byte, FRODOKEM_MAX_CIPHER_TEXT_SIZE, HEAP_HINT);
    WC_ALLOC_VAR(ss, byte, FRODOKEM_MAX_LENSEC, HEAP_HINT);
    WC_ALLOC_VAR(pub, byte, FRODOKEM_MAX_PUBLIC_KEY_SIZE, HEAP_HINT);

    ret = wc_FrodoKemKey_Init(key1, type, HEAP_HINT, INVALID_DEVID);
    if (ret != 0)
        goto exit;

    ret = wc_FrodoKemKey_MakeKey(key1, &gRng);
    if (ret != 0)
        goto exit;

    ret = wc_FrodoKemKey_PublicKeySize(key1, &pubLen);
    if (ret != 0) {
        goto exit;
    }
    ret = wc_FrodoKemKey_EncodePublicKey(key1, pub, pubLen);
    if (ret != 0) {
        goto exit;
    }
    ret = wc_FrodoKemKey_Init(key2, type, HEAP_HINT, INVALID_DEVID);
    if (ret != 0) {
        goto exit;
    }
    ret = wc_FrodoKemKey_DecodePublicKey(key2, pub, pubLen);
    if (ret != 0) {
        goto exit;
    }

    ret = wc_FrodoKemKey_CipherTextSize(key2, &ctSz);
    if (ret != 0) {
        goto exit;
    }

#ifndef WOLFSSL_FRODOKEM_NO_ENCAPSULATE
    /* FrodoKEM Encapsulate */
    bench_stats_start(&count, &start);
    do {
        /* while free pending slots in queue, submit ops */
        for (times = 0; times < agreeTimes || pending > 0; times++) {
            ret = wc_FrodoKemKey_Encapsulate(key2, ct, ss, &gRng);
            if (ret != 0)
                goto exit_encap;
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

exit_encap:
    bench_stats_asym_finish(name, keySize, desc[9], 0, count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
#endif

#ifndef WOLFSSL_FRODOKEM_NO_DECAPSULATE
    RESET_MULTI_VALUE_STATS_VARS();

    /* FrodoKEM Decapsulate */
    PRIVATE_KEY_UNLOCK();
    bench_stats_start(&count, &start);
    do {
        /* while free pending slots in queue, submit ops */
        for (times = 0; times < agreeTimes || pending > 0; times++) {
            ret = wc_FrodoKemKey_Decapsulate(key1, ss, ct, ctSz);
            if (ret != 0)
                goto exit_decap;
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

exit_decap:
    PRIVATE_KEY_LOCK();
    bench_stats_asym_finish(name, keySize, desc[13], 0, count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

#endif

exit:

    wc_FrodoKemKey_Free(key2);
    wc_FrodoKemKey_Free(key1);

    WC_FREE_VAR(ct, HEAP_HINT);
    WC_FREE_VAR(ss, HEAP_HINT);
    WC_FREE_VAR(pub, HEAP_HINT);

    if (ret != 0)
        printf("error: bench_frodokem_encap() failed with code %d.\n", ret);

    return;
#else
   (void)type;
   (void)name;
   (void)keySize;
   (void)key1;
   (void)key2;
#endif /* !WOLFSSL_FRODOKEM_NO_MAKE_KEY */
}
#endif

void bench_frodokem(int type)
{
#ifdef WOLFSSL_SMALL_STACK
    FrodoKemKey *key1 = NULL;
    FrodoKemKey *key2 = NULL;
#else
    FrodoKemKey key1[1];
    FrodoKemKey key2[1];
#endif
    /* Matrix-A method and eFrodoKEM modifiers to layer onto the base parameter
     * set. Only combinations that are compiled in are listed, so every built
     * variant of the requested parameter set is benchmarked. */
    static const int mods[] = {
#ifdef WOLFSSL_FRODOKEM_SHAKE
        0,
    #ifdef WOLFSSL_FRODOKEM_EPHEMERAL
        FRODOKEM_EPHEMERAL,
    #endif
#endif
#ifdef WOLFSSL_FRODOKEM_AES
        FRODOKEM_AES,
    #ifdef WOLFSSL_FRODOKEM_EPHEMERAL
        FRODOKEM_AES | FRODOKEM_EPHEMERAL,
    #endif
#endif
    };
    int base = type & ~(FRODOKEM_AES | FRODOKEM_EPHEMERAL);
    const char* baseName = NULL;
    int keySize = 0;
    size_t v;

    switch (base) {
#ifdef WOLFSSL_WC_FRODOKEM_640
    case WC_FRODOKEM_640:
        baseName = "640 ";
        keySize = 128;
        break;
#endif
#ifdef WOLFSSL_WC_FRODOKEM_976
    case WC_FRODOKEM_976:
        baseName = "976 ";
        keySize = 192;
        break;
#endif
#ifdef WOLFSSL_WC_FRODOKEM_1344
    case WC_FRODOKEM_1344:
        baseName = "1344";
        keySize = 256;
        break;
#endif
    default:
        return;
    }

#ifdef WOLFSSL_SMALL_STACK
    key1 = (FrodoKemKey *)XMALLOC(sizeof(*key1), HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER);
    if (key1 == NULL)
        return;
    key2 = (FrodoKemKey *)XMALLOC(sizeof(*key2), HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER);
    if (key2 == NULL) {
        XFREE(key1, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        return;
    }
#endif

    /* Zero the key objects so wc_FrodoKemKey_Free calls are safe even
     * if a benchmark helper cleans up before initializing its key. */
    XMEMSET(key1, 0, sizeof(*key1));
    XMEMSET(key2, 0, sizeof(*key2));
#ifdef WOLF_CRYPTO_CB
    key1->devId = INVALID_DEVID;
    key2->devId = INVALID_DEVID;
#endif

    for (v = 0; v < sizeof(mods) / sizeof(mods[0]); v++) {
        int mod = mods[v];
        int fullType = base | mod;
        /* e.g. "FRODOKEM 640  SHAKE" or "EFRODOKEM 1344 AES". */
        char name[24];

        (void)XSNPRINTF(name, sizeof(name), "%sFRODOKEM %s %s",
            (mod & FRODOKEM_EPHEMERAL) ? "E" : "",
            baseName,
            (mod & FRODOKEM_AES) ? "AES" : "SHAKE");

        bench_frodokem_keygen(fullType, name, keySize, key1);
#if !defined(WOLFSSL_FRODOKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_FRODOKEM_NO_DECAPSULATE)
        bench_frodokem_encap(fullType, name, keySize, key1, key2);
#endif
    }

    WC_FREE_VAR_EX(key1, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(key2, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
}
#endif

#ifdef WOLFSSL_HAVE_HQC
#if defined(WC_NO_RNG) || defined(WOLFSSL_HQC_BENCH_DETERMINISTIC)
    /* No RNG, or a deterministic benchmark: all-zero seeds for key generation
     * and encapsulation. */
    #define BENCH_HQC_FIXED_RAND
#endif

#ifndef WOLFSSL_HQC_NO_MAKE_KEY
/* Make an HQC key for the benchmark.
 *
 * With BENCH_HQC_FIXED_RAND, the KEM master seed is all zeros. Otherwise it
 * is taken from the global RNG.
 *
 * @param [in, out] key  Initialized HQC key object.
 *
 * @return  0 on success.
 * @return  Negative value on failure.
 */
static int bench_hqc_make_key(HqcKey* key)
{
#ifdef BENCH_HQC_FIXED_RAND
    static const byte rand[WC_HQC_MAKEKEY_RAND_SZ] = { 0 };

    return wc_HqcKey_MakeKeyWithRandom(key, rand, (int)sizeof(rand));
#else
    return wc_HqcKey_MakeKey(key, &gRng);
#endif
}
#endif /* !WOLFSSL_HQC_NO_MAKE_KEY */

#if !defined(WOLFSSL_HQC_NO_MAKE_KEY) && !defined(WOLFSSL_HQC_NO_ENCAPSULATE)
/* Encapsulate to an HQC public key for the benchmark.
 *
 * With BENCH_HQC_FIXED_RAND, the message and salt are all zeros. Otherwise
 * they are taken from the global RNG.
 *
 * @param [in, out] key   HQC key object with the public key set.
 * @param [in]      type  HQC parameter set of the key.
 * @param [out]     ct    Ciphertext.
 * @param [out]     ss    Shared secret.
 *
 * @return  0 on success.
 * @return  Negative value on failure.
 */
static int bench_hqc_encapsulate(HqcKey* key, int type, byte* ct, byte* ss)
{
#ifdef BENCH_HQC_FIXED_RAND
    static const byte rand[WC_HQC_MAX_ENC_RAND_SZ] = { 0 };
    int len = 0;

    switch (type) {
    #ifdef WOLFSSL_WC_HQC_1
        case WC_HQC_1:
            len = WC_HQC_1_ENC_RAND_SZ;
            break;
    #endif
    #ifdef WOLFSSL_WC_HQC_3
        case WC_HQC_3:
            len = WC_HQC_3_ENC_RAND_SZ;
            break;
    #endif
    #ifdef WOLFSSL_WC_HQC_5
        case WC_HQC_5:
            len = WC_HQC_5_ENC_RAND_SZ;
            break;
    #endif
        default:
            break;
    }
    return wc_HqcKey_EncapsulateWithRandom(key, ct, ss, rand, len);
#else
    (void)type;
    return wc_HqcKey_Encapsulate(key, ct, ss, &gRng);
#endif
}
#endif

/* Benchmark HQC key generation.
 *
 * @param [in] type     HQC parameter set.
 * @param [in] name     Name of the parameter set to display.
 * @param [in] keySize  Security strength in bits to display.
 * @param [in] key      HQC key object to use.
 */
static void bench_hqc_keygen(int type, const char* name, int keySize,
    HqcKey* key)
{
#ifndef WOLFSSL_HQC_NO_MAKE_KEY
    int ret = 0;
    int times;
    int count;
    int pending = 0;
    double start;
    const char**desc = bench_desc_words[lng_index];
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    /* HQC Make Key */
    bench_stats_start(&count, &start);
    do {
        /* while free pending slots in queue, submit ops */
        for (times = 0; (times < agreeTimes) || (pending > 0);
            times++) {
            ret = wc_HqcKey_Init(key, type, HEAP_HINT, INVALID_DEVID);
            if (ret != 0)
                goto exit;
            ret = bench_hqc_make_key(key);
            wc_HqcKey_Free(key);
            if (ret != 0)
                goto exit;
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || (runs < minimum_runs)
#endif
       );

exit:
    bench_stats_asym_finish(name, keySize, desc[2], 0, count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
#else
    (void)type;
    (void)name;
    (void)keySize;
    (void)key;
#endif /* !WOLFSSL_HQC_NO_MAKE_KEY */
}

#if !defined(WOLFSSL_HQC_NO_MAKE_KEY) && \
    (!defined(WOLFSSL_HQC_NO_ENCAPSULATE) || \
     !defined(WOLFSSL_HQC_NO_DECAPSULATE))
    /* Encapsulation and decapsulation benchmarks need a generated key. */
    #define BENCH_HQC_ENCAP
#endif

#ifdef BENCH_HQC_ENCAP
/* Benchmark HQC encapsulation and decapsulation.
 *
 * @param [in] type     HQC parameter set.
 * @param [in] name     Name of the parameter set to display.
 * @param [in] keySize  Security strength in bits to display.
 * @param [in] key1     HQC key object to hold the private key.
 * @param [in] key2     HQC key object to hold the public key.
 */
static void bench_hqc_encap(int type, const char* name, int keySize,
    HqcKey* key1, HqcKey* key2)
{
    int ret = 0;
    int times;
    int count;
    int pending = 0;
    double start;
    const char**desc = bench_desc_words[lng_index];
    byte ss[WC_HQC_SS_SZ];
    WC_DECLARE_VAR(ct, byte, WC_HQC_MAX_CIPHER_TEXT_SIZE, HEAP_HINT);
    WC_DECLARE_VAR(pub, byte, WC_HQC_MAX_PUBLIC_KEY_SIZE, HEAP_HINT);
    word32 pubLen;
    word32 ctSz;
    int key1Init = 0;
    int key2Init = 0;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    WC_ALLOC_VAR_EX(ct, byte, WC_HQC_MAX_CIPHER_TEXT_SIZE, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER, ret = MEMORY_E);
    if (ret == 0) {
        WC_ALLOC_VAR_EX(pub, byte, WC_HQC_MAX_PUBLIC_KEY_SIZE, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER, ret = MEMORY_E);
    }
    if (ret != 0)
        goto exit;

    ret = wc_HqcKey_Init(key1, type, HEAP_HINT, INVALID_DEVID);
    if (ret != 0)
        goto exit;
    key1Init = 1;
    ret = bench_hqc_make_key(key1);
    if (ret != 0)
        goto exit;
    ret = wc_HqcKey_PublicKeySize(key1, &pubLen);
    if (ret != 0)
        goto exit;
    ret = wc_HqcKey_EncodePublicKey(key1, pub, pubLen);
    if (ret != 0)
        goto exit;
    ret = wc_HqcKey_Init(key2, type, HEAP_HINT, INVALID_DEVID);
    if (ret != 0)
        goto exit;
    key2Init = 1;
    ret = wc_HqcKey_DecodePublicKey(key2, pub, pubLen);
    if (ret != 0)
        goto exit;
    ret = wc_HqcKey_CipherTextSize(key2, &ctSz);
    if (ret != 0)
        goto exit;

#ifndef WOLFSSL_HQC_NO_ENCAPSULATE
    /* HQC Encapsulate */
    bench_stats_start(&count, &start);
    do {
        /* while free pending slots in queue, submit ops */
        for (times = 0; (times < agreeTimes) || (pending > 0);
            times++) {
            ret = bench_hqc_encapsulate(key2, type, ct, ss);
            if (ret != 0)
                goto exit_encap;
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || (runs < minimum_runs)
#endif
       );

exit_encap:
    bench_stats_asym_finish(name, keySize, desc[9], 0, count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
    /* Without a ciphertext there is nothing to decapsulate. */
    if (ret != 0)
        goto exit;
#else
    /* No encapsulation: decapsulate an all-zero ciphertext. */
    XMEMSET(ct, 0, ctSz);
#endif

#ifndef WOLFSSL_HQC_NO_DECAPSULATE
    RESET_MULTI_VALUE_STATS_VARS();

    /* HQC Decapsulate */
    PRIVATE_KEY_UNLOCK();
    bench_stats_start(&count, &start);
    do {
        /* while free pending slots in queue, submit ops */
        for (times = 0; (times < agreeTimes) || (pending > 0);
            times++) {
            ret = wc_HqcKey_Decapsulate(key1, ss, ct, ctSz);
            if (ret != 0)
                goto exit_decap;
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || (runs < minimum_runs)
#endif
       );

exit_decap:
    PRIVATE_KEY_LOCK();
    bench_stats_asym_finish(name, keySize, desc[13], 0, count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
#endif

exit:
    /* Only free initialized keys: the SHAKE object is set up by Init. */
    if (key2Init)
        wc_HqcKey_Free(key2);
    if (key1Init)
        wc_HqcKey_Free(key1);

    WC_FREE_VAR_EX(ct, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(pub, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);

    if (ret != 0)
        printf("error: bench_hqc_encap() failed with code %d.\n", ret);
}
#endif /* BENCH_HQC_ENCAP */

/* Benchmark an HQC parameter set.
 *
 * @param [in] type  HQC parameter set: WC_HQC_1, WC_HQC_3 or WC_HQC_5.
 */
void bench_hqc(int type)
{
    int ret = 0;
    WC_DECLARE_VAR(key1, HqcKey, 1, HEAP_HINT);
#ifdef BENCH_HQC_ENCAP
    WC_DECLARE_VAR(key2, HqcKey, 1, HEAP_HINT);
#endif
    const char* name = NULL;
    int keySize = 0;

    switch (type) {
#ifdef WOLFSSL_WC_HQC_1
    case WC_HQC_1:
        name = "HQC-1   ";
        keySize = 128;
        break;
#endif
#ifdef WOLFSSL_WC_HQC_3
    case WC_HQC_3:
        name = "HQC-3   ";
        keySize = 192;
        break;
#endif
#ifdef WOLFSSL_WC_HQC_5
    case WC_HQC_5:
        name = "HQC-5   ";
        keySize = 256;
        break;
#endif
    default:
        return;
    }

    WC_ALLOC_VAR_EX(key1, HqcKey, 1, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER,
        ret = MEMORY_E);
#ifdef BENCH_HQC_ENCAP
    if (ret == 0) {
        WC_ALLOC_VAR_EX(key2, HqcKey, 1, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER,
            ret = MEMORY_E);
    }
#endif

    if (ret == 0) {
        bench_hqc_keygen(type, name, keySize, key1);
#ifdef BENCH_HQC_ENCAP
        bench_hqc_encap(type, name, keySize, key1, key2);
#endif
    }
    else {
        printf("error: bench_hqc() failed with code %d.\n", ret);
    }

    WC_FREE_VAR_EX(key1, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#ifdef BENCH_HQC_ENCAP
    WC_FREE_VAR_EX(key2, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#endif
}
#endif /* WOLFSSL_HAVE_HQC */

#if defined(WOLFSSL_HAVE_LMS) && !defined(WOLFSSL_LMS_VERIFY_ONLY)
#ifndef WOLFSSL_WC_LMS_SERIALIZE_STATE
#ifndef WOLFSSL_NO_LMS_SHA256_256
/* WC_LMS_PARM_L2_H10_W2
 * signature length: 9300 */
static const byte lms_priv_L2_H10_W2[64] =
{
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x62,0x62,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xC7,0x74,0x25,0x5B,0x2C,0xE8,0xDA,0x53,
    0xF0,0x7C,0x04,0x3F,0x64,0x2D,0x26,0x2C,
    0x46,0x1D,0xC8,0x90,0x77,0x59,0xD6,0xC0,
    0x56,0x46,0x7D,0x97,0x64,0xF2,0xA3,0xA1,
    0xF8,0xD0,0x3B,0x5F,0xAC,0x40,0xB9,0x9E,
    0x83,0x67,0xBF,0x92,0x8D,0xFE,0x45,0x79
};

static const byte lms_pub_L2_H10_W2[60] =
{
    0x00,0x00,0x00,0x02,0x00,0x00,0x00,0x06,
    0x00,0x00,0x00,0x02,0xF8,0xD0,0x3B,0x5F,
    0xAC,0x40,0xB9,0x9E,0x83,0x67,0xBF,0x92,
    0x8D,0xFE,0x45,0x79,0x41,0xBC,0x2A,0x3B,
    0x9F,0xC0,0x11,0x12,0x93,0xF0,0x5A,0xA5,
    0xC1,0x88,0x29,0x79,0x6C,0x3E,0x0A,0x0F,
    0xEC,0x3B,0x3E,0xE4,0x38,0xD3,0xD2,0x34,
    0x7F,0xC8,0x91,0xB0
};

/* WC_LMS_PARM_L2_H10_W4
 * signature length: 5076 */
static const byte lms_priv_L2_H10_W4[64] =
{
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x63,0x63,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xAE,0x28,0x87,0x19,0x4F,0x4B,0x68,0x61,
    0x93,0x9A,0xC7,0x0E,0x33,0xB8,0xCE,0x96,
    0x66,0x0D,0xC7,0xB1,0xFA,0x94,0x80,0xA2,
    0x28,0x9B,0xCF,0xE2,0x08,0xB5,0x25,0xAC,
    0xFB,0xB8,0x65,0x5E,0xD1,0xCC,0x31,0xDA,
    0x2E,0x49,0x3A,0xEE,0xAF,0x63,0x70,0x5E
};

static const byte lms_pub_L2_H10_W4[60] =
{
    0x00,0x00,0x00,0x02,0x00,0x00,0x00,0x06,
    0x00,0x00,0x00,0x03,0xFB,0xB8,0x65,0x5E,
    0xD1,0xCC,0x31,0xDA,0x2E,0x49,0x3A,0xEE,
    0xAF,0x63,0x70,0x5E,0xA2,0xD5,0xB6,0x15,
    0x33,0x8C,0x9B,0xE9,0xE1,0x91,0x40,0x1A,
    0x12,0xE0,0xD7,0xBD,0xE4,0xE0,0x76,0xF5,
    0x04,0x90,0x76,0xA5,0x9A,0xA7,0x4E,0xFE,
    0x6B,0x9A,0xD3,0x14
};

/* WC_LMS_PARM_L3_H5_W4
 * signature length: 7160 */
static const byte lms_priv_L3_H5_W4[64] =
{
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x53,0x53,0x53,0xFF,0xFF,0xFF,0xFF,0xFF,
    0x38,0xD1,0xBE,0x68,0xD1,0x93,0xE1,0x14,
    0x6C,0x8B,0xED,0xE2,0x25,0x88,0xED,0xAC,
    0x57,0xBD,0x87,0x9F,0x54,0xF3,0x58,0xD9,
    0x4D,0xF5,0x6A,0xBD,0x71,0x99,0x6A,0x28,
    0x2F,0xE1,0xFC,0xD1,0xD1,0x0C,0x7C,0xF8,
    0xB4,0xDC,0xDF,0x7F,0x14,0x1A,0x7B,0x50
};

static const byte lms_pub_L3_H5_W4[60] =
{
    0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x05,
    0x00,0x00,0x00,0x03,0x2F,0xE1,0xFC,0xD1,
    0xD1,0x0C,0x7C,0xF8,0xB4,0xDC,0xDF,0x7F,
    0x14,0x1A,0x7B,0x50,0x8E,0x3A,0xD4,0x05,
    0x0C,0x95,0x59,0xA0,0xCA,0x7A,0xD8,0xD6,
    0x5D,0xBD,0x42,0xBB,0xD5,0x82,0xB8,0x9C,
    0x52,0x37,0xB7,0x45,0x03,0xC2,0x06,0xCE,
    0xAB,0x4B,0x51,0x39
};

/* WC_LMS_PARM_L3_H5_W8
 * signature length: 3992 */
static const byte lms_priv_L3_H5_W8[64] =
{
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x54,0x54,0x54,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xA5,0x46,0x97,0x0C,0xA1,0x3C,0xEA,0x17,
    0x5C,0x9D,0x59,0xF4,0x0E,0x27,0x37,0xF3,
    0x6A,0x1C,0xF7,0x29,0x4A,0xCC,0xCD,0x7B,
    0x4F,0xE7,0x37,0x6E,0xEF,0xC1,0xBD,0xBD,
    0x04,0x5D,0x8E,0xDD,0xAA,0x47,0xCC,0xE6,
    0xCE,0x78,0x46,0x20,0x41,0x87,0xE0,0x85
};

static const byte lms_pub_L3_H5_W8[60] =
{
    0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x05,
    0x00,0x00,0x00,0x04,0x04,0x5D,0x8E,0xDD,
    0xAA,0x47,0xCC,0xE6,0xCE,0x78,0x46,0x20,
    0x41,0x87,0xE0,0x85,0x0D,0x2C,0x46,0xB9,
    0x39,0x8C,0xA3,0x92,0x4F,0xCE,0x50,0x96,
    0x90,0x9C,0xF3,0x36,0x2E,0x09,0x15,0x3B,
    0x4B,0x34,0x17,0xE7,0xE2,0x55,0xFC,0x5B,
    0x83,0xAB,0x43,0xAF
};

/* WC_LMS_PARM_L3_H10_W4
 * signature length: 7640 */
static const byte lms_priv_L3_H10_W4[64] =
{
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x63,0x63,0x63,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xDF,0x98,0xAB,0xEC,0xFE,0x13,0x9F,0xF8,
    0xD7,0x2B,0x4F,0x4C,0x79,0x34,0xB8,0x89,
    0x24,0x6B,0x26,0x7D,0x7A,0x2E,0xA2,0xCB,
    0x82,0x75,0x4E,0x96,0x54,0x49,0xED,0xA0,
    0xAF,0xC7,0xA5,0xEE,0x8A,0xA2,0x83,0x99,
    0x4B,0x18,0x59,0x2B,0x66,0xC0,0x32,0xDB
};

static const byte lms_pub_L3_H10_W4[60] =
{
    0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x06,
    0x00,0x00,0x00,0x03,0xAF,0xC7,0xA5,0xEE,
    0x8A,0xA2,0x83,0x99,0x4B,0x18,0x59,0x2B,
    0x66,0xC0,0x32,0xDB,0xC4,0x18,0xEB,0x11,
    0x17,0x7D,0xAA,0x93,0xFD,0xA0,0x70,0x4D,
    0x68,0x4B,0x63,0x8F,0xC2,0xE7,0xCA,0x34,
    0x14,0x31,0x0D,0xAA,0x18,0xBF,0x9B,0x32,
    0x8D,0x78,0xD5,0xA8
};

/* WC_LMS_PARM_L4_H5_W8
 * signature length: 5340 */
static const byte lms_priv_L4_H5_W8[64] =
{
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x54,0x54,0x54,0x54,0xFF,0xFF,0xFF,0xFF,
    0x46,0x8F,0x2A,0x4A,0x14,0x26,0xF0,0x89,
    0xFE,0xED,0x66,0x0F,0x73,0x69,0xB1,0x4C,
    0x47,0xA1,0x35,0x9F,0x7B,0xBA,0x08,0x03,
    0xEE,0xA2,0xEB,0xAD,0xB4,0x82,0x52,0x1F,
    0xFD,0x9B,0x22,0x82,0x42,0x1A,0x96,0x1E,
    0xE4,0xA1,0x9C,0x33,0xED,0xE6,0x9F,0xAB
};

static const byte lms_pub_L4_H5_W8[60] =
{
    0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x05,
    0x00,0x00,0x00,0x04,0xFD,0x9B,0x22,0x82,
    0x42,0x1A,0x96,0x1E,0xE4,0xA1,0x9C,0x33,
    0xED,0xE6,0x9F,0xAB,0x6B,0x47,0x05,0x5B,
    0xA7,0xAD,0xF6,0x88,0xA5,0x4F,0xCD,0xF1,
    0xDA,0x29,0x67,0xC3,0x7F,0x2C,0x11,0xFE,
    0x85,0x1A,0x7A,0xD8,0xD5,0x46,0x74,0x3B,
    0x74,0x24,0x12,0xC8
};
#endif
#endif /* WOLFSSL_WC_LMS_SERIALIZE_STATE */

/* Whether the build has any LMS parameter set at all: SHA-256/256 unless it
 * was disabled, SHA-256/192 and SHAKE-256 when asked for.  With none of them
 * there is nothing to benchmark and everything below would be unused. */
#if !defined(WOLFSSL_NO_LMS_SHA256_256) || defined(WOLFSSL_LMS_SHA256_192) || \
    defined(WOLFSSL_LMS_SHAKE256)
    #define BENCH_LMS_ANY_PARAMS
#endif

#ifdef BENCH_LMS_ANY_PARAMS
static int lms_write_key_mem(const byte* priv, word32 privSz, void* context)
{
   /* WARNING: THIS IS AN INSECURE WRITE CALLBACK THAT SHOULD ONLY
    * BE USED FOR TESTING PURPOSES! Production applications should
    * write only to non-volatile storage. */
    XMEMCPY(context, priv, privSz);
    return WC_LMS_RC_SAVED_TO_NV_MEMORY;
}

static int lms_read_key_mem(byte* priv, word32 privSz, void* context)
{
   /* WARNING: THIS IS AN INSECURE READ CALLBACK THAT SHOULD ONLY
    * BE USED FOR TESTING PURPOSES! */
    XMEMCPY(priv, context, privSz);
    return WC_LMS_RC_READ_TO_MEMORY;
}
#ifdef WOLFSSL_WC_LMS_SERIALIZE_STATE
static byte lms_priv[64*1024 + HSS_MAX_PRIVATE_KEY_LEN];
#else
static byte lms_priv[HSS_MAX_PRIVATE_KEY_LEN];
#endif

static void bench_lms_keygen(enum wc_LmsParm parm, byte* pub)
{
    WC_RNG      rng;
    LmsKey      key;
    int         ret;
    word32      pubLen = HSS_MAX_PUBLIC_KEY_LEN;
    int         times = 0;
    int         count = 0;
    double      start = 0.0F;
    int         levels;
    int         height;
    int         winternitz;
    const char* str = wc_LmsKey_ParmToStr(parm);
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

#ifndef HAVE_FIPS
    ret = wc_InitRng_ex(&rng, HEAP_HINT, INVALID_DEVID);
#else
    ret = wc_InitRng(&rng);
#endif
    if (ret != 0) {
        printf("error: wc_InitRng failed: %d\n", ret);
        return;
    }

    ret = wc_LmsKey_Init(&key, HEAP_HINT, INVALID_DEVID);
    if (ret) {
        printf("wc_LmsKey_Init failed: %d\n", ret);
        wc_FreeRng(&rng);
        return;
    }

    count = 0;
    bench_stats_start(&count, &start);

    do {
        /* LMS is stateful. Async queuing not practical. */
        for (times = 0; times < 1; ++times) {

            wc_LmsKey_Free(&key);

            ret = wc_LmsKey_Init(&key, HEAP_HINT, INVALID_DEVID);
            if (ret) {
                printf("wc_LmsKey_Init failed: %d\n", ret);
                goto exit_lms_keygen;
            }

            ret = wc_LmsKey_SetLmsParm(&key, parm);
            if (ret) {
                printf("wc_LmsKey_SetLmsParm failed: %d\n", ret);
                goto exit_lms_keygen;
            }

            ret = wc_LmsKey_GetParameters(&key, &levels, &height, &winternitz);
            if (ret) {
                printf("error: wc_LmsKey_GetParameters failed: %d\n",
                    ret);
                goto exit_lms_keygen;
            }

            ret = wc_LmsKey_SetWriteCb(&key, lms_write_key_mem);
            if (ret) {
                printf("error: wc_LmsKey_SetWriteCb failed: %d\n",
                    ret);
                goto exit_lms_keygen;
            }

            ret = wc_LmsKey_SetReadCb(&key, lms_read_key_mem);
            if (ret) {
                printf("error: wc_LmsKey_SetReadCb failed: %d\n", ret);
                goto exit_lms_keygen;
            }

            ret = wc_LmsKey_SetContext(&key, (void*)lms_priv);
            if (ret) {
                printf("error: wc_LmsKey_SetContext failed: %d\n",
                    ret);
                goto exit_lms_keygen;
            }

            ret = wc_LmsKey_MakeKey(&key, &rng);
            if (ret) {
                printf("wc_LmsKey_MakeKey failed: %d\n", ret);
                goto exit_lms_keygen;
            }

            RECORD_MULTI_VALUE_STATS();
        }

        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_asym_finish(str, levels * height, "keygen", 0,
                            count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    ret = wc_LmsKey_ExportPubRaw(&key, pub, &pubLen);
    if (ret) {
        printf("error: wc_LmsKey_ExportPubRaw failed: %d\n", ret);
    }

exit_lms_keygen:
    wc_LmsKey_Free(&key);
    wc_FreeRng(&rng);
}

static void bench_lms_sign_verify(enum wc_LmsParm parm, byte* pub)
{
    LmsKey       key;
    int          ret = 0;
    const char * msg = TEST_STRING;
    word32       msgSz = TEST_STRING_SZ;
    byte *       sig = NULL;
    word32       sigSz = 0;
    word32       privLen = 0;
    int          loaded = 0;
    int          times = 0;
    int          count = 0;
    double       start = 0.0F;
    const char * str = wc_LmsKey_ParmToStr(parm);
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    ret = wc_LmsKey_Init(&key, HEAP_HINT, INVALID_DEVID);
    if (ret) {
        printf("wc_LmsKey_Init failed: %d\n", ret);
        goto exit_lms_sign_verify;
    }

    ret = wc_LmsKey_SetLmsParm(&key, parm);
    if (ret) {
        printf("wc_LmsKey_SetLmsParm failed: %d\n", ret);
        goto exit_lms_sign_verify;
    }

#ifndef WOLFSSL_WC_LMS_SERIALIZE_STATE
    switch (parm) {
#ifndef WOLFSSL_NO_LMS_SHA256_256
    case WC_LMS_PARM_L2_H10_W2:
        XMEMCPY(lms_priv, lms_priv_L2_H10_W2, sizeof(lms_priv_L2_H10_W2));
        XMEMCPY(key.pub, lms_pub_L2_H10_W2, HSS_MAX_PUBLIC_KEY_LEN);
        break;

    case WC_LMS_PARM_L2_H10_W4:
        XMEMCPY(lms_priv, lms_priv_L2_H10_W4, sizeof(lms_priv_L2_H10_W4));
        XMEMCPY(key.pub, lms_pub_L2_H10_W4, HSS_MAX_PUBLIC_KEY_LEN);
        break;

    case WC_LMS_PARM_L3_H5_W4:
        XMEMCPY(lms_priv, lms_priv_L3_H5_W4, sizeof(lms_priv_L3_H5_W4));
        XMEMCPY(key.pub, lms_pub_L3_H5_W4, HSS_MAX_PUBLIC_KEY_LEN);
        break;

    case WC_LMS_PARM_L3_H5_W8:
        XMEMCPY(lms_priv, lms_priv_L3_H5_W8, sizeof(lms_priv_L3_H5_W8));
        XMEMCPY(key.pub, lms_pub_L3_H5_W8, HSS_MAX_PUBLIC_KEY_LEN);
        break;

    case WC_LMS_PARM_L3_H10_W4:
        XMEMCPY(lms_priv, lms_priv_L3_H10_W4, sizeof(lms_priv_L3_H10_W4));
        XMEMCPY(key.pub, lms_pub_L3_H10_W4, HSS_MAX_PUBLIC_KEY_LEN);
        break;

    case WC_LMS_PARM_L4_H5_W8:
        XMEMCPY(lms_priv, lms_priv_L4_H5_W8, sizeof(lms_priv_L4_H5_W8));
        XMEMCPY(key.pub, lms_pub_L4_H5_W8, HSS_MAX_PUBLIC_KEY_LEN);
        break;

    case WC_LMS_PARM_L1_H15_W2:
    case WC_LMS_PARM_L1_H15_W4:
    case WC_LMS_PARM_L2_H10_W8:
    case WC_LMS_PARM_L3_H5_W2:
    case WC_LMS_PARM_L1_H5_W1:
    case WC_LMS_PARM_L1_H5_W2:
    case WC_LMS_PARM_L1_H5_W4:
    case WC_LMS_PARM_L1_H5_W8:
    case WC_LMS_PARM_L1_H10_W2:
    case WC_LMS_PARM_L1_H10_W4:
    case WC_LMS_PARM_L1_H10_W8:
    case WC_LMS_PARM_L1_H15_W8:
    case WC_LMS_PARM_L1_H20_W2:
    case WC_LMS_PARM_L1_H20_W4:
    case WC_LMS_PARM_L1_H20_W8:
    case WC_LMS_PARM_L2_H5_W2:
    case WC_LMS_PARM_L2_H5_W4:
    case WC_LMS_PARM_L2_H5_W8:
    case WC_LMS_PARM_L2_H15_W2:
    case WC_LMS_PARM_L2_H15_W4:
    case WC_LMS_PARM_L2_H15_W8:
    case WC_LMS_PARM_L2_H20_W2:
    case WC_LMS_PARM_L2_H20_W4:
    case WC_LMS_PARM_L2_H20_W8:
    case WC_LMS_PARM_L3_H10_W8:
    case WC_LMS_PARM_L4_H5_W2:
    case WC_LMS_PARM_L4_H5_W4:
    case WC_LMS_PARM_L4_H10_W4:
    case WC_LMS_PARM_L4_H10_W8:
    case WC_LMS_PARM_L1_H25_W1:
    case WC_LMS_PARM_L1_H25_W2:
    case WC_LMS_PARM_L1_H25_W4:
    case WC_LMS_PARM_L1_H25_W8:
    case WC_LMS_PARM_L1_H10_W1:
    case WC_LMS_PARM_L1_H15_W1:
    case WC_LMS_PARM_L1_H20_W1:
#endif

#ifdef WOLFSSL_LMS_SHA256_192
    case WC_LMS_PARM_SHA256_192_L1_H5_W1:
    case WC_LMS_PARM_SHA256_192_L1_H5_W2:
    case WC_LMS_PARM_SHA256_192_L1_H5_W4:
    case WC_LMS_PARM_SHA256_192_L1_H5_W8:
    case WC_LMS_PARM_SHA256_192_L1_H10_W2:
    case WC_LMS_PARM_SHA256_192_L1_H10_W4:
    case WC_LMS_PARM_SHA256_192_L1_H10_W8:
    case WC_LMS_PARM_SHA256_192_L1_H15_W2:
    case WC_LMS_PARM_SHA256_192_L1_H15_W4:
    case WC_LMS_PARM_SHA256_192_L1_H20_W2:
    case WC_LMS_PARM_SHA256_192_L1_H20_W4:
    case WC_LMS_PARM_SHA256_192_L1_H20_W8:
    case WC_LMS_PARM_SHA256_192_L2_H10_W2:
    case WC_LMS_PARM_SHA256_192_L2_H10_W4:
    case WC_LMS_PARM_SHA256_192_L2_H10_W8:
    case WC_LMS_PARM_SHA256_192_L3_H5_W2:
    case WC_LMS_PARM_SHA256_192_L3_H5_W4:
    case WC_LMS_PARM_SHA256_192_L3_H5_W8:
    case WC_LMS_PARM_SHA256_192_L3_H10_W4:
    case WC_LMS_PARM_SHA256_192_L4_H5_W8:
    case WC_LMS_PARM_SHA256_192_L1_H25_W1:
    case WC_LMS_PARM_SHA256_192_L1_H25_W2:
    case WC_LMS_PARM_SHA256_192_L1_H25_W4:
    case WC_LMS_PARM_SHA256_192_L1_H25_W8:
    case WC_LMS_PARM_SHA256_192_L1_H10_W1:
    case WC_LMS_PARM_SHA256_192_L1_H15_W1:
    case WC_LMS_PARM_SHA256_192_L1_H20_W1:
    case WC_LMS_PARM_SHA256_192_L1_H15_W8:
#endif

#ifdef WOLFSSL_LMS_SHAKE256
    case WC_LMS_PARM_SHAKE_L1_H5_W1:
    case WC_LMS_PARM_SHAKE_L1_H5_W2:
    case WC_LMS_PARM_SHAKE_L1_H5_W4:
    case WC_LMS_PARM_SHAKE_L1_H5_W8:
    case WC_LMS_PARM_SHAKE_L1_H10_W1:
    case WC_LMS_PARM_SHAKE_L1_H10_W2:
    case WC_LMS_PARM_SHAKE_L1_H10_W4:
    case WC_LMS_PARM_SHAKE_L1_H10_W8:
    case WC_LMS_PARM_SHAKE_L1_H15_W1:
    case WC_LMS_PARM_SHAKE_L1_H15_W2:
    case WC_LMS_PARM_SHAKE_L1_H15_W4:
    case WC_LMS_PARM_SHAKE_L1_H15_W8:
    case WC_LMS_PARM_SHAKE_L1_H20_W1:
    case WC_LMS_PARM_SHAKE_L1_H20_W2:
    case WC_LMS_PARM_SHAKE_L1_H20_W4:
    case WC_LMS_PARM_SHAKE_L1_H20_W8:
    case WC_LMS_PARM_SHAKE_L1_H25_W1:
    case WC_LMS_PARM_SHAKE_L1_H25_W2:
    case WC_LMS_PARM_SHAKE_L1_H25_W4:
    case WC_LMS_PARM_SHAKE_L1_H25_W8:
    case WC_LMS_PARM_SHAKE192_L1_H5_W1:
    case WC_LMS_PARM_SHAKE192_L1_H5_W2:
    case WC_LMS_PARM_SHAKE192_L1_H5_W4:
    case WC_LMS_PARM_SHAKE192_L1_H5_W8:
    case WC_LMS_PARM_SHAKE192_L1_H10_W1:
    case WC_LMS_PARM_SHAKE192_L1_H10_W2:
    case WC_LMS_PARM_SHAKE192_L1_H10_W4:
    case WC_LMS_PARM_SHAKE192_L1_H10_W8:
    case WC_LMS_PARM_SHAKE192_L1_H15_W1:
    case WC_LMS_PARM_SHAKE192_L1_H15_W2:
    case WC_LMS_PARM_SHAKE192_L1_H15_W4:
    case WC_LMS_PARM_SHAKE192_L1_H15_W8:
    case WC_LMS_PARM_SHAKE192_L1_H20_W1:
    case WC_LMS_PARM_SHAKE192_L1_H20_W2:
    case WC_LMS_PARM_SHAKE192_L1_H20_W4:
    case WC_LMS_PARM_SHAKE192_L1_H20_W8:
    case WC_LMS_PARM_SHAKE192_L1_H25_W1:
    case WC_LMS_PARM_SHAKE192_L1_H25_W2:
    case WC_LMS_PARM_SHAKE192_L1_H25_W4:
    case WC_LMS_PARM_SHAKE192_L1_H25_W8:
#endif

    /* Named so that -Wswitch-enum is satisfied; it is not a parameter set and
     * never reaches here. */
    case WC_LMS_PARM_NONE:
    default:
        XMEMCPY(key.pub, pub, HSS_MAX_PUBLIC_KEY_LEN);
        break;
    }
#else
    XMEMCPY(key.pub, pub, HSS_MAX_PUBLIC_KEY_LEN);
#endif
    /* The copies above bypass the API that would record this. */
    key.pubSet = 1;

    ret = wc_LmsKey_SetWriteCb(&key, lms_write_key_mem);
    if (ret) {
        printf("error: wc_LmsKey_SetWriteCb failed: %d\n", ret);
        goto exit_lms_sign_verify;
    }

    ret = wc_LmsKey_SetReadCb(&key, lms_read_key_mem);
    if (ret) {
        printf("error: wc_LmsKey_SetReadCb failed: %d\n", ret);
        goto exit_lms_sign_verify;
    }

    ret = wc_LmsKey_SetContext(&key, (void*)lms_priv);
    if (ret) {
        printf("error: wc_LmsKey_SetContext failed: %d\n", ret);
        goto exit_lms_sign_verify;
    }

    /* Even with saved priv/pub keys, we must still reload the private
     * key before using it. Reloading the private key is the bottleneck
     * for larger heights. Only print load time in debug builds. */
    count = 0;
    bench_stats_start(&count, &start);

#ifndef WOLFSSL_WC_LMS_SMALL
    do {
        key.priv.inited = 0;
        key.state = WC_LMS_STATE_PARMSET;
        ret = wc_LmsKey_Reload(&key);
        if (ret) {
            printf("wc_LmsKey_Reload failed: %d\n", ret);
            goto exit_lms_sign_verify;
        }
        RECORD_MULTI_VALUE_STATS();

        count++;

        ret = wc_LmsKey_GetSigLen(&key, &sigSz);
        if (ret) {
            printf("wc_LmsKey_GetSigLen failed: %d\n", ret);
            goto exit_lms_sign_verify;
        }

        ret = wc_LmsKey_GetPrivLen(&key, &privLen);
        if (ret) {
            printf("wc_LmsKey_GetPrivLen failed: %d\n", ret);
            goto exit_lms_sign_verify;
        }
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_asym_finish(str, (int)privLen, "load", 0,
                            count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    RESET_MULTI_VALUE_STATS_VARS();
#else
    ret = wc_LmsKey_Reload(&key);
    if (ret) {
        printf("wc_LmsKey_Reload failed: %d\n", ret);
        goto exit_lms_sign_verify;
    }
    ret = wc_LmsKey_GetSigLen(&key, &sigSz);
    if (ret) {
        printf("wc_LmsKey_GetSigLen failed: %d\n", ret);
        goto exit_lms_sign_verify;
    }
    ret = wc_LmsKey_GetPrivLen(&key, &privLen);
    if (ret) {
        printf("wc_LmsKey_GetPrivLen failed: %d\n", ret);
        goto exit_lms_sign_verify;
    }
#endif

    loaded = 1;

    sig = (byte *)XMALLOC(sigSz, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    if (sig == NULL) {
        printf("bench_lms_sign_verify malloc failed\n");
        goto exit_lms_sign_verify;
    }

    count = 0;
    bench_stats_start(&count, &start);

    do {
        /* LMS is stateful. Async queuing not practical. */
#ifndef WOLFSSL_WC_LMS_SMALL
        for (times = 0; times < ntimes; ++times)
#else
        for (times = 0; times < 1; ++times)
#endif
        {
            ret = wc_LmsKey_Sign(&key, sig, &sigSz, (byte *) msg, msgSz);
            if (ret) {
                printf("wc_LmsKey_Sign failed: %d\n", ret);
                goto exit_lms_sign_verify;
            }
            RECORD_MULTI_VALUE_STATS();
            if (!wc_LmsKey_SigsLeft(&key)) {
                break;
            }
        }

        count += times;
    } while (wc_LmsKey_SigsLeft(&key) && (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       ));

    bench_stats_asym_finish(str, (int)sigSz, "sign", 0,
                            count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    RESET_MULTI_VALUE_STATS_VARS();
    count = 0;
    bench_stats_start(&count, &start);

    do {
        /* LMS is stateful. Async queuing not practical. */
        for (times = 0; times < ntimes; ++times) {
            ret = wc_LmsKey_Verify(&key, sig, sigSz, (byte *) msg, msgSz);
            if (ret) {
                printf("wc_LmsKey_Verify failed: %d\n", ret);
                goto exit_lms_sign_verify;
            }
            RECORD_MULTI_VALUE_STATS();
        }

        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

exit_lms_sign_verify:
    bench_stats_asym_finish(str, (int)sigSz, "verify", 0,
                            count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif


    if (loaded) {
        wc_LmsKey_Free(&key);
    }
    XFREE(sig, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);

    return;
}

#endif /* BENCH_LMS_ANY_PARAMS */

void bench_lms(void)
{
#ifdef BENCH_LMS_ANY_PARAMS
    byte pub[HSS_MAX_PUBLIC_KEY_LEN];
#endif

#ifndef WOLFSSL_NO_LMS_SHA256_256
    bench_lms_keygen(WC_LMS_PARM_L1_H5_W4, pub);
    bench_lms_sign_verify(WC_LMS_PARM_L1_H5_W4, pub);
    bench_lms_keygen(WC_LMS_PARM_L1_H5_W8, pub);
    bench_lms_sign_verify(WC_LMS_PARM_L1_H5_W8, pub);
#ifdef BENCH_LMS_SLOW_KEYGEN
#if (LMS_MAX_HEIGHT >= 15)
    bench_lms_keygen(WC_LMS_PARM_L1_H15_W2, pub);
    bench_lms_sign_verify(WC_LMS_PARM_L1_H15_W2, pub);
    bench_lms_keygen(WC_LMS_PARM_L1_H15_W4, pub);
    bench_lms_sign_verify(WC_LMS_PARM_L1_H15_W4, pub);
    #undef LMS_PARAMS_BENCHED
    #define LMS_PARAMS_BENCHED
#endif
#endif
#if (LMS_MAX_LEVELS >= 2) && (LMS_MAX_HEIGHT >= 10)
    bench_lms_keygen(WC_LMS_PARM_L2_H10_W2, pub);
    bench_lms_sign_verify(WC_LMS_PARM_L2_H10_W2, pub);
    bench_lms_keygen(WC_LMS_PARM_L2_H10_W4, pub);
    bench_lms_sign_verify(WC_LMS_PARM_L2_H10_W4, pub);
    #undef LMS_PARAMS_BENCHED
    #define LMS_PARAMS_BENCHED
#ifdef BENCH_LMS_SLOW_KEYGEN
    bench_lms_keygen(WC_LMS_PARM_L2_H10_W8, pub);
    bench_lms_sign_verify(WC_LMS_PARM_L2_H10_W8, pub);
#endif
#endif
#if (LMS_MAX_LEVELS >= 3)
    bench_lms_keygen(WC_LMS_PARM_L3_H5_W4, pub);
    bench_lms_sign_verify(WC_LMS_PARM_L3_H5_W4, pub);
    bench_lms_keygen(WC_LMS_PARM_L3_H5_W8, pub);
    bench_lms_sign_verify(WC_LMS_PARM_L3_H5_W8, pub);
    #undef LMS_PARAMS_BENCHED
    #define LMS_PARAMS_BENCHED
#endif
#if (LMS_MAX_LEVELS >= 3) && (LMS_MAX_HEIGHT >= 10)
    bench_lms_keygen(WC_LMS_PARM_L3_H10_W4, pub);
    bench_lms_sign_verify(WC_LMS_PARM_L3_H10_W4, pub);
#endif
#if (LMS_MAX_LEVELS >= 4)
    bench_lms_keygen(WC_LMS_PARM_L4_H5_W8, pub);
    bench_lms_sign_verify(WC_LMS_PARM_L4_H5_W8, pub);
#endif

#ifndef LMS_PARAMS_BENCHED
    bench_lms_keygen(WC_LMS_PARM_L1_H5_W1, pub);
    bench_lms_sign_verify(WC_LMS_PARM_L1_H5_W1, pub);
#endif
#endif /* !WOLFSSL_NO_LMS_SHA256_256 */

#ifdef WOLFSSL_LMS_SHA256_192
#ifdef BENCH_LMS_SLOW_KEYGEN
#if (LMS_MAX_HEIGHT >= 15)
    bench_lms_keygen(WC_LMS_PARM_SHA256_192_L1_H15_W2, pub);
    bench_lms_sign_verify(WC_LMS_PARM_SHA256_192_L1_H15_W2, pub);
    bench_lms_keygen(WC_LMS_PARM_SHA256_192_L1_H15_W4, pub);
    bench_lms_sign_verify(WC_LMS_PARM_SHA256_192_L1_H15_W4, pub);
    #undef LMS_PARAMS_BENCHED
    #define LMS_PARAMS_BENCHED
#endif
#endif
#if (LMS_MAX_LEVELS >= 2) && (LMS_MAX_HEIGHT >= 10)
    bench_lms_keygen(WC_LMS_PARM_SHA256_192_L2_H10_W2, pub);
    bench_lms_sign_verify(WC_LMS_PARM_SHA256_192_L2_H10_W2, pub);
    bench_lms_keygen(WC_LMS_PARM_SHA256_192_L2_H10_W4, pub);
    bench_lms_sign_verify(WC_LMS_PARM_SHA256_192_L2_H10_W4, pub);
    #undef LMS_PARAMS_BENCHED
    #define LMS_PARAMS_BENCHED
#ifdef BENCH_LMS_SLOW_KEYGEN
    bench_lms_keygen(WC_LMS_PARM_SHA256_192_L2_H10_W8, pub);
    bench_lms_sign_verify(WC_LMS_PARM_SHA256_192_L2_H10_W8, pub);
#endif
#endif
#if (LMS_MAX_LEVELS >= 3)
    bench_lms_keygen(WC_LMS_PARM_SHA256_192_L3_H5_W4, pub);
    bench_lms_sign_verify(WC_LMS_PARM_SHA256_192_L3_H5_W4, pub);
    bench_lms_keygen(WC_LMS_PARM_SHA256_192_L3_H5_W8, pub);
    bench_lms_sign_verify(WC_LMS_PARM_SHA256_192_L3_H5_W8, pub);
    #undef LMS_PARAMS_BENCHED
    #define LMS_PARAMS_BENCHED
#endif
#if (LMS_MAX_LEVELS >= 3) && (LMS_MAX_HEIGHT >= 10)
    bench_lms_keygen(WC_LMS_PARM_SHA256_192_L3_H10_W4, pub);
    bench_lms_sign_verify(WC_LMS_PARM_SHA256_192_L3_H10_W4, pub);
#endif
#if (LMS_MAX_LEVELS >= 4)
    bench_lms_keygen(WC_LMS_PARM_SHA256_192_L4_H5_W8, pub);
    bench_lms_sign_verify(WC_LMS_PARM_SHA256_192_L4_H5_W8, pub);
#endif

#ifndef LMS_PARAMS_BENCHED
    bench_lms_keygen(WC_LMS_PARM_SHA256_192_L1_H5_W1, pub);
    bench_lms_sign_verify(WC_LMS_PARM_SHA256_192_L1_H5_W1, pub);
#endif
#endif /* WOLFSSL_LMS_SHA256_192 */

#ifdef WOLFSSL_LMS_SHAKE256
    /* SHAKE-256/256 and SHAKE-256/192.  Both are single level, so there is no
     * LMS_MAX_LEVELS to test here. */
#if (LMS_MAX_HEIGHT >= 10)
    bench_lms_keygen(WC_LMS_PARM_SHAKE_L1_H10_W2, pub);
    bench_lms_sign_verify(WC_LMS_PARM_SHAKE_L1_H10_W2, pub);
    bench_lms_keygen(WC_LMS_PARM_SHAKE_L1_H10_W4, pub);
    bench_lms_sign_verify(WC_LMS_PARM_SHAKE_L1_H10_W4, pub);
#endif
    bench_lms_keygen(WC_LMS_PARM_SHAKE_L1_H5_W4, pub);
    bench_lms_sign_verify(WC_LMS_PARM_SHAKE_L1_H5_W4, pub);
    bench_lms_keygen(WC_LMS_PARM_SHAKE_L1_H5_W8, pub);
    bench_lms_sign_verify(WC_LMS_PARM_SHAKE_L1_H5_W8, pub);
    bench_lms_keygen(WC_LMS_PARM_SHAKE192_L1_H5_W4, pub);
    bench_lms_sign_verify(WC_LMS_PARM_SHAKE192_L1_H5_W4, pub);
    #undef LMS_PARAMS_BENCHED
    #define LMS_PARAMS_BENCHED
#endif /* WOLFSSL_LMS_SHAKE256 */

    return;
}

#endif /* if defined(WOLFSSL_HAVE_LMS) && !defined(WOLFSSL_LMS_VERIFY_ONLY) */

#if defined(WOLFSSL_HAVE_LMS) && defined(WOLFSSL_LMS_VERIFY_ONLY)
void bench_lms(void)
{
#ifdef BENCH_LMS_L1_H10_W8_VERIFY
    LmsKey       key;
    int          ret;
    int          freeKey = 0;
    int          times = 0;
    int          count = 0;
    double       start = 0.0F;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    ret = wc_LmsKey_Init(&key, HEAP_HINT, INVALID_DEVID);
    if (ret != 0) {
        printf("wc_LmsKey_Init failed: %d\n", ret);
    }
    else {
        freeKey = 1;
        ret = wc_LmsKey_SetParameters(&key, 1, 10, 8);
        if (ret != 0) {
            printf("wc_LmsKey_SetParameters failed: %d\n", ret);
        }
    }
    if (ret == 0) {
        ret = wc_LmsKey_ImportPubRaw(&key, bench_lms_l1_h10_w8_pub,
                                     sizeof_bench_lms_l1_h10_w8_pub);
        if (ret != 0) {
            printf("wc_LmsKey_ImportPubRaw failed: %d\n", ret);
        }
    }
    if (ret == 0) {
        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < ntimes; ++times) {
                ret = wc_LmsKey_Verify(&key, bench_lms_l1_h10_w8_sig,
                                       sizeof_bench_lms_l1_h10_w8_sig,
                                       bench_lms_l1_h10_w8_msg,
                                       sizeof_bench_lms_l1_h10_w8_msg);
                if (ret != 0) {
                    printf("wc_LmsKey_Verify failed: %d\n", ret);
                    break;
                }
                RECORD_MULTI_VALUE_STATS();
            }
            count += times;
        } while ((ret == 0) && (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           ));

        bench_stats_asym_finish(wc_LmsKey_ParmToStr(WC_LMS_PARM_L1_H10_W8),
                                (int)sizeof_bench_lms_l1_h10_w8_sig, "verify",
                                0, count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
        bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
    }

    if (freeKey) {
        wc_LmsKey_Free(&key);
    }
#endif
}
#endif /* WOLFSSL_HAVE_LMS && WOLFSSL_LMS_VERIFY_ONLY */

#if defined(WOLFSSL_HAVE_XMSS) && !defined(WOLFSSL_XMSS_VERIFY_ONLY)

static enum wc_XmssRc xmss_write_key_mem(const byte * priv, word32 privSz,
    void *context)
{
   /* WARNING: THIS IS AN INSECURE WRITE CALLBACK THAT SHOULD ONLY
    * BE USED FOR TESTING PURPOSES! Production applications should
    * write only to non-volatile storage. */
    XMEMCPY(context, priv, privSz);
    return WC_XMSS_RC_SAVED_TO_NV_MEMORY;
}

static enum wc_XmssRc xmss_read_key_mem(byte * priv, word32 privSz,
    void *context)
{
   /* WARNING: THIS IS AN INSECURE READ CALLBACK THAT SHOULD ONLY
    * BE USED FOR TESTING PURPOSES! */
    XMEMCPY(priv, context, privSz);
    return WC_XMSS_RC_READ_TO_MEMORY;
}

static void bench_xmss_sign_verify(const char * params)
{
    WC_RNG          rng;
    XmssKey         key;
    word32          pkSz = 0;
    word32          skSz = 0;
    int             freeRng = 0;
    int             freeKey = 0;
    unsigned char * sk = NULL;
    const char *    msg = "XMSS post quantum signature test";
    word32          msgSz = (word32) XSTRLEN(msg);
    int             ret = 0;
    byte *          sig = NULL;
    word32          sigSz = 0;
    int             times = 0;
    int             count = 0;
    double          start = 0.0F;

    bench_stats_prepare();

#ifndef HAVE_FIPS
    ret = wc_InitRng_ex(&rng, HEAP_HINT, INVALID_DEVID);
#else
    ret = wc_InitRng(&rng);
#endif
    if (ret != 0) {
        printf("error: wc_InitRng failed: %d\n", ret);
        goto exit_xmss_sign_verify;
    }

    freeRng = 1;

    ret = wc_XmssKey_Init(&key, HEAP_HINT, INVALID_DEVID);
    if (ret != 0) {
        printf("wc_XmssKey_Init failed: %d\n", ret);
        goto exit_xmss_sign_verify;
    }

    ret = wc_XmssKey_SetParamStr(&key, params);
    if (ret != 0) {
        printf("wc_XmssKey_SetParamStr failed: %d\n", ret);
        goto exit_xmss_sign_verify;
    }

    ret = wc_XmssKey_GetPubLen(&key, &pkSz);
    if (ret != 0) {
        printf("wc_XmssKey_GetPubLen failed: %d\n", ret);
        goto exit_xmss_sign_verify;
    }

    ret = wc_XmssKey_GetPrivLen(&key, &skSz);
    if (ret != 0 || skSz <= 0) {
        printf("error: wc_XmssKey_GetPrivLen failed\n");
        goto exit_xmss_sign_verify;
    }

    ret = wc_XmssKey_GetSigLen(&key, &sigSz);
    if (ret != 0 || sigSz <= 0) {
        printf("error: wc_XmssKey_GetSigLen failed\n");
        goto exit_xmss_sign_verify;
    }

    /* Allocate secret keys.*/
    sk = (unsigned char *)XMALLOC(skSz, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    if (sk == NULL) {
        printf("error: allocate xmss sk failed\n");
        goto exit_xmss_sign_verify;
    }

    /* Allocate signature array. */
    sig = (byte *)XMALLOC(sigSz, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    if (sig == NULL) {
        printf("error: allocate xmss sig failed\n");
        goto exit_xmss_sign_verify;
    }

    ret = wc_XmssKey_SetWriteCb(&key, xmss_write_key_mem);
    if (ret != 0) {
        printf("error: wc_XmssKey_SetWriteCb failed: %d\n", ret);
        goto exit_xmss_sign_verify;
    }

    ret = wc_XmssKey_SetReadCb(&key, xmss_read_key_mem);
    if (ret != 0) {
        printf("error: wc_XmssKey_SetReadCb failed: %d\n", ret);
        goto exit_xmss_sign_verify;
    }

    ret = wc_XmssKey_SetContext(&key, (void *)sk);
    if (ret != 0) {
        printf("error: wc_XmssKey_SetContext failed: %d\n", ret);
        goto exit_xmss_sign_verify;
    }

#if defined(DEBUG_WOLFSSL) || defined(WOLFSSL_DEBUG_NONBLOCK)
    printf("params: %s\n", params);
    printf("pkSz:   %d\n", pkSz);
    printf("skSz:   %d\n", skSz);
    printf("sigSz:  %d\n", sigSz);
#endif

    /* Making the private key is the bottleneck for larger heights. */
    count = 0;
    bench_stats_start(&count, &start);

    ret = wc_XmssKey_MakeKey(&key, &rng);
    if (ret != 0) {
        printf("wc_XmssKey_MakeKey failed: %d\n", ret);
        goto exit_xmss_sign_verify;
    }
    /* Can only do one at a time - state changes after make key. */

    count +=1;

    bench_stats_check(start);
    bench_stats_asym_finish(params, (int)skSz, "gen", 0, count, start, ret);

    freeKey = 1;

    count = 0;
    bench_stats_start(&count, &start);

    do {
        /* XMSS is stateful. Async queuing not practical. */
#ifndef WOLFSSL_WC_XMSS_SMALL
        for (times = 0; times < ntimes; ++times)
#else
        for (times = 0; times < 1; ++times)
#endif
        {
            if (!wc_XmssKey_SigsLeft(&key))
                break;
            ret = wc_XmssKey_Sign(&key, sig, &sigSz, (byte *) msg, msgSz);
            if (ret) {
                printf("wc_XmssKey_Sign failed: %d\n", ret);
                goto exit_xmss_sign_verify;
            }
        }
        count += times;
    } while (wc_XmssKey_SigsLeft(&key) && bench_stats_check(start));

    bench_stats_asym_finish(params, (int)sigSz, "sign", 0, count, start, ret);

    count = 0;
    bench_stats_start(&count, &start);

    do {
        /* XMSS is stateful. Async queuing not practical. */
        for (times = 0; times < ntimes; ++times) {
            ret = wc_XmssKey_Verify(&key, sig, sigSz, (byte *) msg, msgSz);
            if (ret) {
                printf("wc_XmssKey_Verify failed: %d\n", ret);
                goto exit_xmss_sign_verify;
            }
        }
        count += times;
    } while (bench_stats_check(start));

exit_xmss_sign_verify:
    bench_stats_asym_finish(params, (int)sigSz, "verify", 0, count, start, ret);

    /* Cleanup everything. */
    XFREE(sig, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    sig = NULL;

    XFREE(sk, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    sk = NULL;

    if (freeRng) {
        wc_FreeRng(&rng);
    }

    if (freeKey) {
        wc_XmssKey_Free(&key);
    }

    return;
}

void bench_xmss(int hash)
{
    /* All NIST SP 800-208 approved SHA256 XMSS/XMSS^MT parameter
     * sets.
     *
     * Note: not testing "XMSS-SHA2_16_256", "XMSS-SHA2_20_256",
     * and "XMSSMT-SHA2_60/3_256", because their keygen can be
     * very slow, their signatures and private keys quite large,
     * and xmss private keys are not portable across different
     * XMSS/XMSS^MT implementations.
     *
     * The bottleneck in key generation is the height of the first
     * level tree (or h/d).
     *
     * h is the total height of the hyper tree, and d the number of
     * trees.
     */
                                                            /* h/d    h   d */
#ifdef WC_XMSS_SHA256
    if (hash == WC_HASH_TYPE_SHA256) {
#if WOLFSSL_WC_XMSS_MIN_HASH_SIZE <= 256 && WOLFSSL_WC_XMSS_MAX_HASH_SIZE >= 256
#if WOLFSSL_XMSS_MIN_HEIGHT <= 10 && WOLFSSL_XMSS_MAX_HEIGHT >= 10
        bench_xmss_sign_verify("XMSS-SHA2_10_256");         /*  10   10   1 */
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 16 && WOLFSSL_XMSS_MAX_HEIGHT >= 16
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSS-SHA2_16_256");         /*  16   16   1 */
#endif
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 20 && WOLFSSL_XMSS_MAX_HEIGHT >= 20
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSS-SHA2_20_256");         /*  20   20   1 */
#endif
#endif
#endif /* HASH_SIZE 256 */
#if WOLFSSL_WC_XMSS_MIN_HASH_SIZE <= 192 && WOLFSSL_WC_XMSS_MAX_HASH_SIZE >= 192
#if WOLFSSL_XMSS_MIN_HEIGHT <= 10 && WOLFSSL_XMSS_MAX_HEIGHT >= 10
        bench_xmss_sign_verify("XMSS-SHA2_10_192");         /*  10   10   1 */
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 16 && WOLFSSL_XMSS_MAX_HEIGHT >= 16
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSS-SHA2_16_192");         /*  16   16   1 */
#endif
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 20 && WOLFSSL_XMSS_MAX_HEIGHT >= 20
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSS-SHA2_20_192");         /*  20   20   1 */
#endif
#endif
#endif /* HASH_SIZE 192 */
#if WOLFSSL_WC_XMSS_MIN_HASH_SIZE <= 256 && WOLFSSL_WC_XMSS_MAX_HASH_SIZE >= 256
#if WOLFSSL_XMSS_MIN_HEIGHT <= 20 && WOLFSSL_XMSS_MAX_HEIGHT >= 20
        bench_xmss_sign_verify("XMSSMT-SHA2_20/2_256");     /*  10   20   2 */
        bench_xmss_sign_verify("XMSSMT-SHA2_20/4_256");     /*   5   20   4 */
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 40 && WOLFSSL_XMSS_MAX_HEIGHT >= 40
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSSMT-SHA2_40/2_256");     /*  20   40   4 */
#endif
        bench_xmss_sign_verify("XMSSMT-SHA2_40/4_256");     /*  10   40   4 */
        bench_xmss_sign_verify("XMSSMT-SHA2_40/8_256");     /*   5   40   8 */
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 60 && WOLFSSL_XMSS_MAX_HEIGHT >= 60
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSSMT-SHA2_60/3_256");     /*  20   60   3 */
#endif
        bench_xmss_sign_verify("XMSSMT-SHA2_60/6_256");     /*  10   60   6 */
        bench_xmss_sign_verify("XMSSMT-SHA2_60/12_256");    /*   5   60  12 */
#endif
#endif /* HASH_SIZE 256 */
#if WOLFSSL_WC_XMSS_MIN_HASH_SIZE <= 192 && WOLFSSL_WC_XMSS_MAX_HASH_SIZE >= 192
#if WOLFSSL_XMSS_MIN_HEIGHT <= 20 && WOLFSSL_XMSS_MAX_HEIGHT >= 20
        bench_xmss_sign_verify("XMSSMT-SHA2_20/2_192");     /*  10   20   2 */
        bench_xmss_sign_verify("XMSSMT-SHA2_20/4_192");     /*   5   20   4 */
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 40 && WOLFSSL_XMSS_MAX_HEIGHT >= 40
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSSMT-SHA2_40/2_192");     /*  20   40   4 */
#endif
        bench_xmss_sign_verify("XMSSMT-SHA2_40/4_192");     /*  10   40   4 */
        bench_xmss_sign_verify("XMSSMT-SHA2_40/8_192");     /*   5   40   8 */
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 60 && WOLFSSL_XMSS_MAX_HEIGHT >= 60
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSSMT-SHA2_60/3_192");     /*  20   60   3 */
#endif
        bench_xmss_sign_verify("XMSSMT-SHA2_60/6_192");     /*  10   60   6 */
        bench_xmss_sign_verify("XMSSMT-SHA2_60/12_192");    /*   5   60  12 */
#endif
#endif /* HASH_SIZE 192 */
    }
#endif
#ifdef WC_XMSS_SHA512
#if WOLFSSL_WC_XMSS_MIN_HASH_SIZE <= 512 && WOLFSSL_WC_XMSS_MAX_HASH_SIZE >= 512
    if (hash == WC_HASH_TYPE_SHA512) {
#if WOLFSSL_XMSS_MIN_HEIGHT <= 10 && WOLFSSL_XMSS_MAX_HEIGHT >= 10
        bench_xmss_sign_verify("XMSS-SHA2_10_512");         /*  10   10   1 */
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 16 && WOLFSSL_XMSS_MAX_HEIGHT >= 16
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSS-SHA2_16_512");         /*  16   16   1 */
#endif
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 20 && WOLFSSL_XMSS_MAX_HEIGHT >= 20
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSS-SHA2_20_512");         /*  20   20   1 */
#endif
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 20 && WOLFSSL_XMSS_MAX_HEIGHT >= 20
        bench_xmss_sign_verify("XMSSMT-SHA2_20/2_512");     /*  10   20   2 */
        bench_xmss_sign_verify("XMSSMT-SHA2_20/4_512");     /*   5   20   4 */
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 40 && WOLFSSL_XMSS_MAX_HEIGHT >= 40
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSSMT-SHA2_40/2_512");     /*  20   40   4 */
#endif
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSSMT-SHA2_40/4_512");     /*  10   40   4 */
#endif
        bench_xmss_sign_verify("XMSSMT-SHA2_40/8_512");     /*   5   40   8 */
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 60 && WOLFSSL_XMSS_MAX_HEIGHT >= 60
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSSMT-SHA2_60/3_512");     /*  20   60   3 */
#endif
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSSMT-SHA2_60/6_512");     /*  10   60   6 */
#endif
        bench_xmss_sign_verify("XMSSMT-SHA2_60/12_512");    /*   5   60  12 */
#endif
    }
#endif /* HASH_SIZE 512 */
#endif
#ifdef WC_XMSS_SHAKE128
#if WOLFSSL_WC_XMSS_MIN_HASH_SIZE <= 256 && WOLFSSL_WC_XMSS_MAX_HASH_SIZE >= 256
    if (hash == WC_HASH_TYPE_SHAKE128) {
#if WOLFSSL_XMSS_MIN_HEIGHT <= 10 && WOLFSSL_XMSS_MAX_HEIGHT >= 10
        bench_xmss_sign_verify("XMSS-SHAKE_10_256");        /*  10   10   1 */
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 16 && WOLFSSL_XMSS_MAX_HEIGHT >= 16
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSS-SHAKE_16_256");        /*  16   16   1 */
#endif
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 20 && WOLFSSL_XMSS_MAX_HEIGHT >= 20
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSS-SHAKE_20_256");        /*  20   20   1 */
#endif
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 20 && WOLFSSL_XMSS_MAX_HEIGHT >= 20
        bench_xmss_sign_verify("XMSSMT-SHAKE_20/2_256");    /*  10   20   2 */
        bench_xmss_sign_verify("XMSSMT-SHAKE_20/4_256");    /*   5   20   4 */
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 40 && WOLFSSL_XMSS_MAX_HEIGHT >= 40
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSSMT-SHAKE_40/2_256");    /*  20   40   4 */
#endif
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSSMT-SHAKE_40/4_256");    /*  10   40   4 */
#endif
        bench_xmss_sign_verify("XMSSMT-SHAKE_40/8_256");    /*   5   40   8 */
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 60 && WOLFSSL_XMSS_MAX_HEIGHT >= 60
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSSMT-SHAKE_60/3_256");    /*  20   60   3 */
#endif
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSSMT-SHAKE_60/6_256");    /*  10   60   6 */
#endif
        bench_xmss_sign_verify("XMSSMT-SHAKE_60/12_256");   /*   5   60  12 */
#endif
    }
#endif /* HASH_SIZE 256 */
#endif
#ifdef WC_XMSS_SHAKE256
    if (hash == WC_HASH_TYPE_SHAKE256) {
#if WOLFSSL_WC_XMSS_MIN_HASH_SIZE <= 512 && WOLFSSL_WC_XMSS_MAX_HASH_SIZE >= 512
#if WOLFSSL_XMSS_MIN_HEIGHT <= 10 && WOLFSSL_XMSS_MAX_HEIGHT >= 10
        bench_xmss_sign_verify("XMSS-SHAKE_10_512");        /*  10   10   1 */
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 16 && WOLFSSL_XMSS_MAX_HEIGHT >= 16
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSS-SHAKE_16_512");        /*  16   16   1 */
#endif
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 20 && WOLFSSL_XMSS_MAX_HEIGHT >= 20
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSS-SHAKE_20_512");        /*  20   20   1 */
#endif
#endif
#endif /* HASH_SIZE 512 */
#if WOLFSSL_WC_XMSS_MIN_HASH_SIZE <= 256 && WOLFSSL_WC_XMSS_MAX_HASH_SIZE >= 256
#if WOLFSSL_XMSS_MIN_HEIGHT <= 10 && WOLFSSL_XMSS_MAX_HEIGHT >= 10
        bench_xmss_sign_verify("XMSS-SHAKE256_10_256");     /*  10   10   1 */
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 16 && WOLFSSL_XMSS_MAX_HEIGHT >= 16
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSS-SHAKE256_16_256");     /*  16   16   1 */
#endif
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 20 && WOLFSSL_XMSS_MAX_HEIGHT >= 20
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSS-SHAKE256_20_256");     /*  20   20   1 */
#endif
#endif
#endif /* HASH_SIZE 256 */
#if WOLFSSL_WC_XMSS_MIN_HASH_SIZE <= 192 && WOLFSSL_WC_XMSS_MAX_HASH_SIZE >= 192
#if WOLFSSL_XMSS_MIN_HEIGHT <= 10 && WOLFSSL_XMSS_MAX_HEIGHT >= 10
        bench_xmss_sign_verify("XMSS-SHAKE256_10_192");     /*  10   10   1 */
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 16 && WOLFSSL_XMSS_MAX_HEIGHT >= 16
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSS-SHAKE256_16_192");     /*  16   16   1 */
#endif
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 20 && WOLFSSL_XMSS_MAX_HEIGHT >= 20
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSS-SHAKE256_20_192");     /*  20   20   1 */
#endif
#endif
#endif /* HASH_SIZE 192 */
#if WOLFSSL_WC_XMSS_MIN_HASH_SIZE <= 512 && WOLFSSL_WC_XMSS_MAX_HASH_SIZE >= 512
#if WOLFSSL_XMSS_MIN_HEIGHT <= 20 && WOLFSSL_XMSS_MAX_HEIGHT >= 20
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSSMT-SHAKE_20/2_512");    /*  10   20   2 */
#endif
        bench_xmss_sign_verify("XMSSMT-SHAKE_20/4_512");    /*   5   20   4 */
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 40 && WOLFSSL_XMSS_MAX_HEIGHT >= 40
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSSMT-SHAKE_40/2_512");    /*  20   40   4 */
#endif
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSSMT-SHAKE_40/4_512");    /*  10   40   4 */
#endif
        bench_xmss_sign_verify("XMSSMT-SHAKE_40/8_512");    /*   5   40   8 */
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 60 && WOLFSSL_XMSS_MAX_HEIGHT >= 60
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSSMT-SHAKE_60/3_512");    /*  20   60   3 */
#endif
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSSMT-SHAKE_60/6_512");    /*  10   60   6 */
#endif
        bench_xmss_sign_verify("XMSSMT-SHAKE_60/12_512");   /*   5   60  12 */
#endif
#endif /* HASH_SIZE 512 */
#if WOLFSSL_WC_XMSS_MIN_HASH_SIZE <= 256 && WOLFSSL_WC_XMSS_MAX_HASH_SIZE >= 256
#if WOLFSSL_XMSS_MIN_HEIGHT <= 20 && WOLFSSL_XMSS_MAX_HEIGHT >= 20
        bench_xmss_sign_verify("XMSSMT-SHAKE256_20/2_256"); /*  10   20   2 */
        bench_xmss_sign_verify("XMSSMT-SHAKE256_20/4_256"); /*   5   20   4 */
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 40 && WOLFSSL_XMSS_MAX_HEIGHT >= 40
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSSMT-SHAKE256_40/2_256"); /*  20   40   4 */
#endif
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSSMT-SHAKE256_40/4_256"); /*  10   40   4 */
#endif
        bench_xmss_sign_verify("XMSSMT-SHAKE256_40/8_256"); /*   5   40   8 */
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 60 && WOLFSSL_XMSS_MAX_HEIGHT >= 60
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSSMT-SHAKE256_60/3_256"); /*  20   60   3 */
#endif
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSSMT-SHAKE256_60/6_256"); /*  10   60   6 */
#endif
        bench_xmss_sign_verify("XMSSMT-SHAKE256_60/12_256");/*   5   60  12 */
#endif
#endif /* HASH_SIZE 256 */
#if WOLFSSL_WC_XMSS_MIN_HASH_SIZE <= 192 && WOLFSSL_WC_XMSS_MAX_HASH_SIZE >= 192
#if WOLFSSL_XMSS_MIN_HEIGHT <= 20 && WOLFSSL_XMSS_MAX_HEIGHT >= 20
        bench_xmss_sign_verify("XMSSMT-SHAKE256_20/2_192"); /*  10   20   2 */
        bench_xmss_sign_verify("XMSSMT-SHAKE256_20/4_192"); /*   5   20   4 */
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 40 && WOLFSSL_XMSS_MAX_HEIGHT >= 40
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSSMT-SHAKE256_40/2_192"); /*  20   40   4 */
#endif
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSSMT-SHAKE256_40/4_192"); /*  10   40   4 */
#endif
        bench_xmss_sign_verify("XMSSMT-SHAKE256_40/8_192"); /*   5   40   8 */
#endif
#if WOLFSSL_XMSS_MIN_HEIGHT <= 60 && WOLFSSL_XMSS_MAX_HEIGHT >= 60
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSSMT-SHAKE256_60/3_192"); /*  20   60   3 */
#endif
#ifdef BENCH_XMSS_SLOW_KEYGEN
        bench_xmss_sign_verify("XMSSMT-SHAKE256_60/6_192"); /*  10   60   6 */
#endif
        bench_xmss_sign_verify("XMSSMT-SHAKE256_60/12_192");/*   5   60  12 */
#endif
#endif /* HASH_SIZE 192 */
    }
#endif
    return;
}
#endif /* if defined(WOLFSSL_HAVE_XMSS) && !defined(WOLFSSL_XMSS_VERIFY_ONLY) */

#if defined(WOLFSSL_HAVE_XMSS) && defined(WOLFSSL_XMSS_VERIFY_ONLY)
#ifdef BENCH_XMSS_SHA2_10_256_VERIFY
static void bench_xmss_verify(void)
{
    XmssKey      key;
    int          ret;
    int          freeKey = 0;
    int          times = 0;
    int          count = 0;
    double       start = 0.0F;
    const char * params = "XMSS-SHA2_10_256";
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    ret = wc_XmssKey_Init(&key, HEAP_HINT, INVALID_DEVID);
    if (ret != 0) {
        printf("wc_XmssKey_Init failed: %d\n", ret);
    }
    else {
        freeKey = 1;
        ret = wc_XmssKey_SetParamStr(&key, params);
        if (ret != 0) {
            printf("wc_XmssKey_SetParamStr failed: %d\n", ret);
        }
    }
    if (ret == 0) {
        ret = wc_XmssKey_ImportPubRaw(&key, bench_xmss_sha2_10_256_pub,
                                      sizeof_bench_xmss_sha2_10_256_pub);
        if (ret != 0) {
            printf("wc_XmssKey_ImportPubRaw failed: %d\n", ret);
        }
    }
    if (ret == 0) {
        bench_stats_start(&count, &start);
        do {
            for (times = 0; times < ntimes; ++times) {
                ret = wc_XmssKey_Verify(&key, bench_xmss_sha2_10_256_sig,
                                        sizeof_bench_xmss_sha2_10_256_sig,
                                        bench_xmss_sha2_10_256_msg,
                                        sizeof_bench_xmss_sha2_10_256_msg);
                if (ret != 0) {
                    printf("wc_XmssKey_Verify failed: %d\n", ret);
                    break;
                }
                RECORD_MULTI_VALUE_STATS();
            }
            count += times;
        } while ((ret == 0) && (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           ));

        bench_stats_asym_finish(params,
                                (int)sizeof_bench_xmss_sha2_10_256_sig,
                                "verify", 0, count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
        bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
    }

    if (freeKey) {
        wc_XmssKey_Free(&key);
    }
}
#endif /* BENCH_XMSS_SHA2_10_256_VERIFY */

void bench_xmss(int hash)
{
#ifdef BENCH_XMSS_SHA2_10_256_VERIFY
    if (hash == WC_HASH_TYPE_SHA256) {
        bench_xmss_verify();
    }
#endif
    (void)hash;
}
#endif /* WOLFSSL_HAVE_XMSS && WOLFSSL_XMSS_VERIFY_ONLY */

#if defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY)
void bench_slhdsa(int param)
{
    int ret = 0, count = 0;
    double start = 0;
    WC_DECLARE_VAR(key, SlhDsaKey, 1, HEAP_HINT);
    WC_DECLARE_VAR(key_vfy, SlhDsaKey, 1, HEAP_HINT);
    WC_DECLARE_VAR(sig, byte, WC_SLHDSA_MAX_SIG_LEN, HEAP_HINT);
    word32 sigLen;
    byte pk[2 * 32];
    word32 outLen;
    static const byte msg[] = {
        0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x20, 0x57, 0x6f,
        0x72, 0x6c, 0x64, 0x21
    };
    byte ctx[1];
    char name[30];
    int len;
    DECLARE_MULTI_VALUE_STATS_VARS()

    WC_ALLOC_VAR_EX(key_vfy, SlhDsaKey, 1, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER, goto exit);
    XMEMSET(key_vfy, 0, sizeof(*key_vfy));

    WC_ALLOC_VAR_EX(key, SlhDsaKey, 1, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER, goto exit);
    XMEMSET(key, 0, sizeof(*key));

    WC_ALLOC_VAR_EX(sig, byte, WC_SLHDSA_MAX_SIG_LEN, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER, goto exit);

    ret = wc_SlhDsaKey_Init(key, (enum SlhDsaParam)param, HEAP_HINT,
        INVALID_DEVID);
    if (ret != 0) {
        goto exit;
    }

    len = wc_SlhDsaKey_PublicSize(key) / 2 * 8;
    if (SLHDSA_IS_SHA2((enum SlhDsaParam)param)) {
        XMEMCPY(name, "SLH-DSA-SHA2-S", 15);
        if ((param & 1) == 1) {
            name[13] = 'F';
        }
    }
    else {
        /* SHAKE family: include the SHAKE token explicitly so output rows
         * are symmetric with the SHA2 branch (e.g. "SLH-DSA-SHAKE-S" /
         * "SLH-DSA-SHAKE-F" rather than the previous "SLH-DSA-S"). */
        XMEMCPY(name, "SLH-DSA-SHAKE-S", 16);
        if ((param & 1) == 1) {
            name[14] = 'F';
        }
    }

    bench_stats_start(&count, &start);
    do {
        ret = wc_SlhDsaKey_MakeKey(key, &gRng);
        if (ret != 0) {
           goto exit;
        }
        count++;
        RECORD_MULTI_VALUE_STATS();
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );
    bench_stats_asym_finish(name, len, "gen", 0, count, start, ret);
    #ifdef MULTI_VALUE_STATISTICS
        bench_multi_value_stats(max, min, sum, squareSum, runs);
    #endif

    PRIVATE_KEY_UNLOCK();
    RESET_MULTI_VALUE_STATS_VARS();
    bench_stats_start(&count, &start);
    do {
        sigLen = WC_SLHDSA_MAX_SIG_LEN;
        ret = wc_SlhDsaKey_Sign(key, ctx, 0, msg, (word32)sizeof(msg),
            sig, &sigLen, &gRng);
        if (ret != 0) {
            goto exit;
        }
        count++;
        RECORD_MULTI_VALUE_STATS();
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );
    PRIVATE_KEY_LOCK();
    bench_stats_asym_finish(name, len, "sign", 0, count, start, ret);
    #ifdef MULTI_VALUE_STATISTICS
        bench_multi_value_stats(max, min, sum, squareSum, runs);
    #endif

    outLen = (word32)sizeof(pk);
    ret = wc_SlhDsaKey_ExportPublic(key, pk, &outLen);
    if (ret != 0) {
        goto exit;
    }

    ret = wc_SlhDsaKey_Init(key_vfy, (enum SlhDsaParam)param, HEAP_HINT,
        INVALID_DEVID);
    if (ret != 0) {
        goto exit;
    }
    ret = wc_SlhDsaKey_ImportPublic(key_vfy, pk, outLen);
    if (ret != 0) {
        goto exit;
    }
    RESET_MULTI_VALUE_STATS_VARS();
    bench_stats_start(&count, &start);
    do {
        ret = wc_SlhDsaKey_Verify(key_vfy, ctx, 0, msg, (word32)sizeof(msg),
            sig, sigLen);
        if (ret != 0) {
            goto exit;
        }
        count++;
        RECORD_MULTI_VALUE_STATS();
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );
    bench_stats_asym_finish(name, len, "verify", 0, count, start, ret);
    #ifdef MULTI_VALUE_STATISTICS
        bench_multi_value_stats(max, min, sum, squareSum, runs);
    #endif

    /* Internal interface: sign M' directly (no M' construction). */
    PRIVATE_KEY_UNLOCK();
    RESET_MULTI_VALUE_STATS_VARS();
    bench_stats_start(&count, &start);
    do {
        sigLen = WC_SLHDSA_MAX_SIG_LEN;
        ret = wc_SlhDsaKey_SignMsgDeterministic(key, msg,
            (word32)sizeof(msg), sig, &sigLen);
        if (ret != 0) {
            goto exit;
        }
        count++;
        RECORD_MULTI_VALUE_STATS();
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );
    PRIVATE_KEY_LOCK();
    bench_stats_asym_finish(name, len, "sign-msg", 0, count, start, ret);
    #ifdef MULTI_VALUE_STATISTICS
        bench_multi_value_stats(max, min, sum, squareSum, runs);
    #endif

    RESET_MULTI_VALUE_STATS_VARS();
    bench_stats_start(&count, &start);
    do {
        ret = wc_SlhDsaKey_VerifyMsg(key_vfy, msg, (word32)sizeof(msg),
            sig, sigLen);
        if (ret != 0) {
            goto exit;
        }
        count++;
        RECORD_MULTI_VALUE_STATS();
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );
    bench_stats_asym_finish(name, len, "vrfy-msg", 0, count, start, ret);
    #ifdef MULTI_VALUE_STATISTICS
        bench_multi_value_stats(max, min, sum, squareSum, runs);
    #endif

#if !defined(NO_SHA256) && defined(WOLFSSL_SHA512)
    /* Pre-hash interface: hash message ONCE outside the timed loop (the
     * bench measures sign/verify, not the application-side hash), then sign
     * and verify the digest.  SHA-256 is only strong enough for category 1,
     * so larger parameter sets pre-hash with SHA-512, which is why both are
     * required here. */
    {
        byte digest[WC_SHA512_DIGEST_SIZE];
        word32 digestSz;
        enum wc_HashType phType;

        if (key->params->n == WC_SLHDSA_N_128) {
            phType = WC_HASH_TYPE_SHA256;
            digestSz = WC_SHA256_DIGEST_SIZE;
            ret = wc_Sha256Hash(msg, (word32)sizeof(msg), digest);
        }
        else {
            phType = WC_HASH_TYPE_SHA512;
            digestSz = WC_SHA512_DIGEST_SIZE;
            ret = wc_Sha512Hash(msg, (word32)sizeof(msg), digest);
        }
        if (ret != 0) {
            goto exit;
        }

        PRIVATE_KEY_UNLOCK();
        RESET_MULTI_VALUE_STATS_VARS();
        bench_stats_start(&count, &start);
        do {
            sigLen = WC_SLHDSA_MAX_SIG_LEN;
            ret = wc_SlhDsaKey_SignHashDeterministic(key, ctx, 0, digest,
                digestSz, phType, sig, &sigLen);
            if (ret != 0) {
                goto exit;
            }
            count++;
            RECORD_MULTI_VALUE_STATS();
        } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );
        PRIVATE_KEY_LOCK();
        bench_stats_asym_finish(name, len, "sign-pre", 0, count, start, ret);
        #ifdef MULTI_VALUE_STATISTICS
            bench_multi_value_stats(max, min, sum, squareSum, runs);
        #endif

        RESET_MULTI_VALUE_STATS_VARS();
        bench_stats_start(&count, &start);
        do {
            ret = wc_SlhDsaKey_VerifyHash(key_vfy, ctx, 0, digest,
                digestSz, phType, sig, sigLen);
            if (ret != 0) {
                goto exit;
            }
            count++;
            RECORD_MULTI_VALUE_STATS();
        } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );
        bench_stats_asym_finish(name, len, "vrfy-pre", 0, count, start, ret);
        #ifdef MULTI_VALUE_STATISTICS
            bench_multi_value_stats(max, min, sum, squareSum, runs);
        #endif
    }
#elif defined(WOLFSSL_SHAKE256)
    /* Reached without SHA-256, or without the SHA-512 the larger parameter
     * sets need.  SHAKE256 is strong enough for every parameter set. */
    {
        byte digest[WC_SHA3_512_DIGEST_SIZE];

        ret = wc_Shake256Hash(msg, (word32)sizeof(msg), digest,
            WC_SHA3_512_DIGEST_SIZE);
        if (ret != 0) {
            goto exit;
        }

        PRIVATE_KEY_UNLOCK();
        RESET_MULTI_VALUE_STATS_VARS();
        bench_stats_start(&count, &start);
        do {
            sigLen = WC_SLHDSA_MAX_SIG_LEN;
            ret = wc_SlhDsaKey_SignHashDeterministic(key, ctx, 0, digest,
                (word32)sizeof(digest), WC_HASH_TYPE_SHAKE256, sig, &sigLen);
            if (ret != 0) {
                goto exit;
            }
            count++;
            RECORD_MULTI_VALUE_STATS();
        } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );
        PRIVATE_KEY_LOCK();
        bench_stats_asym_finish(name, len, "sign-pre", 0, count, start, ret);
        #ifdef MULTI_VALUE_STATISTICS
            bench_multi_value_stats(max, min, sum, squareSum, runs);
        #endif

        RESET_MULTI_VALUE_STATS_VARS();
        bench_stats_start(&count, &start);
        do {
            ret = wc_SlhDsaKey_VerifyHash(key_vfy, ctx, 0, digest,
                (word32)sizeof(digest), WC_HASH_TYPE_SHAKE256, sig, sigLen);
            if (ret != 0) {
                goto exit;
            }
            count++;
            RECORD_MULTI_VALUE_STATS();
        } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );
        bench_stats_asym_finish(name, len, "vrfy-pre", 0, count, start, ret);
        #ifdef MULTI_VALUE_STATISTICS
            bench_multi_value_stats(max, min, sum, squareSum, runs);
        #endif
    }
#endif /* NO_SHA256 / WOLFSSL_SHAKE256 */

exit:
#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    if (key_vfy)
#endif
    {
        wc_SlhDsaKey_Free(key_vfy);
    }
#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    if (key)
#endif
    {
        wc_SlhDsaKey_Free(key);
    }

    WC_FREE_VAR_EX(key_vfy, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(key, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(sig, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
}
#endif

#if defined(WOLFSSL_HAVE_SLHDSA) && defined(WOLFSSL_SLHDSA_VERIFY_ONLY)
#ifdef BENCH_SLHDSA_128S_VERIFY
static void bench_slhdsa_verify(enum SlhDsaParam param, const char* name,
    const byte* pub, word32 pubSz, const byte* sig, word32 sigSz,
    const byte* msg, word32 msgSz)
{
    int ret = 0;
    int freeKey = 0;
    int count = 0;
    double start = 0.0F;
    WC_DECLARE_VAR(key, SlhDsaKey, 1, HEAP_HINT);
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    WC_ALLOC_VAR_EX(key, SlhDsaKey, 1, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER,
        ret = MEMORY_E);
    if (ret == 0) {
        ret = wc_SlhDsaKey_Init(key, param, HEAP_HINT, INVALID_DEVID);
        if (ret != 0) {
            printf("wc_SlhDsaKey_Init failed: %d\n", ret);
        }
    }
    if (ret == 0) {
        freeKey = 1;
        ret = wc_SlhDsaKey_ImportPublic(key, pub, pubSz);
        if (ret != 0) {
            printf("wc_SlhDsaKey_ImportPublic failed: %d\n", ret);
        }
    }
    if (ret == 0) {
        bench_stats_start(&count, &start);
        do {
            ret = wc_SlhDsaKey_Verify(key, NULL, 0, msg, msgSz, sig, sigSz);
            if (ret != 0) {
                printf("wc_SlhDsaKey_Verify failed: %d\n", ret);
                break;
            }
            count++;
            RECORD_MULTI_VALUE_STATS();
        } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
           || runs < minimum_runs
#endif
           );

        bench_stats_asym_finish(name, (int)(pubSz / 2 * 8), "verify", 0,
                                count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
        bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
    }

    if (freeKey) {
        wc_SlhDsaKey_Free(key);
    }
    WC_FREE_VAR_EX(key, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
}
#endif /* BENCH_SLHDSA_128S_VERIFY */

void bench_slhdsa(int param)
{
#ifdef WOLFSSL_SLHDSA_PARAM_128S
    if (param == SLHDSA_SHAKE128S) {
        bench_slhdsa_verify(SLHDSA_SHAKE128S, "SLH-DSA-SHAKE-S",
            bench_slhdsa_shake128s_pub, sizeof_bench_slhdsa_shake128s_pub,
            bench_slhdsa_shake128s_sig, sizeof_bench_slhdsa_shake128s_sig,
            bench_slhdsa_shake128s_msg, sizeof_bench_slhdsa_shake128s_msg);
    }
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_128S
    if (param == SLHDSA_SHA2_128S) {
        bench_slhdsa_verify(SLHDSA_SHA2_128S, "SLH-DSA-SHA2-S",
            bench_slhdsa_sha2_128s_pub, sizeof_bench_slhdsa_sha2_128s_pub,
            bench_slhdsa_sha2_128s_sig, sizeof_bench_slhdsa_sha2_128s_sig,
            bench_slhdsa_sha2_128s_msg, sizeof_bench_slhdsa_sha2_128s_msg);
    }
#endif
    (void)param;
}
#endif /* WOLFSSL_HAVE_SLHDSA && WOLFSSL_SLHDSA_VERIFY_ONLY */

#if defined(HAVE_ECC) && !defined(WC_NO_RNG)

/* Maximum ECC name plus null terminator:
 * "ECC   [%15s]" and "ECDHE [%15s]" and "ECDSA [%15s]" */
#define BENCH_ECC_NAME_SZ (ECC_MAXNAME + 8)

/* Room for an ECIES op description: the longest bench_desc_words
 * encrypt/decrypt word, "-", a cipher label such as "AES256GCM", and the null
 * terminator, e.g. "decrypt-AES256GCM". */
#define BENCH_ECIES_DESC_SZ 32

/* run all benchmarks on a curve */
void bench_ecc_curve(int curveId)
{
    if (bench_all || (bench_asym_algs & BENCH_ECC_MAKEKEY)) {
    #ifndef NO_SW_BENCH
        bench_eccMakeKey(0, curveId);
    #endif
    #if defined(BENCH_DEVID)
        bench_eccMakeKey(1, curveId);
    #endif
    }
    if (bench_all || (bench_asym_algs & BENCH_ECC)) {
    #ifndef NO_SW_BENCH
        bench_ecc(0, curveId);
    #endif
    #if defined(BENCH_DEVID)
        bench_ecc(1, curveId);
    #endif
    }
    #ifdef HAVE_ECC_ENCRYPT
    if (bench_all || (bench_asym_algs & BENCH_ECC_ENCRYPT)) {
    #ifndef NO_SW_BENCH
        bench_eccEncrypt(0, curveId);
    #endif
    #if defined(BENCH_DEVID)
        bench_eccEncrypt(1, curveId);
    #endif
    #ifdef WC_BENCH_ECIES_KDF
        #ifndef NO_SW_BENCH
        bench_eccEncryptKdf(0, curveId);
        #endif
        #if defined(BENCH_DEVID)
        bench_eccEncryptKdf(1, curveId);
        #endif
    #endif
    }
    #endif
}


void bench_eccMakeKey(int useDeviceID, int curveId)
{
    int ret = 0, i, times, count = 0, pending = 0;
    int deviceID;
    int keySize = 0;
    WC_DECLARE_ARRAY(genKey, ecc_key, BENCH_MAX_PENDING,
                     sizeof(ecc_key), HEAP_HINT);
    char name[BENCH_ECC_NAME_SZ];
    double start = 0;
    const char**desc = bench_desc_words[lng_index];
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    WC_CALLOC_ARRAY(genKey, ecc_key, BENCH_MAX_PENDING,
                     sizeof(ecc_key), HEAP_HINT);

    deviceID = useDeviceID ? devId : INVALID_DEVID;
    keySize = wc_ecc_get_curve_size_from_id(curveId);

    /* ECC Make Key */
    bench_stats_start(&count, &start);
    do {
        /* while free pending slots in queue, submit ops */
        for (times = 0; times < agreeTimes || pending > 0; ) {
            bench_async_poll(&pending);

            for (i = 0; i < BENCH_MAX_PENDING; i++) {
                if (bench_async_check(&ret,
                                      BENCH_ASYNC_GET_DEV(genKey[i]), 0,
                                      &times, agreeTimes, &pending)) {

                    wc_ecc_free(genKey[i]);
                    ret = wc_ecc_init_ex(genKey[i], HEAP_HINT, deviceID);
                    if (ret < 0) {
                        goto exit;
                    }

                    ret = wc_ecc_make_key_ex(&gRng, keySize, genKey[i],
                            curveId);
                    if (!bench_async_handle(&ret,
                                BENCH_ASYNC_GET_DEV(genKey[i]), 0, &times,
                                &pending)) {
                        goto exit;
                    }
                }
            } /* for i */
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

exit:
    (void)XSNPRINTF(name, BENCH_ECC_NAME_SZ, "ECC   [%15s]",
            wc_ecc_get_name(curveId));
    bench_stats_asym_finish(name, keySize * 8, desc[2],
                            useDeviceID, count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    /* cleanup */
    if (WC_ARRAY_OK(genKey)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_ecc_free(genKey[i]);
        }
        WC_FREE_ARRAY(genKey, BENCH_MAX_PENDING, HEAP_HINT);
    }
}


void bench_ecc(int useDeviceID, int curveId)
{
    int ret = 0, i, times, count, pending = 0;
    int deviceID;
    int  keySize;
    int  dgstSize;
    char name[BENCH_ECC_NAME_SZ];
    WC_DECLARE_ARRAY(genKey, ecc_key, BENCH_MAX_PENDING,
                     sizeof(ecc_key), HEAP_HINT);
#ifdef HAVE_ECC_DHE
    WC_DECLARE_ARRAY(genKey2, ecc_key, BENCH_MAX_PENDING,
                     sizeof(ecc_key), HEAP_HINT);
#endif

#if !defined(NO_ASN) && defined(HAVE_ECC_SIGN)
    #ifdef HAVE_ECC_VERIFY
        int verify[BENCH_MAX_PENDING];
    #endif
#endif

    word32 x[BENCH_MAX_PENDING];
    double start = 0;
    const char**desc = bench_desc_words[lng_index];
    DECLARE_MULTI_VALUE_STATS_VARS()

#ifdef HAVE_ECC_DHE
    WC_DECLARE_ARRAY(shared, byte,
                     BENCH_MAX_PENDING, MAX_ECC_BYTES, HEAP_HINT);
#endif

#if !defined(NO_ASN) && defined(HAVE_ECC_SIGN)
    WC_DECLARE_ARRAY(sig, byte,
                     BENCH_MAX_PENDING, ECC_MAX_SIG_SIZE, HEAP_HINT);
    WC_DECLARE_ARRAY(digest, byte,
                     BENCH_MAX_PENDING, WC_MAX_DIGEST_SIZE, HEAP_HINT);
#endif

    bench_stats_prepare();

#if !defined(NO_ASN) && defined(HAVE_ECC_SIGN)
    /* old scan-build misfires -Wmaybe-uninitialized on these. */
    XMEMSET(sig, 0, sizeof(sig));
    XMEMSET(digest, 0, sizeof(digest));
#endif

#ifdef HAVE_ECC_DHE
    XMEMSET(shared, 0, sizeof(shared));
#endif
    WC_CALLOC_ARRAY(genKey, ecc_key, BENCH_MAX_PENDING,
                     sizeof(ecc_key), HEAP_HINT);

#ifdef HAVE_ECC_DHE
    WC_CALLOC_ARRAY(genKey2, ecc_key, BENCH_MAX_PENDING,
                     sizeof(ecc_key), HEAP_HINT);
    WC_ALLOC_ARRAY(shared, byte,
                  BENCH_MAX_PENDING, MAX_ECC_BYTES, HEAP_HINT);
#endif

#if !defined(NO_ASN) && defined(HAVE_ECC_SIGN)
    WC_ALLOC_ARRAY(sig, byte, BENCH_MAX_PENDING, ECC_MAX_SIG_SIZE, HEAP_HINT);
    /* digest[] is the largest size, so it still fits after the bump below. */
    WC_ALLOC_ARRAY(digest, byte, BENCH_MAX_PENDING, WC_MAX_DIGEST_SIZE,
        HEAP_HINT);
#endif
    deviceID = useDeviceID ? devId : INVALID_DEVID;

    keySize = wc_ecc_get_curve_size_from_id(curveId);
    if (keySize < 28) {
        /* SHA-1 */
        dgstSize = 20;
    }
    else if (keySize < 32) {
        /* SHA-224/SHA512-224/SHA3-224 */
        dgstSize = 28;
    }
    else if (keySize < 48) {
        /* SHA-256/SHA512-256/SHA3-256 */
        dgstSize = 32;
    }
    else if (keySize < 64) {
        /* SHA-384/SHA3-384 */
        dgstSize = 48;
    }
    else {
        /* SHA-512/SHA3-512 */
        dgstSize = 64;
    }
    if (dgstSize > WC_MAX_DIGEST_SIZE) {
        dgstSize = WC_MAX_DIGEST_SIZE;
    }
    /* Small curves give a digest below the sign minimum, so bump it up and
     * keep it inside the buffer. */
    if ((WC_MIN_DIGEST_SIZE_FOR_SIGN <= WC_MAX_DIGEST_SIZE) &&
            (dgstSize < WC_MIN_DIGEST_SIZE_FOR_SIGN)) {
        dgstSize = WC_MIN_DIGEST_SIZE_FOR_SIGN;
    }

    /* init keys */
    for (i = 0; i < BENCH_MAX_PENDING; i++) {
        /* setup an context for each key */
        if ((ret = bench_EccInit_Pair(genKey[i], keySize, HEAP_HINT,
                                      deviceID)) < 0) {
            goto exit;
        }
#if defined(WOLFSSL_MICROCHIP_TA100)
        genKey[i]->slot = atmel_ecc_alloc(ATMEL_SLOT_ECDHE_ALICE);
#endif
        ret = wc_ecc_make_key_ex(&gRng, keySize, genKey[i], curveId);
    #ifdef WOLFSSL_ASYNC_CRYPT
        ret = wc_AsyncWait(ret, &genKey[i]->asyncDev, WC_ASYNC_FLAG_NONE);
    #endif
        if (ret < 0) {
            goto exit;
        }

    #ifdef HAVE_ECC_DHE
        if ((ret = wc_ecc_init_ex(genKey2[i], HEAP_HINT, deviceID)) < 0) {
            goto exit;
        }
#if defined(WOLFSSL_MICROCHIP_TA100)
        genKey2[i]->slot = atmel_ecc_alloc(ATMEL_SLOT_ECDHE_BOB);
#endif
        if ((ret = wc_ecc_make_key_ex(&gRng, keySize, genKey2[i],
                    curveId)) > 0) {
            goto exit;
        }
    #endif
    }

#ifdef HAVE_ECC_DHE
#if defined(ECC_TIMING_RESISTANT) && (!defined(HAVE_FIPS) || \
    (!defined(HAVE_FIPS_VERSION) || (HAVE_FIPS_VERSION != 2))) && \
    !defined(HAVE_SELFTEST)
    for (i = 0; i < BENCH_MAX_PENDING; i++) {
        (void)wc_ecc_set_rng(genKey[i], &gRng);
    }
#endif

    /* ECC Shared Secret */
    bench_stats_start(&count, &start);
    PRIVATE_KEY_UNLOCK();
    do {
        for (times = 0; times < agreeTimes || pending > 0; ) {
            bench_async_poll(&pending);

            /* while free pending slots in queue, submit ops */
            for (i = 0; i < BENCH_MAX_PENDING; i++) {
                if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(genKey[i]), 1,
                                      &times, agreeTimes, &pending)) {
                    x[i] = (word32)keySize;
                    ret = wc_ecc_shared_secret(genKey[i], genKey2[i],
                            shared[i], &x[i]);
                    if (!bench_async_handle(&ret,
                                BENCH_ASYNC_GET_DEV(genKey[i]), 1, &times,
                                &pending)) {
                        goto exit_ecdhe;
                    }
                }
            } /* for i */
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    PRIVATE_KEY_UNLOCK();
exit_ecdhe:
    (void)XSNPRINTF(name, BENCH_ECC_NAME_SZ, "ECDHE [%15s]",
                    wc_ecc_get_name(curveId));

    bench_stats_asym_finish(name, keySize * 8, desc[3],
                            useDeviceID, count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    RESET_MULTI_VALUE_STATS_VARS();

    if (ret < 0) {
        goto exit;
    }

#endif /* HAVE_ECC_DHE */

#if !defined(NO_ASN) && defined(HAVE_ECC_SIGN)

    /* Init digest to sign */
    for (i = 0; i < BENCH_MAX_PENDING; i++) {
        for (count = 0; count < dgstSize; count++) {
            digest[i][count] = (byte)count;
        }
    }

    /* ECC Sign */
    bench_stats_start(&count, &start);
    do {
        for (times = 0; times < agreeTimes || pending > 0; ) {
            bench_async_poll(&pending);

            /* while free pending slots in queue, submit ops */
            for (i = 0; i < BENCH_MAX_PENDING; i++) {
                if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(genKey[i]), 1,
                                      &times, agreeTimes, &pending)) {

                    if (genKey[i]->state == 0) {
                        x[i] = ECC_MAX_SIG_SIZE;
                    }

                    ret = wc_ecc_sign_hash(digest[i], (word32)dgstSize, sig[i],
                                           &x[i], GLOBAL_RNG, genKey[i]);

                    if (!bench_async_handle(&ret,
                                BENCH_ASYNC_GET_DEV(genKey[i]), 1, &times,
                                &pending)) {
                        goto exit_ecdsa_sign;
                    }
                } /* bench_async_check */
            } /* for i */
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

exit_ecdsa_sign:
    (void)XSNPRINTF(name, BENCH_ECC_NAME_SZ, "ECDSA [%15s]",
                    wc_ecc_get_name(curveId));

    bench_stats_asym_finish(name, keySize * 8, desc[4],
                            useDeviceID, count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    RESET_MULTI_VALUE_STATS_VARS();

    if (ret < 0) {
        goto exit;
    }

#ifdef HAVE_ECC_VERIFY

    /* ECC Verify */
    bench_stats_start(&count, &start);
    do {
        for (times = 0; times < agreeTimes || pending > 0; ) {
            bench_async_poll(&pending);

            /* while free pending slots in queue, submit ops */
            for (i = 0; i < BENCH_MAX_PENDING; i++) {
                if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(genKey[i]), 1,
                                      &times, agreeTimes, &pending)) {
                    if (genKey[i]->state == 0) {
                        verify[i] = 0;
                    }

                    ret = wc_ecc_verify_hash(sig[i], x[i], digest[i],
                                             (word32)dgstSize, &verify[i],
                                             genKey[i]);

                    if (!bench_async_handle(&ret,
                                            BENCH_ASYNC_GET_DEV(genKey[i]),
                                                                1, &times,
                                                                &pending)) {
                        goto exit_ecdsa_verify;
                    }
                } /* if bench_async_check */
            } /* for i */
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

exit_ecdsa_verify:
    (void)XSNPRINTF(name, BENCH_ECC_NAME_SZ, "ECDSA [%15s]",
                    wc_ecc_get_name(curveId));

    bench_stats_asym_finish(name, keySize * 8, desc[5],
                            useDeviceID, count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
#endif /* HAVE_ECC_VERIFY */
#endif /* !NO_ASN && HAVE_ECC_SIGN */

exit:

    /* cleanup */
    if (WC_ARRAY_OK(genKey)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++)
            wc_ecc_free(genKey[i]);
        WC_FREE_ARRAY(genKey, BENCH_MAX_PENDING, HEAP_HINT);
    }
    #ifdef HAVE_ECC_DHE
    if (WC_ARRAY_OK(genKey2)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++)
            wc_ecc_free(genKey2[i]);
        WC_FREE_ARRAY(genKey2, BENCH_MAX_PENDING, HEAP_HINT);
    }
    #endif

#ifdef HAVE_ECC_DHE
    WC_FREE_ARRAY(shared, BENCH_MAX_PENDING, HEAP_HINT);
#endif
#if !defined(NO_ASN) && defined(HAVE_ECC_SIGN)
    WC_FREE_ARRAY(sig, BENCH_MAX_PENDING, HEAP_HINT);
    WC_FREE_ARRAY(digest, BENCH_MAX_PENDING, HEAP_HINT);
#endif
#if defined(WOLFSSL_MICROCHIP_TA100)
    atmel_ecc_free(ATMEL_SLOT_ECDHE_ALICE);
    atmel_ecc_free(ATMEL_SLOT_ECDHE_BOB);
#endif
    (void)useDeviceID;
    (void)pending;
    (void)x;
    (void)count;
    (void)times;
    (void)desc;
    (void)start;
    (void)name;
}


#ifdef HAVE_ECC_ENCRYPT
/* Drive an ECIES exchange context to the SALT_SET state with fixed salts and a
 * chosen DEM cipher.  The ECIES contexts are single-use per message, so the
 * per-cipher benchmark loops reset and re-prime the context before each op.
 * Fixed salts let the encrypt/decrypt directions agree (required for GCM's
 * authentication tag to verify). */
/* The two ways to key an ECIES context. SALTX is the client/server salt
 * exchange, which also sets a MAC salt. KDF sets the salt and context. */
#define BENCH_ECIES_MODE_SALTX 0
#define BENCH_ECIES_MODE_KDF   1

#ifdef WC_BENCH_ECIES_KDF
/* KDF salt and context for BENCH_ECIES_MODE_KDF. Both sides use the same
 * values, so the derived keys match without the salt exchange. */
static const byte bench_eciesKdfSalt[EXCHANGE_SALT_SZ] = {
    0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,
    0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f
};
static const byte bench_eciesKdfInfo[] = {
    0x30,0x31,0x32,0x33,0x34,0x35,0x36,0x37,
    0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x3e,0x3f
};
#endif

static int bench_ecies_prep(ecEncCtx* ctx, byte encAlgo, int ctxMode,
                            const byte* ownSalt, const byte* peerSalt)
{
    int   ret;
    byte* own;

    ret = wc_ecc_ctx_reset(ctx, &gRng);
    if (ret == 0)
        ret = wc_ecc_ctx_set_algo(ctx, encAlgo, ecHKDF_SHA256, ecHMAC_SHA256);
    if (ret != 0)
        return ret;

#ifdef WC_BENCH_ECIES_KDF
    if (ctxMode == BENCH_ECIES_MODE_KDF) {
        ret = wc_ecc_ctx_set_kdf_salt(ctx, bench_eciesKdfSalt,
                                      EXCHANGE_SALT_SZ);
        if (ret == 0)
            ret = wc_ecc_ctx_set_info(ctx, bench_eciesKdfInfo,
                                      (int)sizeof(bench_eciesKdfInfo));
        return ret;
    }
#else
    (void)ctxMode;
#endif

    own = (byte*)wc_ecc_ctx_get_own_salt(ctx);
    if (own == NULL)
        return BAD_FUNC_ARG;
    XMEMCPY(own, ownSalt, EXCHANGE_SALT_SZ);
    return wc_ecc_ctx_set_peer_salt(ctx, peerSalt);
}

static void bench_eccEncryptEx(int useDeviceID, int curveId, int ctxMode)
{
#define BENCH_ECCENCRYPT_MSG_SIZE 48
#ifdef WOLFSSL_ECIES_GEN_IV
    /* GEN_IV adds a nonce to the output, so leave room for one AES block or
     * the call fails before the GCM rows run. */
    #define BENCH_ECCENCRYPT_IV_ROOM 16
#else
    #define BENCH_ECCENCRYPT_IV_ROOM 0
#endif
#define BENCH_ECCENCRYPT_OUT_SIZE (BENCH_ECCENCRYPT_MSG_SIZE + \
                                   WC_SHA256_DIGEST_SIZE + \
                                   BENCH_ECCENCRYPT_IV_ROOM + \
                                   (MAX_ECC_BITS+3)/4 + 2)
    word32   outSz = BENCH_ECCENCRYPT_OUT_SIZE;
#ifdef WOLFSSL_SMALL_STACK
    ecc_key *userA = NULL, *userB = NULL;
    byte    *msg = NULL;
    byte    *out = NULL;
#else
    ecc_key userA[1], userB[1];
    byte    msg[BENCH_ECCENCRYPT_MSG_SIZE];
    byte    out[BENCH_ECCENCRYPT_OUT_SIZE];
#endif
    char    name[BENCH_ECC_NAME_SZ];
    int     keySize;
    word32  bench_plainSz = bench_size;
    int     ret, i, count;
    double start;
    const char**desc = bench_desc_words[lng_index];
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

#ifdef WOLFSSL_SMALL_STACK
    userA = (ecc_key *)XMALLOC(sizeof(*userA),
                               HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    userB = (ecc_key *)XMALLOC(sizeof(*userB),
                               HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    msg = (byte *)XMALLOC(BENCH_ECCENCRYPT_MSG_SIZE,
                          HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    out = (byte *)XMALLOC(outSz,
                          HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    if ((! userA) || (! userB) || (! msg) || (! out)) {
        printf("bench_eccEncrypt malloc failed\n");
        goto exit;
    }
#endif

    keySize = wc_ecc_get_curve_size_from_id(curveId);
    ret = wc_ecc_init_ex(userA, HEAP_HINT, useDeviceID ? devId : INVALID_DEVID);
    if (ret != 0) {
        printf("wc_ecc_encrypt make key A failed: %d\n", ret);
        goto exit;
    }

    ret = wc_ecc_init_ex(userB, HEAP_HINT, useDeviceID ? devId : INVALID_DEVID);
    if (ret != 0) {
        printf("wc_ecc_encrypt make key B failed: %d\n", ret);
        goto exit;
    }

#if defined(ECC_TIMING_RESISTANT) && (!defined(HAVE_FIPS) || \
    (!defined(HAVE_FIPS_VERSION) || (HAVE_FIPS_VERSION != 2))) && \
    !defined(HAVE_SELFTEST)
    ret = wc_ecc_set_rng(userA, &gRng);
    if (ret != 0) {
        goto exit;
    }
    ret = wc_ecc_set_rng(userB, &gRng);
    if (ret != 0) {
        goto exit;
    }
#endif

    ret = wc_ecc_make_key_ex(&gRng, keySize, userA, curveId);
#ifdef WOLFSSL_ASYNC_CRYPT
    ret = wc_AsyncWait(ret, &userA->asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    if (ret != 0)
        goto exit;
    ret = wc_ecc_make_key_ex(&gRng, keySize, userB, curveId);
#ifdef WOLFSSL_ASYNC_CRYPT
    ret = wc_AsyncWait(ret, &userB->asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    if (ret != 0)
        goto exit;

    for (i = 0; i < BENCH_ECCENCRYPT_MSG_SIZE; i++) {
        msg[i] = (byte)i;
    }

    /* One enc/dec benchmark pair per DEM cipher available in this build so the
     * AES-CBC/CTR/GCM variants can be compared side by side.  A trailing {0,NULL}
     * sentinel keeps the table non-empty when only one cipher is enabled. */
    {
        WOLFSSL_SMALL_STACK_STATIC const byte fixedCliSalt[EXCHANGE_SALT_SZ] = {
            0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
            0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
        };
        WOLFSSL_SMALL_STACK_STATIC const byte fixedSrvSalt[EXCHANGE_SALT_SZ] = {
            0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
            0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
        };
        static const struct { byte algo; const char* label; } eciesCiphers[] = {
        #if !defined(NO_AES) && defined(HAVE_AES_CBC)
            #ifdef WOLFSSL_AES_128
            { ecAES_128_CBC, "AES128CBC" },
            #endif
            #ifdef WOLFSSL_AES_256
            { ecAES_256_CBC, "AES256CBC" },
            #endif
        #endif
        #if !defined(NO_AES) && defined(WOLFSSL_AES_COUNTER)
            #ifdef WOLFSSL_AES_128
            { ecAES_128_CTR, "AES128CTR" },
            #endif
            #ifdef WOLFSSL_AES_256
            { ecAES_256_CTR, "AES256CTR" },
            #endif
        #endif
        /* GCM works with any of the three nonce sources, so allow all of them
         * here and an older build still benchmarks GCM. */
        #if !defined(NO_AES) && defined(HAVE_AESGCM) && \
            (defined(WOLFSSL_ECIES_OLD) || \
             defined(WOLFSSL_ECIES_STATIC_GCM_NONCE) || \
             defined(WOLFSSL_ECIES_GEN_IV))
            #ifdef WOLFSSL_AES_128
            { ecAES_128_GCM, "AES128GCM" },
            #endif
            #ifdef WOLFSSL_AES_256
            { ecAES_256_GCM, "AES256GCM" },
            #endif
        #endif
            { 0, NULL } /* sentinel */
        };
        ecEncCtx* cliCtx = wc_ecc_ctx_new(REQ_RESP_CLIENT, &gRng);
        ecEncCtx* srvCtx = wc_ecc_ctx_new(REQ_RESP_SERVER, &gRng);
        char      encDesc[BENCH_ECIES_DESC_SZ];
        char      decDesc[BENCH_ECIES_DESC_SZ];
        size_t    c;
    #ifdef WOLFSSL_ECIES_OLD
        /* OLD format carries no ephemeral point, so decrypt needs the sender's
         * public key. */
        ecc_key*  decPubKey = userA;
    #else
        /* SEC1 decrypt imports the ephemeral point into its pubKey argument, so
         * pass NULL to avoid clobbering userA between cipher iterations. */
        ecc_key*  decPubKey = NULL;
    #endif

        (void)XSNPRINTF(name, BENCH_ECC_NAME_SZ, "ECC   [%15s]",
                        wc_ecc_get_name(curveId));

        if (cliCtx == NULL || srvCtx == NULL) {
            printf("bench_eccEncrypt ctx alloc failed\n");
            wc_ecc_ctx_free(cliCtx);
            wc_ecc_ctx_free(srvCtx);
            goto exit;
        }

    #ifdef WOLF_CRYPTO_CB
        /* ECIES picks its device from the context, not the keys.  Without
         * this the -dev rows would time software but be labeled as device
         * rows.  bench_ecies_prep() resets the contexts each round, and a
         * reset keeps the devId. */
        if (useDeviceID) {
            if (wc_ecc_ctx_set_dev_id(cliCtx, devId) != 0 ||
                wc_ecc_ctx_set_dev_id(srvCtx, devId) != 0) {
                printf("bench_eccEncrypt ctx set dev id failed\n");
                wc_ecc_ctx_free(cliCtx);
                wc_ecc_ctx_free(srvCtx);
                goto exit;
            }
        }
    #endif

        for (c = 0; eciesCiphers[c].label != NULL; c++) {
            byte algo = eciesCiphers[c].algo;
            /* Tag the KDF rows so they do not read as the default ones. */
            const char* modeTag =
                (ctxMode == BENCH_ECIES_MODE_KDF) ? "-kdf" : "";

            (void)XSNPRINTF(encDesc, sizeof(encDesc), "%s-%s%s", desc[6],
                            eciesCiphers[c].label, modeTag);
            (void)XSNPRINTF(decDesc, sizeof(decDesc), "%s-%s%s", desc[7],
                            eciesCiphers[c].label, modeTag);

            /* encrypt msg to B */
            bench_stats_start(&count, &start);
            do {
                for (i = 0; i < ntimes; i++) {
                    outSz = BENCH_ECCENCRYPT_OUT_SIZE;
                    ret = bench_ecies_prep(cliCtx, algo, ctxMode, fixedCliSalt,
                                           fixedSrvSalt);
                    if (ret == 0)
                        ret = wc_ecc_encrypt(userA, userB, msg,
                                BENCH_ECCENCRYPT_MSG_SIZE, out, &outSz, cliCtx);
                    if (ret != 0) {
                        /* on err we must fall through to next finish
                         * for restore vector register. */
                        printf("wc_ecc_encrypt failed! %d\n", ret);
                        goto ecc_encrypt_exit;
                    }
                    RECORD_MULTI_VALUE_STATS();
                }
                count += i;
            } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
               || runs < minimum_runs
#endif
               );
ecc_encrypt_exit:
            bench_stats_asym_finish(name, keySize * 8, encDesc, useDeviceID,
                                    count, start, ret);

            if (ret != 0) {
                wc_ecc_ctx_free(cliCtx);
                wc_ecc_ctx_free(srvCtx);
                goto exit;
            }
#ifdef MULTI_VALUE_STATISTICS
            bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
            RESET_MULTI_VALUE_STATS_VARS();

            /* decrypt the last ciphertext produced above (fixed salts make the
             * server's derived keys match the client's, so GCM auth passes) */
            bench_stats_start(&count, &start);
            do {
                for (i = 0; i < ntimes; i++) {
                    bench_plainSz = bench_size;
                    ret = bench_ecies_prep(srvCtx, algo, ctxMode, fixedSrvSalt,
                                           fixedCliSalt);
                    if (ret == 0)
                        ret = wc_ecc_decrypt(userB, decPubKey, out, outSz,
                                bench_plain, &bench_plainSz, srvCtx);
                    if (ret != 0) {
                        /* on err we must fall through to next finish
                         * for restore vector register. */
                        printf("wc_ecc_decrypt failed! %d\n", ret);
                        goto ecc_decrypt_exit;
                    }
                    RECORD_MULTI_VALUE_STATS();
                }
                count += i;
            } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
               || runs < minimum_runs
#endif
               );
ecc_decrypt_exit:
            bench_stats_asym_finish(name, keySize * 8, decDesc, useDeviceID,
                                    count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
            bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
            RESET_MULTI_VALUE_STATS_VARS();
        }

        wc_ecc_ctx_free(cliCtx);
        wc_ecc_ctx_free(srvCtx);
    }

exit:

    /* cleanup */
#ifdef WOLFSSL_SMALL_STACK
    if (userA) {
        wc_ecc_free(userA);
        XFREE(userA, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    }
    if (userB) {
        wc_ecc_free(userB);
        XFREE(userB, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    }
    XFREE(msg, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(out, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#else
    wc_ecc_free(userB);
    wc_ecc_free(userA);
#endif
}

void bench_eccEncrypt(int useDeviceID, int curveId)
{
    bench_eccEncryptEx(useDeviceID, curveId, BENCH_ECIES_MODE_SALTX);
}

#ifdef WC_BENCH_ECIES_KDF
/* Same ECIES run, keyed with a KDF salt and context instead of the client and
 * server salt swap. That context carries no MAC salt, so hardware can take it. */
void bench_eccEncryptKdf(int useDeviceID, int curveId)
{
    bench_eccEncryptEx(useDeviceID, curveId, BENCH_ECIES_MODE_KDF);
}
#endif
#endif

#ifdef WOLFSSL_SM2
static void bench_sm2_MakeKey(int useDeviceID)
{
    int ret = 0, i, times, count = 0, pending = 0;
    int deviceID;
    int keySize;
    WC_DECLARE_ARRAY(genKey, ecc_key, BENCH_MAX_PENDING,
                     sizeof(ecc_key), HEAP_HINT);
    char name[BENCH_ECC_NAME_SZ];
    double start = 0;
    const char**desc = bench_desc_words[lng_index];
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    deviceID = useDeviceID ? devId : INVALID_DEVID;
    keySize = wc_ecc_get_curve_size_from_id(ECC_SM2P256V1);

    WC_CALLOC_ARRAY(genKey, ecc_key, BENCH_MAX_PENDING,
                     sizeof(ecc_key), HEAP_HINT);

    /* ECC Make Key */
    bench_stats_start(&count, &start);
    do {
        /* while free pending slots in queue, submit ops */
        for (times = 0; times < agreeTimes || pending > 0; ) {
            bench_async_poll(&pending);

            for (i = 0; i < BENCH_MAX_PENDING; i++) {
                if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(genKey[i]), 0,
                            &times, agreeTimes, &pending)) {

                    wc_ecc_free(genKey[i]);
                    ret = wc_ecc_init_ex(genKey[i], HEAP_HINT, deviceID);
                    if (ret < 0) {
                        goto exit;
                    }

                    ret = wc_ecc_sm2_make_key(&gRng, genKey[i],
                        WC_ECC_FLAG_NONE);
                    if (!bench_async_handle(&ret,
                                BENCH_ASYNC_GET_DEV(genKey[i]), 0, &times,
                                &pending)) {
                        goto exit;
                    }
                }
            } /* for i */
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

exit:
    (void)XSNPRINTF(name, BENCH_ECC_NAME_SZ, "ECC   [%15s]",
            wc_ecc_get_name(ECC_SM2P256V1));
    bench_stats_asym_finish(name, keySize * 8, desc[2], useDeviceID, count,
            start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    /* cleanup */
    if (WC_ARRAY_OK(genKey)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++) {
            wc_ecc_free(genKey[i]);
        }
        WC_FREE_ARRAY(genKey, BENCH_MAX_PENDING, HEAP_HINT);
    }
}


void bench_sm2(int useDeviceID)
{
    int ret = 0, i, times, count, pending = 0;
    int deviceID;
    int  keySize;
    char name[BENCH_ECC_NAME_SZ];
    WC_DECLARE_ARRAY(genKey, ecc_key, BENCH_MAX_PENDING,
                     sizeof(ecc_key), HEAP_HINT);
#ifdef HAVE_ECC_DHE
    WC_DECLARE_ARRAY(genKey2, ecc_key, BENCH_MAX_PENDING,
                     sizeof(ecc_key), HEAP_HINT);
#endif
#if !defined(NO_ASN) && defined(HAVE_ECC_SIGN)
#ifdef HAVE_ECC_VERIFY
    int verify[BENCH_MAX_PENDING];
#endif
#endif
    word32 x[BENCH_MAX_PENDING];
    double start = 0;
    const char**desc = bench_desc_words[lng_index];
    DECLARE_MULTI_VALUE_STATS_VARS()

#ifdef HAVE_ECC_DHE
    WC_DECLARE_ARRAY(shared, byte, BENCH_MAX_PENDING, MAX_ECC_BYTES, HEAP_HINT);
#endif
#if !defined(NO_ASN) && defined(HAVE_ECC_SIGN)
    WC_DECLARE_ARRAY(sig, byte, BENCH_MAX_PENDING, ECC_MAX_SIG_SIZE, HEAP_HINT);
    WC_DECLARE_ARRAY(digest, byte, BENCH_MAX_PENDING, MAX_ECC_BYTES, HEAP_HINT);
#endif

    bench_stats_prepare();

#ifdef HAVE_ECC_DHE
    WC_ALLOC_ARRAY(shared, byte, BENCH_MAX_PENDING, MAX_ECC_BYTES, HEAP_HINT);
#endif
#if !defined(NO_ASN) && defined(HAVE_ECC_SIGN)
    WC_ALLOC_ARRAY(sig, byte, BENCH_MAX_PENDING, ECC_MAX_SIG_SIZE, HEAP_HINT);
    WC_ALLOC_ARRAY(digest, byte, BENCH_MAX_PENDING, MAX_ECC_BYTES, HEAP_HINT);
#endif
    deviceID = useDeviceID ? devId : INVALID_DEVID;

    bench_sm2_MakeKey(useDeviceID);

    WC_CALLOC_ARRAY(genKey, ecc_key, BENCH_MAX_PENDING,
                     sizeof(ecc_key), HEAP_HINT);
#ifdef HAVE_ECC_DHE
    WC_CALLOC_ARRAY(genKey2, ecc_key, BENCH_MAX_PENDING,
                     sizeof(ecc_key), HEAP_HINT);
#endif

    keySize = wc_ecc_get_curve_size_from_id(ECC_SM2P256V1);

    /* init keys */
    for (i = 0; i < BENCH_MAX_PENDING; i++) {
        /* setup an context for each key */
        if ((ret = wc_ecc_init_ex(genKey[i], HEAP_HINT, deviceID)) < 0) {
            goto exit;
        }
        ret = wc_ecc_sm2_make_key(&gRng, genKey[i], WC_ECC_FLAG_NONE);
    #ifdef WOLFSSL_ASYNC_CRYPT
        ret = wc_AsyncWait(ret, genKey[i].asyncDev, WC_ASYNC_FLAG_NONE);
    #endif
        if (ret < 0) {
            goto exit;
        }

    #ifdef HAVE_ECC_DHE
        if ((ret = wc_ecc_init_ex(genKey2[i], HEAP_HINT, deviceID)) < 0) {
            goto exit;
        }
        if ((ret = wc_ecc_sm2_make_key(&gRng, genKey2[i],
                WC_ECC_FLAG_NONE)) > 0) {
            goto exit;
        }
    #endif
    }

#ifdef HAVE_ECC_DHE
#if defined(ECC_TIMING_RESISTANT) && (!defined(HAVE_FIPS) || \
    (!defined(HAVE_FIPS_VERSION) || (HAVE_FIPS_VERSION != 2))) && \
    !defined(HAVE_SELFTEST)
    for (i = 0; i < BENCH_MAX_PENDING; i++) {
        (void)wc_ecc_set_rng(genKey[i], &gRng);
    }
#endif

    /* ECC Shared Secret */
    bench_stats_start(&count, &start);
    PRIVATE_KEY_UNLOCK();
    do {
        for (times = 0; times < agreeTimes || pending > 0; ) {
            bench_async_poll(&pending);

            /* while free pending slots in queue, submit ops */
            for (i = 0; i < BENCH_MAX_PENDING; i++) {
                if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(genKey[i]), 1,
                            &times, agreeTimes, &pending)) {
                    x[i] = (word32)keySize;
                    ret = wc_ecc_sm2_shared_secret(genKey[i], genKey2[i],
                            shared[i], &x[i]);
                    if (!bench_async_handle(&ret,
                                BENCH_ASYNC_GET_DEV(genKey[i]), 1, &times,
                                &pending)) {
                        goto exit_ecdhe;
                    }
                }
            } /* for i */
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    PRIVATE_KEY_UNLOCK();
exit_ecdhe:
    (void)XSNPRINTF(name, BENCH_ECC_NAME_SZ, "ECDHE [%15s]",
            wc_ecc_get_name(ECC_SM2P256V1));

    bench_stats_asym_finish(name, keySize * 8, desc[3], useDeviceID, count,
            start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    if (ret < 0) {
        goto exit;
    }
#endif /* HAVE_ECC_DHE */

#if !defined(NO_ASN) && defined(HAVE_ECC_SIGN)

    /* Init digest to sign */
    for (i = 0; i < BENCH_MAX_PENDING; i++) {
        for (count = 0; count < keySize; count++) {
            digest[i][count] = (byte)count;
        }
    }

    RESET_MULTI_VALUE_STATS_VARS();

    /* ECC Sign */
    bench_stats_start(&count, &start);
    do {
        for (times = 0; times < agreeTimes || pending > 0; ) {
            bench_async_poll(&pending);

            /* while free pending slots in queue, submit ops */
            for (i = 0; i < BENCH_MAX_PENDING; i++) {
                if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(genKey[i]), 1,
                            &times, agreeTimes, &pending)) {
                    if (genKey[i]->state == 0)
                        x[i] = ECC_MAX_SIG_SIZE;
                    ret = wc_ecc_sm2_sign_hash(digest[i], (word32)keySize,
                            sig[i], &x[i], &gRng, genKey[i]);
                    if (!bench_async_handle(&ret,
                                BENCH_ASYNC_GET_DEV(genKey[i]), 1, &times,
                                &pending)) {
                        goto exit_ecdsa_sign;
                    }
                }
            } /* for i */
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

exit_ecdsa_sign:
    (void)XSNPRINTF(name, BENCH_ECC_NAME_SZ, "ECDSA [%15s]",
            wc_ecc_get_name(ECC_SM2P256V1));

    bench_stats_asym_finish(name, keySize * 8, desc[4], useDeviceID, count,
            start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    if (ret < 0) {
        goto exit;
    }

#ifdef HAVE_ECC_VERIFY

    /* ECC Verify */
    bench_stats_start(&count, &start);
    do {
        for (times = 0; times < agreeTimes || pending > 0; ) {
            bench_async_poll(&pending);

            /* while free pending slots in queue, submit ops */
            for (i = 0; i < BENCH_MAX_PENDING; i++) {
                if (bench_async_check(&ret, BENCH_ASYNC_GET_DEV(genKey[i]), 1,
                            &times, agreeTimes, &pending)) {
                    if (genKey[i]->state == 0)
                        verify[i] = 0;
                    ret = wc_ecc_sm2_verify_hash(sig[i], x[i], digest[i],
                                       (word32)keySize, &verify[i], genKey[i]);
                    if (!bench_async_handle(&ret,
                                BENCH_ASYNC_GET_DEV(genKey[i]), 1, &times,
                                &pending)) {
                        goto exit_ecdsa_verify;
                    }
                }
            } /* for i */
            RECORD_MULTI_VALUE_STATS();
        } /* for times */
        count += times;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

exit_ecdsa_verify:
    (void)XSNPRINTF(name, BENCH_ECC_NAME_SZ, "ECDSA [%15s]",
            wc_ecc_get_name(ECC_SM2P256V1));

    bench_stats_asym_finish(name, keySize * 8, desc[5], useDeviceID, count,
            start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

#endif /* HAVE_ECC_VERIFY */
#endif /* !NO_ASN && HAVE_ECC_SIGN */

exit:

    /* cleanup */
    if (WC_ARRAY_OK(genKey)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++)
            wc_ecc_free(genKey[i]);
        WC_FREE_ARRAY(genKey, BENCH_MAX_PENDING, HEAP_HINT);
    }
    #ifdef HAVE_ECC_DHE
    if (WC_ARRAY_OK(genKey2)) {
        for (i = 0; i < BENCH_MAX_PENDING; i++)
            wc_ecc_free(genKey2[i]);
        WC_FREE_ARRAY(genKey2, BENCH_MAX_PENDING, HEAP_HINT);
    }
    #endif

#ifdef HAVE_ECC_DHE
    WC_FREE_ARRAY(shared, BENCH_MAX_PENDING, HEAP_HINT);
#endif
#if !defined(NO_ASN) && defined(HAVE_ECC_SIGN)
    WC_FREE_ARRAY(sig, BENCH_MAX_PENDING, HEAP_HINT);
    WC_FREE_ARRAY(digest, BENCH_MAX_PENDING, HEAP_HINT);
#endif


    (void)useDeviceID;
    (void)pending;
    (void)x;
    (void)count;
    (void)times;
    (void)desc;
    (void)start;
    (void)name;
}
#endif /* WOLFSSL_SM2 */
#endif /* HAVE_ECC && && !defined(WC_NO_RNG) */

#ifdef HAVE_CURVE25519
void bench_curve25519KeyGen(int useDeviceID)
{
    curve25519_key genKey;
    double start;
    int    ret = 0, i, count;
    const char**desc = bench_desc_words[lng_index];
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    /* Key Gen */
    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < genTimes; i++) {
            ret = wc_curve25519_init_ex(&genKey, HEAP_HINT,
                                        useDeviceID ? devId : INVALID_DEVID);
            if (ret != 0) {
                printf("wc_curve25519_init_ex failed: %d\n", ret);
                break;
            }

            ret = wc_curve25519_make_key(&gRng, 32, &genKey);
            wc_curve25519_free(&genKey);
            if (ret != 0) {
                printf("wc_curve25519_make_key failed: %d\n", ret);
                break;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_asym_finish("CURVE", 25519, desc[2], useDeviceID, count, start,
        ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
}

#ifdef HAVE_CURVE25519_SHARED_SECRET
void bench_curve25519KeyAgree(int useDeviceID)
{
    curve25519_key genKey, genKey2;
    double start;
    int    ret, i, count;
    byte   shared[32];
    const char**desc = bench_desc_words[lng_index];
    word32 x = 0;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    wc_curve25519_init_ex(&genKey,  HEAP_HINT,
        useDeviceID ? devId : INVALID_DEVID);
    wc_curve25519_init_ex(&genKey2, HEAP_HINT,
        useDeviceID ? devId : INVALID_DEVID);

    ret = wc_curve25519_make_key(&gRng, 32, &genKey);
    if (ret != 0) {
        printf("curve25519_make_key failed\n");
        return;
    }
    ret = wc_curve25519_make_key(&gRng, 32, &genKey2);
    if (ret != 0) {
        printf("curve25519_make_key failed: %d\n", ret);
        wc_curve25519_free(&genKey);
        return;
    }

#ifdef WOLFSSL_CURVE25519_BLINDING
    ret = wc_curve25519_set_rng(&genKey, &gRng);
    if (ret != 0) {
        wc_curve25519_free(&genKey);
        wc_curve25519_free(&genKey2);
        return;
    }
    ret = wc_curve25519_set_rng(&genKey2, &gRng);
    if (ret != 0) {
        wc_curve25519_free(&genKey);
        wc_curve25519_free(&genKey2);
        return;
    }
#endif

    /* Shared secret */
    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < agreeTimes; i++) {
            x = sizeof(shared);
            ret = wc_curve25519_shared_secret(&genKey, &genKey2, shared, &x);
            if (ret != 0) {
                printf("curve25519_shared_secret failed: %d\n", ret);
                goto exit;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

exit:
    bench_stats_asym_finish("CURVE", 25519, desc[3], useDeviceID, count, start,
        ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    wc_curve25519_free(&genKey2);
    wc_curve25519_free(&genKey);
}
#endif /* HAVE_CURVE25519_SHARED_SECRET */
#endif /* HAVE_CURVE25519 */

#ifdef HAVE_ED25519
void bench_ed25519KeyGen(int useDeviceID)
{
#ifndef HAVE_ED25519_MAKE_KEY
    (void)useDeviceID;
#endif
#ifdef HAVE_ED25519_MAKE_KEY
    ed25519_key genKey;
    double start;
    int    ret = 0, i, count;
    const char**desc = bench_desc_words[lng_index];
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    /* Key Gen */
    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < genTimes; i++) {
            ret = wc_ed25519_init_ex(&genKey, HEAP_HINT,
                useDeviceID ? devId : INVALID_DEVID);
            if (ret != 0) {
                printf("wc_ed25519_init_ex failed: %d\n", ret);
                break;
            }

            ret = wc_ed25519_make_key(&gRng, 32, &genKey);
            wc_ed25519_free(&genKey);
            if (ret != 0) {
                printf("wc_ed25519_make_key failed: %d\n", ret);
                break;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_asym_finish("ED", 25519, desc[2], useDeviceID, count, start,
        ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
#endif /* HAVE_ED25519_MAKE_KEY */
}


void bench_ed25519KeySign(int useDeviceID)
{
    int    ret = 0;
    ed25519_key genKey;
#ifdef HAVE_ED25519_SIGN
    double start;
    int    i, count;
    byte   sig[ED25519_SIG_SIZE];
    byte   msg[512];
    word32 x = 0;
    const char**desc = bench_desc_words[lng_index];
    DECLARE_MULTI_VALUE_STATS_VARS()
#endif

    bench_stats_prepare();

    ret = wc_ed25519_init_ex(&genKey, HEAP_HINT,
        useDeviceID ? devId : INVALID_DEVID);
    if (ret != 0) {
        printf("wc_ed25519_init_ex failed: %d\n", ret);
        return;
    }

#ifdef HAVE_ED25519_MAKE_KEY
    ret = wc_ed25519_make_key(&gRng, ED25519_KEY_SIZE, &genKey);
    if (ret != 0) {
        printf("ed25519_make_key failed\n");
        return;
    }
#endif

#ifdef HAVE_ED25519_SIGN
    /* make dummy msg */
    for (i = 0; i < (int)sizeof(msg); i++)
        msg[i] = (byte)i;

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < agreeTimes; i++) {
            x = sizeof(sig);
            ret = wc_ed25519_sign_msg(msg, sizeof(msg), sig, &x, &genKey);
            if (ret != 0) {
                printf("ed25519_sign_msg failed\n");
                goto exit_ed_sign;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

exit_ed_sign:
    bench_stats_asym_finish("ED", 25519, desc[4], useDeviceID, count, start,
        ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    RESET_MULTI_VALUE_STATS_VARS();

#ifdef HAVE_ED25519_VERIFY
    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < agreeTimes; i++) {
            int verify = 0;
            ret = wc_ed25519_verify_msg(sig, x, msg, sizeof(msg), &verify,
                                        &genKey);
            if (ret != 0 || verify != 1) {
                printf("ed25519_verify_msg failed\n");
                goto exit_ed_verify;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

exit_ed_verify:
    bench_stats_asym_finish("ED", 25519, desc[5], useDeviceID, count, start,
        ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
#endif /* HAVE_ED25519_VERIFY */
#endif /* HAVE_ED25519_SIGN */

    wc_ed25519_free(&genKey);
}
#endif /* HAVE_ED25519 */

#ifdef HAVE_CURVE448
void bench_curve448KeyGen(int useDeviceID)
{
    curve448_key genKey;
    double start;
    int    ret = 0, i, count;
    const char**desc = bench_desc_words[lng_index];
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    /* Key Gen */
    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < genTimes; i++) {
            ret = wc_curve448_init_ex(&genKey, HEAP_HINT,
                                      useDeviceID ? devId : INVALID_DEVID);
            if (ret != 0) {
                printf("wc_curve448_init_ex failed: %d\n", ret);
                break;
            }
            ret = wc_curve448_make_key(&gRng, 56, &genKey);
            wc_curve448_free(&genKey);
            if (ret != 0) {
                printf("wc_curve448_make_key failed: %d\n", ret);
                break;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_asym_finish("CURVE", 448, desc[2], useDeviceID, count, start,
        ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
}

#ifdef HAVE_CURVE448_SHARED_SECRET
void bench_curve448KeyAgree(int useDeviceID)
{
    curve448_key genKey, genKey2;
    double start;
    int    ret, i, count;
    byte   shared[56];
    const char**desc = bench_desc_words[lng_index];
    word32 x = 0;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    wc_curve448_init_ex(&genKey, HEAP_HINT,
                        useDeviceID ? devId : INVALID_DEVID);
    wc_curve448_init_ex(&genKey2, HEAP_HINT,
                        useDeviceID ? devId : INVALID_DEVID);

    ret = wc_curve448_make_key(&gRng, 56, &genKey);
    if (ret != 0) {
        printf("curve448_make_key failed\n");
        return;
    }
    ret = wc_curve448_make_key(&gRng, 56, &genKey2);
    if (ret != 0) {
        printf("curve448_make_key failed: %d\n", ret);
        wc_curve448_free(&genKey);
        return;
    }

    /* Shared secret */
    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < agreeTimes; i++) {
            x = sizeof(shared);
            ret = wc_curve448_shared_secret(&genKey, &genKey2, shared, &x);
            if (ret != 0) {
                printf("curve448_shared_secret failed: %d\n", ret);
                goto exit;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

exit:
    bench_stats_asym_finish("CURVE", 448, desc[3], useDeviceID, count, start,
        ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    wc_curve448_free(&genKey2);
    wc_curve448_free(&genKey);
}
#endif /* HAVE_CURVE448_SHARED_SECRET */
#endif /* HAVE_CURVE448 */

#ifdef HAVE_ED448
void bench_ed448KeyGen(void)
{
    ed448_key genKey;
    double start;
    int    i, count;
    const char**desc = bench_desc_words[lng_index];
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    /* Key Gen */
    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < genTimes; i++) {
            (void)wc_ed448_init_ex(&genKey, HEAP_HINT, INVALID_DEVID);
            (void)wc_ed448_make_key(&gRng, ED448_KEY_SIZE, &genKey);
            wc_ed448_free(&genKey);
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_asym_finish("ED", 448, desc[2], 0, count, start, 0);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
}

void bench_ed448KeySign(int useDeviceID)
{
    int    ret;
    WC_DECLARE_VAR(genKey, ed448_key, 1, HEAP_HINT);
#ifdef HAVE_ED448_SIGN
    double start;
    int    i, count;
    byte   sig[ED448_SIG_SIZE];
    byte   msg[512];
    word32 x = 0;
    const char**desc = bench_desc_words[lng_index];
    DECLARE_MULTI_VALUE_STATS_VARS()
#endif

    bench_stats_prepare();

    WC_ALLOC_VAR(genKey, ed448_key, 1, HEAP_HINT);

    ret = wc_ed448_init_ex(genKey, HEAP_HINT,
        useDeviceID ? devId : INVALID_DEVID);
    if (ret != 0) {
        printf("ed448_init_ex failed\n");
        goto exit;
    }

    ret = wc_ed448_make_key(&gRng, ED448_KEY_SIZE, genKey);
    if (ret != 0) {
        printf("ed448_make_key failed\n");
        goto exit;
    }

#ifdef HAVE_ED448_SIGN
    /* make dummy msg */
    for (i = 0; i < (int)sizeof(msg); i++)
        msg[i] = (byte)i;

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < agreeTimes; i++) {
            x = sizeof(sig);
            ret = wc_ed448_sign_msg(msg, sizeof(msg), sig, &x, genKey,
                                    NULL, 0);
            if (ret != 0) {
                printf("ed448_sign_msg failed\n");
                goto exit;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_asym_finish("ED", 448, desc[4], useDeviceID, count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    RESET_MULTI_VALUE_STATS_VARS();

#ifdef HAVE_ED448_VERIFY
    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < agreeTimes; i++) {
            int verify = 0;
            ret = wc_ed448_verify_msg(sig, x, msg, sizeof(msg), &verify,
                                      genKey, NULL, 0);
            if (ret != 0 || verify != 1) {
                printf("ed448_verify_msg failed\n");
                goto exit;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_asym_finish("ED", 448, desc[5], useDeviceID, count, start, ret);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif
#endif /* HAVE_ED448_VERIFY */
#endif /* HAVE_ED448_SIGN */

exit:

    wc_ed448_free(genKey);
    WC_FREE_VAR(genKey, HEAP_HINT);
}
#endif /* HAVE_ED448 */

#ifdef WOLFCRYPT_HAVE_ECCSI
#ifdef WOLFCRYPT_ECCSI_KMS
void bench_eccsiKeyGen(void)
{
    WC_DECLARE_VAR(genKey, EccsiKey, 1, HEAP_HINT);
    double start;
    int    i, count;
    const char**desc = bench_desc_words[lng_index];
    int    ret;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    WC_ALLOC_VAR(genKey, EccsiKey, 1, HEAP_HINT);

    /* Key Gen */
    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < genTimes; i++) {
            wc_InitEccsiKey(genKey, HEAP_HINT, INVALID_DEVID);
            ret = wc_MakeEccsiKey(genKey, &gRng);
            wc_FreeEccsiKey(genKey);
            if (ret != 0) {
                printf("wc_MakeEccsiKey failed: %d\n", ret);
                goto exit;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_asym_finish("ECCSI", 256, desc[2], 0, count, start, 0);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

exit:

    WC_FREE_VAR(genKey, HEAP_HINT);
}

void bench_eccsiPairGen(void)
{
    WC_DECLARE_VAR(genKey, EccsiKey, 1, HEAP_HINT);
    double start;
    int    i, count;
    const char**desc = bench_desc_words[lng_index];
    WC_DECLARE_VAR(ssk, mp_int, 1, HEAP_HINT);
    ecc_point* pvt;
    static const byte id[] = { 0x01, 0x23, 0x34, 0x45 };
    int ret;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    WC_ALLOC_VAR(genKey, EccsiKey, 1, HEAP_HINT);
    WC_ALLOC_VAR(ssk, mp_int, 1, HEAP_HINT);

    (void)mp_init(ssk);
    pvt = wc_ecc_new_point();
    wc_InitEccsiKey(genKey, HEAP_HINT, INVALID_DEVID);
    (void)wc_MakeEccsiKey(genKey, &gRng);

    /* RSK Gen */
    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < genTimes; i++) {
            ret = wc_MakeEccsiPair(genKey, &gRng, WC_HASH_TYPE_SHA256, id,
                                   sizeof(id), ssk, pvt);
            if (ret != 0) {
                printf("wc_MakeEccsiPair failed: %d\n", ret);
                goto exit;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_asym_finish("ECCSI", 256, desc[12], 0, count, start, 0);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    wc_FreeEccsiKey(genKey);
    wc_ecc_del_point(pvt);
    mp_free(ssk);

exit:

    WC_FREE_VAR(genKey, HEAP_HINT);
    WC_FREE_VAR(ssk, HEAP_HINT);
}
#endif

#ifdef WOLFCRYPT_ECCSI_CLIENT
void bench_eccsiValidate(void)
{
    WC_DECLARE_VAR(genKey, EccsiKey, 1, HEAP_HINT);
    double start;
    int    i, count;
    const char**desc = bench_desc_words[lng_index];
    WC_DECLARE_VAR(ssk, mp_int, 1, HEAP_HINT);
    ecc_point* pvt;
    static const byte id[] = { 0x01, 0x23, 0x34, 0x45 };
    int valid;
    int ret;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    WC_ALLOC_VAR(genKey, EccsiKey, 1, HEAP_HINT);
    WC_ALLOC_VAR(ssk, mp_int, 1, HEAP_HINT);

    (void)mp_init(ssk);
    pvt = wc_ecc_new_point();
    wc_InitEccsiKey(genKey, HEAP_HINT, INVALID_DEVID);
    (void)wc_MakeEccsiKey(genKey, &gRng);
    (void)wc_MakeEccsiPair(genKey, &gRng, WC_HASH_TYPE_SHA256, id, sizeof(id),
                           ssk, pvt);

    /* Validation of RSK */
    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < genTimes; i++) {
            ret = wc_ValidateEccsiPair(genKey, WC_HASH_TYPE_SHA256, id,
                                       sizeof(id), ssk, pvt, &valid);
            if (ret != 0 || !valid) {
                printf("wc_ValidateEccsiPair failed: %d (valid=%d))\n", ret,
                       valid);
                goto exit;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_asym_finish("ECCSI", 256, desc[11], 0, count, start, 0);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    wc_FreeEccsiKey(genKey);
    wc_ecc_del_point(pvt);
    mp_free(ssk);

exit:

    WC_FREE_VAR(genKey, HEAP_HINT);
    WC_FREE_VAR(ssk, HEAP_HINT);
}

void bench_eccsi(void)
{
    WC_DECLARE_VAR(genKey, EccsiKey, 1, HEAP_HINT);
    double start;
    int    i, count;
    const char**desc = bench_desc_words[lng_index];
    WC_DECLARE_VAR(ssk, mp_int, 1, HEAP_HINT);
    ecc_point* pvt;
    static const byte id[] = { 0x01, 0x23, 0x34, 0x45 };
    static const byte msg[] = { 0x01, 0x23, 0x34, 0x45 };
    byte hash[WC_SHA256_DIGEST_SIZE];
    byte hashSz = (byte)sizeof(hash);
    byte sig[257];
    word32 sigSz = sizeof(sig);
    int ret;
    int verified;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    WC_ALLOC_VAR(genKey, EccsiKey, 1, HEAP_HINT);
    WC_ALLOC_VAR(ssk, mp_int, 1, HEAP_HINT);

    (void)mp_init(ssk);
    pvt = wc_ecc_new_point();
    (void)wc_InitEccsiKey(genKey, HEAP_HINT, INVALID_DEVID);
    (void)wc_MakeEccsiKey(genKey, &gRng);
    (void)wc_MakeEccsiPair(genKey, &gRng, WC_HASH_TYPE_SHA256, id, sizeof(id),
                           ssk, pvt);
    (void)wc_HashEccsiId(genKey, WC_HASH_TYPE_SHA256, id, sizeof(id), pvt,
                         hash, &hashSz);
    (void)wc_SetEccsiHash(genKey, hash, hashSz);
    (void)wc_SetEccsiPair(genKey, ssk, pvt);

    /* Encapsulate */
    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < genTimes; i++) {
            ret = wc_SignEccsiHash(genKey, &gRng, WC_HASH_TYPE_SHA256, msg,
                                   sizeof(msg), sig, &sigSz);
            if (ret != 0) {
                printf("wc_SignEccsiHash failed: %d\n", ret);
                break;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_asym_finish("ECCSI", 256, desc[4], 0, count, start, 0);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    RESET_MULTI_VALUE_STATS_VARS();

    /* Derive */
    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < genTimes; i++) {
            ret = wc_VerifyEccsiHash(genKey, WC_HASH_TYPE_SHA256, msg,
                                     sizeof(msg), sig, sigSz, &verified);

            if (ret != 0 || !verified) {
                printf("wc_VerifyEccsiHash failed: %d (verified: %d)\n", ret,
                       verified);
                goto exit;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_asym_finish("ECCSI", 256, desc[5], 0, count, start, 0);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    wc_FreeEccsiKey(genKey);
    wc_ecc_del_point(pvt);

exit:

    WC_FREE_VAR(genKey, HEAP_HINT);
    WC_FREE_VAR(ssk, HEAP_HINT);
}
#endif /* WOLFCRYPT_ECCSI_CLIENT */
#endif /* WOLFCRYPT_HAVE_ECCSI */

#ifdef WOLFCRYPT_HAVE_SAKKE
#ifdef WOLFCRYPT_SAKKE_KMS
void bench_sakkeKeyGen(void)
{
    WC_DECLARE_VAR(genKey, SakkeKey, 1, HEAP_HINT);
    double start;
    int    i, count;
    const char**desc = bench_desc_words[lng_index];
    int    ret;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    WC_ALLOC_VAR(genKey, SakkeKey, 1, HEAP_HINT);

    /* Key Gen */
    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < genTimes; i++) {
            wc_InitSakkeKey_ex(genKey, 128, ECC_SAKKE_1, HEAP_HINT, INVALID_DEVID);
            ret = wc_MakeSakkeKey(genKey, &gRng);
            if (ret != 0) {
                printf("wc_MakeSakkeKey failed: %d\n", ret);
                goto exit;
            }
            wc_FreeSakkeKey(genKey);
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_asym_finish("SAKKE", 1024, desc[2], 0, count, start, 0);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

exit:

    WC_FREE_VAR(genKey, HEAP_HINT);
}

void bench_sakkeRskGen(void)
{
    WC_DECLARE_VAR(genKey, SakkeKey, 1, HEAP_HINT);
    double start;
    int    i, count;
    const char**desc = bench_desc_words[lng_index];
    ecc_point* rsk;
    static const byte id[] = { 0x01, 0x23, 0x34, 0x45 };
    int ret;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    WC_ALLOC_VAR(genKey, SakkeKey, 1, HEAP_HINT);

    rsk = wc_ecc_new_point();
    wc_InitSakkeKey_ex(genKey, 128, ECC_SAKKE_1, HEAP_HINT, INVALID_DEVID);
    (void)wc_MakeSakkeKey(genKey, &gRng);

    /* RSK Gen */
    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < genTimes; i++) {
            ret = wc_MakeSakkeRsk_ex(genKey, id, sizeof(id), rsk, &gRng);
            if (ret != 0) {
                printf("wc_MakeSakkeRsk_ex failed: %d\n", ret);
                goto exit;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_asym_finish("SAKKE", 1024, desc[8], 0, count, start, 0);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    wc_FreeSakkeKey(genKey);
    wc_ecc_del_point(rsk);

exit:

    WC_FREE_VAR(genKey, HEAP_HINT);
}
#endif

#ifdef WOLFCRYPT_SAKKE_CLIENT
void bench_sakkeValidate(void)
{
    WC_DECLARE_VAR(genKey, SakkeKey, 1, HEAP_HINT);
    double start;
    int    i, count;
    const char**desc = bench_desc_words[lng_index];
    ecc_point* rsk;
    static const byte id[] = { 0x01, 0x23, 0x34, 0x45 };
    int valid;
    int ret;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    WC_ALLOC_VAR(genKey, SakkeKey, 1, HEAP_HINT);

    rsk = wc_ecc_new_point();
    (void)wc_InitSakkeKey_ex(genKey, 128, ECC_SAKKE_1, HEAP_HINT, INVALID_DEVID);
    (void)wc_MakeSakkeKey(genKey, &gRng);
    (void)wc_MakeSakkeRsk_ex(genKey, id, sizeof(id), rsk, &gRng);
    (void)wc_ValidateSakkeRsk(genKey, id, sizeof(id), rsk, &valid);

    /* Validation of RSK */
    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < genTimes; i++) {
            ret = wc_ValidateSakkeRsk(genKey, id, sizeof(id), rsk, &valid);
            if (ret != 0 || !valid) {
                printf("wc_ValidateSakkeRsk failed: %d (valid=%d))\n", ret,
                       valid);
                goto exit;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_asym_finish("SAKKE", 1024, desc[11], 0, count, start, 0);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    wc_FreeSakkeKey(genKey);
    wc_ecc_del_point(rsk);

exit:

    WC_FREE_VAR(genKey, HEAP_HINT);
}

void bench_sakke(void)
{
    WC_DECLARE_VAR(genKey, SakkeKey, 1, HEAP_HINT);
    double start;
    int    i, count;
    const char**desc = bench_desc_words[lng_index];
    ecc_point* rsk;
    static const byte id[] = { 0x01, 0x23, 0x34, 0x45 };
    static const byte ssv_init[] = { 0x01, 0x23, 0x34, 0x45 };
    byte ssv[sizeof(ssv_init)];
    byte derSSV[sizeof(ssv)];
    byte auth[257];
    word16 authSz = sizeof(auth);
    int ret = 0;
    byte* table = NULL;
    word32 len = 0;
    byte* iTable = NULL;
    word32 iTableLen = 0;
    DECLARE_MULTI_VALUE_STATS_VARS()

    bench_stats_prepare();

    WC_ALLOC_VAR(genKey, SakkeKey, 1, HEAP_HINT);

    XMEMCPY(ssv, ssv_init, sizeof ssv);

    rsk = wc_ecc_new_point();
    (void)wc_InitSakkeKey_ex(genKey, 128, ECC_SAKKE_1, HEAP_HINT, INVALID_DEVID);
    (void)wc_MakeSakkeKey(genKey, &gRng);
    (void)wc_MakeSakkeRsk_ex(genKey, id, sizeof(id), rsk, &gRng);
    (void)wc_SetSakkeRsk(genKey, rsk, NULL, 0);
    (void)wc_SetSakkeIdentity(genKey, id, sizeof(id));

    /* Encapsulate */
    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < genTimes; i++) {
            ret = wc_MakeSakkeEncapsulatedSSV(genKey,
                                              WC_HASH_TYPE_SHA256,
                                              ssv, sizeof(ssv), auth, &authSz);
            if (ret != 0) {
                printf("wc_MakeSakkeEncapsulatedSSV failed: %d\n", ret);
                break;
            }
            RECORD_MULTI_VALUE_STATS();
        } /* for */
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_asym_finish_ex("SAKKE", 1024, desc[9], "-1",
                               0, count, start, 0);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    RESET_MULTI_VALUE_STATS_VARS();

    /* Derive */
    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < genTimes; i++) {
            XMEMCPY(derSSV, ssv, sizeof(ssv));
            ret = wc_DeriveSakkeSSV(genKey, WC_HASH_TYPE_SHA256, derSSV,
                                    sizeof(derSSV), auth, authSz);
            if (ret != 0) {
                printf("wc_DeriveSakkeSSV failed: %d\n", ret);
                break;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        if (ret != 0) break;
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_asym_finish_ex("SAKKE", 1024, desc[10], "-1",
                               0, count, start, 0);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    /* Calculate Point I and generate table. */
    (void)wc_MakeSakkePointI(genKey, id, sizeof(id));
    iTableLen = 0;
    (void)wc_GenerateSakkePointITable(genKey, NULL, &iTableLen);
    if (iTableLen != 0) {
        iTable = (byte*)XMALLOC(iTableLen, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        if (iTable == NULL)
            WC_ALLOC_DO_ON_FAILURE();
        (void)wc_GenerateSakkePointITable(genKey, iTable, &iTableLen);
    }

    /* Encapsulate with Point I table */
    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < genTimes; i++) {
            ret = wc_MakeSakkeEncapsulatedSSV(genKey,
                                              WC_HASH_TYPE_SHA256, ssv,
                                              sizeof(ssv), auth, &authSz);
            if (ret != 0) {
                printf("wc_MakeSakkeEncapsulatedSSV failed: %d\n", ret);
                break;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_asym_finish_ex("SAKKE", 1024, desc[9], "-2", 0,
                               count, start, 0);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    RESET_MULTI_VALUE_STATS_VARS();

    (void)wc_SetSakkeRsk(genKey, rsk, table, len);

    /* Derive with Point I table */
    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < genTimes; i++) {
            XMEMCPY(derSSV, ssv, sizeof(ssv));
            ret = wc_DeriveSakkeSSV(genKey, WC_HASH_TYPE_SHA256, derSSV,
                                    sizeof(derSSV), auth, authSz);
            if (ret != 0) {
                printf("wc_DeriveSakkeSSV failed: %d\n", ret);
                break;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        if (ret != 0) break;
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_asym_finish_ex("SAKKE", 1024, desc[10], "-2", 0,
                               count, start, 0);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    RESET_MULTI_VALUE_STATS_VARS();

    len = 0;
    (void)wc_GenerateSakkeRskTable(genKey, rsk, NULL, &len);
    if (len > 0) {
        table = (byte*)XMALLOC(len, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        if (table == NULL)
            WC_ALLOC_DO_ON_FAILURE();
        (void)wc_GenerateSakkeRskTable(genKey, rsk, table, &len);
    }
    (void)wc_SetSakkeRsk(genKey, rsk, table, len);

    /* Derive with Point I table and RSK table */
    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < genTimes; i++) {
            XMEMCPY(derSSV, ssv, sizeof(ssv));
            ret = wc_DeriveSakkeSSV(genKey, WC_HASH_TYPE_SHA256, derSSV,
                                    sizeof(derSSV), auth, authSz);
            if (ret != 0) {
                printf("wc_DeriveSakkeSSV failed: %d\n", ret);
                break;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        if (ret != 0) break;
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_asym_finish_ex("SAKKE", 1024, desc[10], "-3",
                               0, count, start, 0);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    RESET_MULTI_VALUE_STATS_VARS();

    wc_ClearSakkePointITable(genKey);
    /* Derive with RSK table */
    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < genTimes; i++) {
            XMEMCPY(derSSV, ssv, sizeof(ssv));
            ret = wc_DeriveSakkeSSV(genKey, WC_HASH_TYPE_SHA256, derSSV,
                                    sizeof(derSSV), auth, authSz);
            if (ret != 0) {
                printf("wc_DeriveSakkeSSV failed: %d\n", ret);
                break;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        if (ret != 0) break;
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    bench_stats_asym_finish_ex("SAKKE", 1024, desc[10], "-4", 0,
                               count, start, 0);
#ifdef MULTI_VALUE_STATISTICS
    bench_multi_value_stats(max, min, sum, squareSum, runs);
#endif

    wc_FreeSakkeKey(genKey);
    wc_ecc_del_point(rsk);

exit:

    XFREE(iTable, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);

    XFREE(table, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);

    WC_FREE_VAR(genKey, HEAP_HINT);
}
#endif /* WOLFCRYPT_SAKKE_CLIENT */
#endif /* WOLFCRYPT_HAVE_SAKKE */

#ifdef HAVE_FALCON
void bench_falconKeySign(byte level)
{
    int    ret = 0;
    WC_DECLARE_VAR(key, falcon_key, 1, HEAP_HINT);
    int key_inited = 0;
    double start;
    int    i, count;
    WC_DECLARE_VAR(sig, byte, FALCON_MAX_SIG_SIZE, HEAP_HINT);
    #define BENCH_FALCONKEYSIGN_MSG_SIZE 512
    WC_DECLARE_VAR(msg, byte, BENCH_FALCONKEYSIGN_MSG_SIZE, HEAP_HINT);
    word32 x = 0;
    const char**desc = bench_desc_words[lng_index];
    DECLARE_MULTI_VALUE_STATS_VARS()

    WC_ALLOC_VAR(key, falcon_key, 1, HEAP_HINT);
    WC_ALLOC_VAR(sig, byte, FALCON_MAX_SIG_SIZE, HEAP_HINT);
    WC_ALLOC_VAR(msg, byte, BENCH_FALCONKEYSIGN_MSG_SIZE, HEAP_HINT);

    bench_stats_prepare();

    ret = wc_falcon_init_ex(key, HEAP_HINT, devId);
    if (ret == 0)
        key_inited = 1;
    else {
        printf("wc_falcon_init_ex failed %d\n", ret);
        goto exit;
    }

    if (ret == 0) {
        ret = wc_falcon_set_level(key, level);
        if (ret != 0) {
            printf("wc_falcon_set_level failed %d\n", ret);
        }
    }

    if (ret == 0) {
        word32 idx = 0;
        if (level == 1) {
            ret = wc_Falcon_PrivateKeyDecode(bench_falcon_level1_key, &idx,
                                              key,
                                              sizeof_bench_falcon_level1_key);
        }
        else {
            ret = wc_Falcon_PrivateKeyDecode(bench_falcon_level5_key, &idx,
                                              key,
                                              sizeof_bench_falcon_level5_key);
        }

        if (ret != 0) {
            printf("wc_Falcon_PrivateKeyDecode failed %d\n", ret);
        }
    }

    /* make dummy msg */
    for (i = 0; i < BENCH_FALCONKEYSIGN_MSG_SIZE; i++) {
        msg[i] = (byte)i;
    }

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < agreeTimes; i++) {
            if (ret == 0) {
                if (level == 1) {
                    x = FALCON_LEVEL1_SIG_SIZE;
                }
                else {
                    x = FALCON_LEVEL5_SIG_SIZE;
                }

                ret = wc_falcon_sign_msg(msg, BENCH_FALCONKEYSIGN_MSG_SIZE,
                                         sig, &x, key, GLOBAL_RNG);
                if (ret != 0) {
                    printf("wc_falcon_sign_msg failed\n");
                }
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    if (ret == 0) {
        bench_stats_asym_finish("FALCON", level, desc[4], 0,
                                count, start, ret);
    #ifdef MULTI_VALUE_STATISTICS
        bench_multi_value_stats(max, min, sum, squareSum, runs);
    #endif
    }

    RESET_MULTI_VALUE_STATS_VARS();

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < agreeTimes; i++) {
            if (ret == 0) {
                int verify = 0;
                ret = wc_falcon_verify_msg(sig, x, msg,
                                           BENCH_FALCONKEYSIGN_MSG_SIZE,
                                           &verify,
                                           key);
                if (ret != 0 || verify != 1) {
                    printf("wc_falcon_verify_msg failed %d, verify %d\n",
                           ret, verify);
                    ret = -1;
                }
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    if (ret == 0) {
        bench_stats_asym_finish("FALCON", level, desc[5],
                                0, count, start, ret);
    #ifdef MULTI_VALUE_STATISTICS
        bench_multi_value_stats(max, min, sum, squareSum, runs);
    #endif
    }

exit:

    if (key_inited)
        wc_falcon_free(key);
    WC_FREE_VAR(key, HEAP_HINT);
    WC_FREE_VAR(sig, HEAP_HINT);
    WC_FREE_VAR(msg, HEAP_HINT);
}
#endif /* HAVE_FALCON */

#if defined(WOLFSSL_HAVE_MLDSA) && !defined(WC_NO_RNG)

#if defined(WOLFSSL_MLDSA_NO_SIGN) && !defined(WOLFSSL_MLDSA_NO_VERIFY)

#ifndef WOLFSSL_NO_ML_DSA_44
/* ML-DSA-44 signature over the 512-byte bench message,
 * produced from certs/mldsa/mldsa44_priv-only.der. */
static const unsigned char bench_mldsa_44_sig[] = {
    0x2b, 0xfe, 0x1f, 0xbe, 0x5c, 0xe6, 0xb4, 0xe0, 0xb8, 0x1c,
    0xad, 0xe4, 0x5e, 0x33, 0x93, 0x94, 0x28, 0xc0, 0x27, 0x63,
    0x42, 0xe5, 0x23, 0x0f, 0xaf, 0x4a, 0xec, 0x17, 0xf5, 0x4a,
    0x52, 0xd8, 0xb9, 0x2b, 0xb4, 0x9c, 0x04, 0x6b, 0x71, 0x62,
    0x9f, 0xf4, 0xd8, 0x82, 0x90, 0x6f, 0x03, 0x9b, 0x3b, 0x39,
    0x16, 0x2e, 0xff, 0x1b, 0x21, 0xdc, 0xd0, 0xec, 0x19, 0x72,
    0x50, 0xc3, 0x28, 0x76, 0x03, 0xde, 0x95, 0x44, 0xad, 0xfe,
    0xd5, 0xb6, 0x62, 0xcc, 0xc7, 0x8a, 0xfb, 0xdc, 0xb0, 0x95,
    0x4a, 0x11, 0x5f, 0x20, 0x24, 0x50, 0x42, 0xd9, 0xba, 0x4e,
    0x6c, 0x61, 0xb3, 0x4f, 0x18, 0x61, 0x32, 0x98, 0x6e, 0x9f,
    0x2b, 0xf5, 0xec, 0xf0, 0x1f, 0xc0, 0xdd, 0x31, 0x9d, 0x98,
    0x55, 0xfa, 0x56, 0x47, 0x62, 0x83, 0xbf, 0x23, 0x54, 0x69,
    0x08, 0x1a, 0x3c, 0x4a, 0xb8, 0xeb, 0xd3, 0x02, 0xd2, 0x23,
    0x52, 0x59, 0x16, 0x91, 0x8e, 0x97, 0x1f, 0x57, 0xa6, 0x01,
    0x13, 0x3f, 0xa3, 0xbc, 0x9b, 0x24, 0xf0, 0x6e, 0xef, 0x62,
    0x8f, 0x2c, 0xe8, 0x53, 0x20, 0x2b, 0x7d, 0x45, 0xf3, 0x90,
    0x24, 0x5f, 0x41, 0x18, 0x8b, 0xa6, 0x2e, 0x34, 0x4c, 0xa3,
    0xfb, 0x8c, 0x0e, 0x8c, 0x1c, 0x51, 0xf4, 0xee, 0xd5, 0x11,
    0x59, 0x2e, 0xee, 0x20, 0x73, 0x33, 0x26, 0xb5, 0x28, 0x24,
    0x25, 0x38, 0x8c, 0x28, 0x89, 0xa7, 0x7d, 0xd7, 0x0b, 0x48,
    0x2e, 0x0b, 0x2c, 0x51, 0xbc, 0x2d, 0xf4, 0x49, 0x0e, 0xe8,
    0x73, 0xa7, 0x34, 0x54, 0x5e, 0x99, 0x17, 0x47, 0xac, 0x0f,
    0x60, 0xa4, 0xd6, 0xbb, 0x79, 0x9b, 0xa5, 0x4f, 0xe5, 0x88,
    0x2a, 0x41, 0x96, 0xca, 0xfa, 0x60, 0xc9, 0xbb, 0x8d, 0xf7,
    0x2c, 0xf8, 0x63, 0x07, 0x50, 0xa2, 0x3a, 0x17, 0x52, 0x66,
    0xdc, 0xd5, 0x81, 0x93, 0x44, 0xf6, 0x82, 0x28, 0xb5, 0xab,
    0x21, 0xe4, 0x5e, 0x77, 0x5b, 0xa7, 0xe6, 0xbe, 0x81, 0xd5,
    0x81, 0x03, 0x32, 0x54, 0xc2, 0xef, 0x20, 0xc2, 0xd8, 0xff,
    0x24, 0x35, 0x78, 0xa3, 0x3e, 0x5e, 0x99, 0xc2, 0x1b, 0x98,
    0x7a, 0xc4, 0x3f, 0x7e, 0xcb, 0x8d, 0xf6, 0xd6, 0x01, 0x19,
    0xa8, 0xc9, 0xd7, 0xa9, 0x10, 0x55, 0x39, 0x62, 0xe1, 0x8f,
    0x07, 0xdb, 0x70, 0xfa, 0xf4, 0x42, 0x8b, 0x0d, 0xcf, 0x1d,
    0x41, 0x70, 0x54, 0x43, 0xc2, 0x32, 0x3e, 0xe7, 0xc8, 0x2e,
    0x79, 0x43, 0x37, 0xd0, 0xbd, 0x9e, 0x2d, 0xf9, 0xbd, 0x8d,
    0xc1, 0xc5, 0xbe, 0x2d, 0x9e, 0x67, 0x66, 0x91, 0x94, 0x2e,
    0xcc, 0xaf, 0xdb, 0x7a, 0xe3, 0x5d, 0xac, 0xd7, 0x07, 0xe8,
    0x9e, 0x2e, 0x55, 0xa9, 0xec, 0x98, 0x2c, 0xc1, 0x60, 0x2e,
    0x6e, 0x00, 0xa7, 0x7d, 0x57, 0x66, 0x97, 0x98, 0x17, 0x9f,
    0x0c, 0xef, 0x8a, 0x20, 0xfb, 0xe5, 0x59, 0xe8, 0x42, 0x81,
    0x0e, 0xc8, 0x04, 0x21, 0xaa, 0x99, 0x0e, 0xef, 0x46, 0xa4,
    0xc4, 0xdb, 0xf3, 0xb0, 0xa6, 0x13, 0x19, 0x82, 0xa7, 0x2c,
    0x05, 0x1f, 0x4f, 0x4f, 0x90, 0x5e, 0x35, 0xc8, 0x26, 0x14,
    0xff, 0x4b, 0xdb, 0xe8, 0x7f, 0xfd, 0x2a, 0x45, 0xe3, 0xd0,
    0xa0, 0xe2, 0x06, 0x8b, 0x51, 0x01, 0x3f, 0xa3, 0x17, 0xc0,
    0xdc, 0xdf, 0x7a, 0x63, 0x93, 0x83, 0x6c, 0xb4, 0x43, 0x0d,
    0x87, 0x3a, 0x1b, 0xe1, 0x34, 0xaf, 0x11, 0x8d, 0x6d, 0x07,
    0x05, 0x08, 0x1b, 0x46, 0x63, 0xda, 0x85, 0xe9, 0x40, 0x39,
    0xf3, 0xcf, 0x06, 0x77, 0xad, 0xd1, 0x67, 0x19, 0x1a, 0xf3,
    0x02, 0x5c, 0x0d, 0xf6, 0x3e, 0x51, 0x26, 0xe5, 0x83, 0x29,
    0xf5, 0xf3, 0x75, 0x3d, 0xe9, 0x6a, 0xd4, 0x67, 0x7b, 0x21,
    0xb0, 0x8b, 0x2f, 0xf2, 0x94, 0x3d, 0x83, 0x4d, 0x62, 0xab,
    0x24, 0xf8, 0x01, 0x60, 0xa6, 0x75, 0xe5, 0x1b, 0xb8, 0x89,
    0x04, 0x2c, 0x36, 0xd2, 0x62, 0x1a, 0x55, 0xae, 0x00, 0xfa,
    0x00, 0x86, 0x47, 0x87, 0x8d, 0xc2, 0xd5, 0x3a, 0x60, 0xba,
    0xc8, 0xed, 0x09, 0xdf, 0x37, 0x9a, 0x31, 0x1b, 0xed, 0xec,
    0x5d, 0x0b, 0xfb, 0x1f, 0x47, 0xaf, 0x08, 0xc6, 0x96, 0xd1,
    0x3f, 0x81, 0x3c, 0x42, 0x83, 0x74, 0x82, 0x8e, 0xac, 0xef,
    0x3a, 0xec, 0xa3, 0x87, 0x3b, 0x85, 0xb6, 0xff, 0x12, 0x02,
    0x2a, 0xff, 0x0c, 0x2d, 0xe5, 0x85, 0xc1, 0xd9, 0xb0, 0x91,
    0x5a, 0x56, 0x04, 0xa4, 0x9a, 0x9f, 0x87, 0x6f, 0x66, 0xf6,
    0xfe, 0x90, 0xa7, 0x4d, 0xdd, 0x81, 0xc7, 0xf7, 0xb7, 0xf2,
    0x48, 0xa8, 0xcc, 0x69, 0xdd, 0x00, 0xa6, 0x6f, 0x14, 0x16,
    0x16, 0xda, 0xa8, 0x86, 0x19, 0x67, 0xee, 0x76, 0x52, 0xbc,
    0xd5, 0xf3, 0x1f, 0x93, 0x60, 0x5f, 0xc1, 0xb9, 0x41, 0xcf,
    0xad, 0x4f, 0x88, 0xba, 0x7e, 0x46, 0x06, 0x86, 0x0e, 0x35,
    0xab, 0x79, 0xd3, 0x86, 0x4d, 0x5d, 0x29, 0x56, 0xb3, 0xb4,
    0xbc, 0x36, 0xd9, 0xdd, 0x01, 0xc7, 0x2c, 0x89, 0xd7, 0x60,
    0x50, 0x75, 0x8f, 0x62, 0x16, 0x97, 0x12, 0x34, 0xee, 0x81,
    0x94, 0xd0, 0x50, 0x6e, 0x41, 0x1e, 0xa8, 0x82, 0x4f, 0xb8,
    0xf2, 0x8b, 0xc5, 0x82, 0x14, 0x6c, 0xd5, 0xa4, 0x5e, 0x53,
    0xbb, 0x20, 0x26, 0x3e, 0x30, 0x56, 0x79, 0x49, 0x01, 0xdd,
    0xa9, 0xc1, 0x34, 0x8e, 0x14, 0xda, 0x10, 0xbc, 0x5a, 0x81,
    0xb3, 0xc0, 0x55, 0xdd, 0xfa, 0xce, 0x09, 0x21, 0xc4, 0x2d,
    0xa7, 0x35, 0xcc, 0x47, 0x67, 0x93, 0x94, 0xfc, 0xeb, 0x0c,
    0xec, 0xb1, 0x3c, 0xe0, 0x51, 0xc8, 0x70, 0x38, 0x08, 0x68,
    0x6a, 0xb1, 0xcf, 0xb2, 0x02, 0x34, 0x49, 0xf8, 0x24, 0xb8,
    0x56, 0xa8, 0xe0, 0xb6, 0x45, 0x60, 0x77, 0xd8, 0xa1, 0x46,
    0x8d, 0xdb, 0x8a, 0x5c, 0x2e, 0xce, 0xad, 0x97, 0xdf, 0xbe,
    0x75, 0x32, 0xc9, 0xed, 0x3e, 0x8e, 0x5f, 0x65, 0x1d, 0x9d,
    0x54, 0x1f, 0x6f, 0x04, 0xae, 0x8f, 0xd9, 0x87, 0x9e, 0x43,
    0xc2, 0x35, 0x26, 0x71, 0x55, 0x75, 0x4b, 0xa1, 0x3e, 0x06,
    0xbc, 0x5f, 0x80, 0x4e, 0xbb, 0x30, 0x95, 0xb9, 0xde, 0x7b,
    0xf9, 0x5f, 0x2d, 0x06, 0x99, 0x48, 0x3e, 0xd9, 0x35, 0xaa,
    0xff, 0x5d, 0x01, 0xb4, 0xb9, 0x16, 0xea, 0xf6, 0xff, 0x88,
    0xc7, 0x09, 0x7d, 0xf0, 0x0c, 0xb9, 0x32, 0x74, 0x71, 0x76,
    0x2b, 0x23, 0x48, 0x73, 0x96, 0xde, 0x1f, 0x61, 0xeb, 0xb8,
    0x63, 0x20, 0x77, 0xb3, 0xbe, 0x4d, 0xb1, 0x16, 0xa7, 0xab,
    0xb0, 0x17, 0xe5, 0x1a, 0x71, 0x43, 0xc0, 0x1c, 0x7f, 0x7e,
    0xcc, 0x92, 0x73, 0xdc, 0xc6, 0x53, 0x29, 0x5a, 0xa1, 0xf8,
    0xbe, 0x6a, 0x32, 0x26, 0x3d, 0xed, 0x0c, 0x82, 0xe4, 0x05,
    0xe7, 0x49, 0xb0, 0xfa, 0x5e, 0xa5, 0x29, 0x0c, 0xb8, 0x0c,
    0x91, 0xce, 0xf1, 0x94, 0x5d, 0x64, 0xda, 0x2c, 0x1c, 0x39,
    0x6d, 0xd3, 0x68, 0xf0, 0x4f, 0x0b, 0x86, 0xec, 0x42, 0xe1,
    0xec, 0x05, 0xea, 0x74, 0x86, 0x5d, 0xdb, 0xac, 0x34, 0x21,
    0xb9, 0xb5, 0x18, 0x0c, 0xae, 0x63, 0x02, 0xf0, 0xbd, 0xa0,
    0x8f, 0x67, 0x69, 0x35, 0x3d, 0x03, 0xa5, 0xf9, 0xfb, 0x47,
    0x83, 0x39, 0xb7, 0x26, 0xed, 0x8b, 0xca, 0x8b, 0x66, 0x90,
    0x5b, 0x39, 0xc1, 0x10, 0x3e, 0x7d, 0xf4, 0xc3, 0x6c, 0xb6,
    0x0b, 0x62, 0x9f, 0x89, 0x38, 0xec, 0x8e, 0x54, 0x55, 0x9d,
    0x2d, 0x08, 0xbb, 0xd0, 0x72, 0xee, 0x89, 0xc9, 0xfd, 0x3b,
    0x9c, 0x52, 0xbd, 0x70, 0xe9, 0xe2, 0xa8, 0x07, 0xa4, 0xc6,
    0x2b, 0xbb, 0x0b, 0x4a, 0x1c, 0x99, 0xac, 0x91, 0x68, 0x19,
    0x40, 0x89, 0x9a, 0xd4, 0x0e, 0x80, 0xce, 0xa8, 0x6f, 0x27,
    0x9c, 0xeb, 0x00, 0x5d, 0x6e, 0x61, 0x99, 0x79, 0x5b, 0xa2,
    0x1d, 0x33, 0xc1, 0xcb, 0x3e, 0xc6, 0x13, 0x63, 0xd9, 0xfa,
    0x63, 0xcc, 0x12, 0x2e, 0xf3, 0x89, 0x02, 0x5c, 0xb1, 0x6b,
    0x53, 0x10, 0x34, 0xdf, 0xfa, 0xed, 0xe9, 0x62, 0xe3, 0x64,
    0x6a, 0x8b, 0xd0, 0xb7, 0xf6, 0x67, 0x4c, 0xa6, 0x42, 0x84,
    0x38, 0x2a, 0x35, 0xa2, 0x63, 0x0d, 0x69, 0xaa, 0x68, 0x10,
    0x1a, 0x45, 0xa6, 0x30, 0xd8, 0xc7, 0xb3, 0x13, 0x8e, 0x00,
    0x58, 0x11, 0x9b, 0x71, 0x32, 0x60, 0xd6, 0xc4, 0xcf, 0x49,
    0x02, 0x58, 0x08, 0xd3, 0xe3, 0xd9, 0x33, 0x2c, 0x0b, 0x62,
    0x6f, 0x5a, 0x6e, 0xb7, 0x5d, 0x19, 0xba, 0x53, 0xef, 0xba,
    0x25, 0x26, 0x49, 0x20, 0x52, 0x0a, 0x17, 0x3c, 0x56, 0x4d,
    0xc6, 0xa5, 0xfc, 0x11, 0x9f, 0x82, 0xc0, 0xf0, 0x5a, 0xf1,
    0x5d, 0x83, 0x7d, 0x0b, 0xf3, 0xba, 0x32, 0x13, 0xd4, 0x8d,
    0xa9, 0xff, 0x2b, 0x02, 0x78, 0x55, 0x93, 0x9a, 0x79, 0x44,
    0xe9, 0xe7, 0x0c, 0x1e, 0x53, 0x9d, 0xc4, 0x98, 0xe1, 0x7a,
    0x9f, 0x15, 0x4c, 0x18, 0x72, 0x49, 0x82, 0x90, 0x71, 0xf2,
    0x27, 0x9a, 0x97, 0x17, 0x1c, 0x12, 0xde, 0x5e, 0x02, 0x2d,
    0xc9, 0x1e, 0xe7, 0x01, 0x8f, 0x59, 0xab, 0x14, 0xe9, 0x8c,
    0xfc, 0x4b, 0x8f, 0xc4, 0x8a, 0xec, 0x11, 0x58, 0x47, 0x8e,
    0xf1, 0xb7, 0x0e, 0x61, 0xb8, 0x75, 0x90, 0x6c, 0x0f, 0x4d,
    0xe7, 0xef, 0xe7, 0xe8, 0x9c, 0xc7, 0xba, 0x89, 0xc7, 0x79,
    0x98, 0xb9, 0xdd, 0xc5, 0x09, 0xd7, 0xeb, 0xcd, 0x39, 0x51,
    0x37, 0x48, 0x1c, 0x6b, 0x57, 0xc5, 0x44, 0xf9, 0x39, 0xc4,
    0x4b, 0xb7, 0x72, 0x25, 0xa6, 0x71, 0xc6, 0x36, 0x4d, 0xd4,
    0x25, 0x7d, 0x5e, 0xe3, 0x30, 0xd7, 0x83, 0x82, 0x5e, 0x60,
    0xfb, 0xd9, 0x08, 0xa0, 0x5f, 0x2a, 0xb7, 0x88, 0x00, 0x48,
    0x67, 0xc8, 0x85, 0x16, 0x9d, 0x51, 0x21, 0xb6, 0x6a, 0x1f,
    0xd4, 0x96, 0x4f, 0x50, 0x12, 0x3c, 0x1b, 0x37, 0x17, 0x8b,
    0x6d, 0x43, 0xe0, 0x66, 0x62, 0x93, 0x50, 0x6b, 0xda, 0x2a,
    0xc0, 0x61, 0xfb, 0xba, 0xec, 0x2c, 0xb2, 0x35, 0xe0, 0x82,
    0x5b, 0xe6, 0xb4, 0x60, 0xaf, 0x5f, 0x3d, 0x94, 0x93, 0xa6,
    0x70, 0x07, 0x94, 0x36, 0xe8, 0xe1, 0xcc, 0x97, 0xee, 0xf4,
    0xc5, 0x2e, 0x47, 0xf9, 0x7a, 0x35, 0xf5, 0xca, 0x24, 0xbe,
    0xdc, 0x88, 0xb8, 0x09, 0x85, 0x30, 0x67, 0x56, 0x91, 0x6a,
    0x3c, 0x33, 0x14, 0x61, 0xbe, 0x45, 0x60, 0xef, 0x99, 0x78,
    0xa4, 0x71, 0xa9, 0x51, 0x95, 0x1a, 0x1f, 0x08, 0x36, 0x10,
    0xcd, 0xad, 0x95, 0x64, 0xce, 0xd6, 0x83, 0xfb, 0xa1, 0x7e,
    0xa1, 0x52, 0xcf, 0xea, 0xa6, 0xeb, 0x6a, 0x90, 0x8e, 0x0f,
    0x0b, 0xec, 0xe3, 0x5d, 0xae, 0x30, 0x06, 0x76, 0x9c, 0x1d,
    0x98, 0x5b, 0xff, 0x03, 0xe4, 0x9d, 0x0a, 0x8d, 0x5d, 0x52,
    0xe1, 0xec, 0xc3, 0xa1, 0x69, 0x51, 0x4f, 0x29, 0x76, 0x2a,
    0xef, 0x57, 0xae, 0x79, 0x3e, 0x48, 0xe6, 0xdd, 0xe8, 0xe3,
    0xab, 0xfe, 0xf0, 0x00, 0xda, 0x8f, 0x83, 0x4f, 0x39, 0x5a,
    0xe5, 0xc6, 0x04, 0xec, 0xa5, 0x86, 0xcf, 0xe2, 0x5f, 0x50,
    0x6b, 0xe9, 0x62, 0x8d, 0x31, 0xea, 0x88, 0xae, 0xcc, 0xb2,
    0x0f, 0x85, 0x30, 0xd4, 0x38, 0xac, 0xb9, 0x2e, 0xcf, 0xf8,
    0x4f, 0xba, 0x35, 0xd3, 0x3f, 0x2d, 0xbf, 0xf7, 0x5a, 0x08,
    0x0c, 0x01, 0xb5, 0x9c, 0x98, 0xed, 0xf4, 0x94, 0xa6, 0xde,
    0xa0, 0xa7, 0x01, 0xd0, 0x69, 0x06, 0x82, 0x38, 0xf0, 0x87,
    0xaa, 0x21, 0x6b, 0xdf, 0xfa, 0xbc, 0xbf, 0xa8, 0x4a, 0xb4,
    0xf7, 0x49, 0x0f, 0xa3, 0x59, 0xb9, 0xed, 0x48, 0x01, 0xb8,
    0x06, 0xb5, 0xe1, 0xcf, 0xc2, 0x18, 0xc9, 0xbe, 0xa6, 0x93,
    0x42, 0x38, 0x1b, 0x74, 0xaf, 0xa3, 0x8b, 0x31, 0x7f, 0xdc,
    0xae, 0x54, 0xc5, 0xbd, 0xce, 0x3c, 0x96, 0x06, 0xdb, 0x6c,
    0x07, 0x43, 0xe6, 0x11, 0x2d, 0x58, 0x8c, 0x17, 0xcb, 0xd5,
    0x8a, 0x56, 0xce, 0x3a, 0x4c, 0x95, 0x82, 0xd9, 0x31, 0x68,
    0x1e, 0xb5, 0xf4, 0x3f, 0x27, 0x73, 0xb2, 0x54, 0xce, 0xad,
    0x34, 0x3a, 0xb5, 0xf6, 0xce, 0xc7, 0x50, 0x65, 0x1a, 0xc2,
    0x94, 0xb3, 0x69, 0x22, 0xf4, 0x23, 0x4f, 0xa7, 0x91, 0xf9,
    0xc5, 0x41, 0x15, 0xa8, 0x0b, 0x46, 0x90, 0x89, 0x89, 0xba,
    0xc1, 0x05, 0x26, 0x00, 0x68, 0x03, 0xaf, 0x01, 0x72, 0xbb,
    0xa5, 0x77, 0x3c, 0xda, 0x77, 0x7a, 0x24, 0x6b, 0x14, 0x86,
    0xa1, 0xcd, 0x4e, 0x09, 0x68, 0x46, 0xb3, 0x67, 0xfe, 0x2a,
    0xb1, 0x1d, 0x83, 0xc9, 0x50, 0xbf, 0xce, 0xa7, 0xe3, 0xfa,
    0x40, 0x09, 0x60, 0x19, 0xac, 0x4f, 0x1a, 0x3a, 0x14, 0xf8,
    0xf2, 0xb0, 0xd7, 0x33, 0xb2, 0xa0, 0x02, 0xf4, 0xdb, 0xf2,
    0x22, 0x80, 0x1c, 0xa0, 0x45, 0xc2, 0xc7, 0xc4, 0x1d, 0x40,
    0x0e, 0x75, 0x33, 0x8c, 0xcc, 0x1d, 0x2a, 0x5c, 0x0d, 0x63,
    0x17, 0x91, 0x56, 0x92, 0x8c, 0x59, 0xcb, 0xc7, 0xed, 0x15,
    0xfe, 0x5d, 0x23, 0xc2, 0x0e, 0x71, 0xb5, 0x62, 0x72, 0xbf,
    0xd9, 0x62, 0x85, 0x6c, 0xf1, 0xac, 0x04, 0x7a, 0x4f, 0x20,
    0x95, 0x7b, 0xa2, 0x35, 0x35, 0x97, 0xda, 0x92, 0xa8, 0x4f,
    0x4d, 0xc4, 0x3d, 0xca, 0x95, 0x1f, 0x2e, 0xbc, 0xc6, 0x55,
    0x46, 0x6d, 0xb0, 0xac, 0xbc, 0xea, 0xd8, 0xdf, 0xa1, 0x9a,
    0xa5, 0xef, 0x99, 0x6e, 0x6a, 0x30, 0xe9, 0x80, 0x67, 0xe8,
    0x0c, 0x22, 0xa8, 0x71, 0x72, 0x51, 0x46, 0x1c, 0x30, 0x71,
    0x8e, 0x34, 0x4c, 0xa8, 0x64, 0x78, 0x46, 0xf0, 0x60, 0x95,
    0x23, 0x0b, 0xb4, 0x6b, 0xe5, 0xc8, 0xce, 0x73, 0x43, 0x61,
    0x95, 0x38, 0xb2, 0x6f, 0xe3, 0x90, 0x34, 0xde, 0x1a, 0xe0,
    0xc4, 0xef, 0xf2, 0xef, 0x63, 0xd3, 0x62, 0x24, 0x8c, 0x94,
    0xf3, 0x12, 0xa1, 0x15, 0x37, 0x42, 0xbf, 0x02, 0x3f, 0x30,
    0xe4, 0x8f, 0x4d, 0xcf, 0x17, 0xbb, 0x74, 0x62, 0x84, 0xe1,
    0x79, 0x10, 0x61, 0x42, 0x18, 0xc5, 0xd3, 0x57, 0x78, 0x8b,
    0xee, 0xe7, 0x95, 0x90, 0xae, 0x00, 0x2d, 0xf1, 0x24, 0xfc,
    0x2f, 0x67, 0xce, 0x42, 0x3e, 0x70, 0x52, 0xb7, 0xb5, 0x11,
    0xe7, 0xd8, 0x0e, 0x74, 0xa8, 0x26, 0xd3, 0xf2, 0x4f, 0xf6,
    0x5d, 0xdc, 0x4c, 0x56, 0x89, 0xd4, 0x99, 0xf0, 0x1a, 0x52,
    0x78, 0x54, 0xab, 0xa4, 0x13, 0x42, 0x2e, 0xf3, 0x2c, 0x67,
    0x36, 0xfe, 0x6d, 0xa2, 0x7b, 0xe3, 0x7f, 0x1f, 0x88, 0x2d,
    0x3c, 0x24, 0xd3, 0x4b, 0x0c, 0xd3, 0x26, 0x53, 0xff, 0x85,
    0xc1, 0x8b, 0x96, 0x66, 0xd9, 0x24, 0x91, 0x48, 0xf7, 0xb4,
    0xee, 0x25, 0xe2, 0xb7, 0x92, 0x11, 0x13, 0x84, 0x1e, 0x52,
    0xed, 0x42, 0x57, 0x6a, 0xb0, 0x48, 0x5e, 0xb3, 0x57, 0x9f,
    0x52, 0x47, 0x22, 0x0e, 0xcf, 0x5f, 0xb0, 0x35, 0xe6, 0x52,
    0x07, 0x5a, 0xd1, 0x92, 0xcc, 0xbd, 0x41, 0x4b, 0xfc, 0x52,
    0xce, 0xf0, 0xef, 0x3b, 0x07, 0x0e, 0xfe, 0x6b, 0x00, 0x31,
    0x4e, 0x3a, 0x84, 0xad, 0x8f, 0x99, 0x8a, 0x41, 0x1e, 0x15,
    0xb6, 0x8e, 0x15, 0x43, 0x96, 0xcf, 0xbe, 0xa1, 0x94, 0xac,
    0x96, 0x14, 0x65, 0xf9, 0x47, 0xab, 0x11, 0x19, 0x8d, 0x81,
    0xb4, 0x07, 0xc6, 0x66, 0xe1, 0xda, 0xdf, 0x75, 0xad, 0x5f,
    0x86, 0x39, 0x3a, 0x20, 0x72, 0x05, 0xa3, 0xa4, 0x18, 0x22,
    0x8f, 0x97, 0x25, 0xff, 0xf1, 0x96, 0x65, 0x5c, 0x3e, 0x8e,
    0xc8, 0x79, 0x6d, 0xdf, 0x69, 0xe9, 0x24, 0xa9, 0x8d, 0xba,
    0xe5, 0xd0, 0x06, 0x42, 0x51, 0xb9, 0xc0, 0x7e, 0x22, 0xd4,
    0xe4, 0x18, 0x2c, 0x16, 0x15, 0xfb, 0xb9, 0xff, 0xe7, 0x81,
    0x73, 0x72, 0x99, 0xf5, 0xb0, 0x9f, 0x74, 0x79, 0xc4, 0x0f,
    0x5f, 0xd7, 0x15, 0x74, 0xf3, 0xa6, 0xd5, 0x3d, 0xcc, 0xad,
    0x4c, 0x95, 0x90, 0x7c, 0x15, 0x0e, 0x4d, 0x61, 0x5d, 0xe3,
    0xd3, 0x60, 0xdb, 0x46, 0x04, 0x5a, 0x3e, 0x39, 0xfd, 0xdd,
    0xa7, 0xcd, 0x0f, 0x00, 0xac, 0x00, 0x7f, 0x17, 0xd8, 0x68,
    0xb1, 0xff, 0x8e, 0xb9, 0xc0, 0x01, 0x63, 0xbb, 0x21, 0x6e,
    0x1a, 0xbc, 0x58, 0xd8, 0x7b, 0x1c, 0xb5, 0xbe, 0xdf, 0x20,
    0x30, 0xd1, 0x22, 0xf0, 0x97, 0x47, 0x24, 0xc4, 0x9b, 0x4c,
    0x8b, 0x54, 0x5a, 0x43, 0x1e, 0x09, 0xef, 0x47, 0xde, 0x6a,
    0x9e, 0x9e, 0x03, 0x7d, 0xd4, 0x5d, 0x45, 0xad, 0x00, 0x45,
    0x27, 0x22, 0x40, 0x45, 0x7a, 0x66, 0xe5, 0x31, 0x23, 0x9d,
    0xf6, 0xc4, 0x4a, 0x9a, 0x3e, 0x69, 0xe0, 0x16, 0x47, 0xdf,
    0xd4, 0x53, 0x77, 0x32, 0xd0, 0xed, 0x58, 0x13, 0x94, 0xf7,
    0xa4, 0x90, 0x04, 0x92, 0xf3, 0x40, 0xa5, 0x3f, 0x2e, 0x91,
    0xa9, 0xab, 0x9d, 0x46, 0x00, 0x60, 0x9c, 0x3d, 0xc2, 0xe9,
    0x20, 0x6e, 0xc4, 0x6f, 0xf6, 0x38, 0xe7, 0x6b, 0x77, 0xf3,
    0xf5, 0xa3, 0x6d, 0x4d, 0x78, 0xf8, 0x10, 0x38, 0x34, 0xf0,
    0x2d, 0xa6, 0xff, 0xf8, 0xb7, 0xf7, 0x31, 0x6c, 0x5a, 0x40,
    0x9f, 0x9f, 0x1f, 0xbb, 0x27, 0x89, 0x69, 0x8a, 0xba, 0x40,
    0x4f, 0x5e, 0x34, 0x0b, 0x30, 0x80, 0x8f, 0x4c, 0x3f, 0x47,
    0x73, 0xf5, 0x42, 0x6d, 0x73, 0x6c, 0x31, 0xa3, 0xc9, 0xdd,
    0x39, 0x2d, 0x54, 0x38, 0xcb, 0x10, 0x97, 0xa5, 0x59, 0xcd,
    0xff, 0x6d, 0x07, 0x26, 0x0d, 0xd0, 0x95, 0x59, 0x8f, 0x7c,
    0xcb, 0x97, 0x97, 0x25, 0xff, 0x98, 0x4e, 0x3c, 0xa5, 0xa3,
    0x60, 0xcf, 0x09, 0xff, 0x12, 0xf1, 0x87, 0xa7, 0x90, 0x65,
    0x23, 0xbe, 0x79, 0x5c, 0xa5, 0xb1, 0x24, 0x38, 0x52, 0x72,
    0x7c, 0x89, 0xa2, 0xa3, 0xac, 0xb4, 0xbd, 0xdf, 0xef, 0xf1,
    0xfd, 0x09, 0x29, 0x2a, 0x3c, 0x46, 0x4e, 0x5d, 0x6f, 0x73,
    0x83, 0x8b, 0x9a, 0x9f, 0xa0, 0xa4, 0xa8, 0xab, 0xb1, 0xb3,
    0xb9, 0xcc, 0xe4, 0xf6, 0x1a, 0x1c, 0x2c, 0x33, 0x39, 0x3c,
    0x3d, 0x4a, 0x9f, 0xa0, 0xd4, 0xd5, 0xf0, 0x00, 0x0e, 0x21,
    0x37, 0x66, 0x76, 0x8e, 0x9a, 0xbd, 0xcb, 0xf7, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0f, 0x26, 0x33, 0x3e
};
static const int sizeof_bench_mldsa_44_sig =
    sizeof(bench_mldsa_44_sig);
#endif

#ifndef WOLFSSL_NO_ML_DSA_65
/* ML-DSA-65 signature over the 512-byte bench message,
 * produced from certs/mldsa/mldsa65_priv-only.der. */
static const unsigned char bench_mldsa_65_sig[] = {
    0x9c, 0xe7, 0x2f, 0x65, 0xec, 0x86, 0x32, 0xeb, 0x83, 0x2f,
    0x94, 0xa4, 0x7d, 0x30, 0x1b, 0xfa, 0xe9, 0x07, 0x36, 0xfa,
    0x33, 0xc5, 0x2d, 0x04, 0xc3, 0x3e, 0x43, 0x15, 0x9a, 0x5d,
    0x13, 0x27, 0x77, 0xa6, 0xf8, 0xcd, 0x5c, 0x6e, 0xae, 0xd7,
    0x2c, 0x27, 0xe3, 0xec, 0xdf, 0x96, 0xe6, 0x8a, 0x50, 0x5b,
    0xdb, 0x63, 0xbc, 0x2c, 0x81, 0x11, 0xb3, 0xe9, 0x2a, 0x05,
    0x79, 0xe5, 0x4c, 0xda, 0xe1, 0xe0, 0x48, 0x6f, 0x81, 0xfc,
    0x04, 0xdb, 0x7b, 0x8d, 0x8e, 0xde, 0xab, 0xe2, 0xfc, 0x5f,
    0xb8, 0x06, 0x08, 0xbe, 0x09, 0x22, 0x66, 0x84, 0xe6, 0x87,
    0xb3, 0x99, 0xb8, 0x90, 0x00, 0x21, 0x57, 0xa3, 0xc7, 0xbe,
    0x9c, 0xc2, 0x9b, 0x5f, 0x8a, 0x6f, 0x52, 0x36, 0x88, 0xa6,
    0x0e, 0xf8, 0x27, 0x7f, 0x40, 0x68, 0x03, 0x54, 0x88, 0x3c,
    0xd1, 0x74, 0x8f, 0x24, 0x60, 0x71, 0x4a, 0x78, 0xef, 0x11,
    0x51, 0x50, 0x77, 0x68, 0x54, 0x89, 0xfc, 0x38, 0x62, 0x91,
    0xf2, 0xcd, 0xae, 0x95, 0xde, 0xa3, 0xd2, 0x89, 0x91, 0x81,
    0xd1, 0x3c, 0x89, 0x1b, 0x69, 0xb0, 0x3d, 0x3c, 0x6d, 0xd8,
    0x6c, 0x60, 0xfa, 0xae, 0xe7, 0x16, 0xcc, 0xdd, 0x9d, 0xca,
    0x6a, 0x2c, 0x66, 0xdd, 0xbb, 0xca, 0x35, 0xe4, 0x59, 0xfb,
    0x2c, 0xf5, 0x18, 0x6b, 0x99, 0x7b, 0x7f, 0x2c, 0x77, 0x0d,
    0xb7, 0x65, 0xba, 0x43, 0x1c, 0x66, 0x0e, 0x09, 0x50, 0x83,
    0x97, 0xae, 0xeb, 0xf8, 0xac, 0xa9, 0xb4, 0x6d, 0xc7, 0x25,
    0x9c, 0x0b, 0x2d, 0xb1, 0xeb, 0x89, 0x84, 0xfe, 0xa8, 0x39,
    0x82, 0xd8, 0x31, 0xf7, 0x29, 0xbd, 0x28, 0x1f, 0x71, 0xf2,
    0xfa, 0xfc, 0x61, 0x6a, 0x30, 0x0b, 0xab, 0xf9, 0x0b, 0x59,
    0x44, 0x3a, 0x1c, 0xb8, 0x07, 0xf4, 0x2e, 0xe7, 0xd6, 0xc4,
    0x80, 0x9c, 0x6b, 0x8e, 0xa8, 0x9d, 0xbf, 0x69, 0xb1, 0x25,
    0xa9, 0x75, 0xc7, 0xc6, 0x9d, 0x30, 0xbd, 0x2a, 0xb0, 0xc5,
    0x37, 0xc9, 0x99, 0x58, 0xca, 0x96, 0x94, 0x58, 0x19, 0x3a,
    0x9e, 0x77, 0x04, 0x99, 0x65, 0xc5, 0x52, 0xf3, 0xa2, 0x65,
    0x96, 0x55, 0xfb, 0xbe, 0xd3, 0xa4, 0xc5, 0xaa, 0x19, 0x12,
    0x98, 0x11, 0x54, 0x72, 0xc1, 0x31, 0x4f, 0xdb, 0x50, 0x40,
    0x20, 0x10, 0xb6, 0x1d, 0xc8, 0x5a, 0x37, 0xaf, 0xcb, 0xf0,
    0xa1, 0x07, 0x93, 0x66, 0xb8, 0xb1, 0xb2, 0xda, 0x34, 0xfe,
    0x3e, 0x43, 0x3d, 0x98, 0xcf, 0x2c, 0xfa, 0xb2, 0x9e, 0x74,
    0xcc, 0x0c, 0x87, 0xa1, 0x2d, 0x7f, 0x80, 0xa3, 0x03, 0x2d,
    0xd6, 0xa3, 0xc8, 0xa6, 0x50, 0xda, 0x4b, 0xf8, 0xdb, 0xdf,
    0xb6, 0x8f, 0xde, 0xb5, 0xff, 0xd4, 0xd4, 0x05, 0x0a, 0xa0,
    0x61, 0x25, 0xbc, 0xaf, 0xe8, 0xc8, 0x8a, 0x81, 0x6a, 0x67,
    0xbd, 0x51, 0x84, 0x24, 0xe2, 0x90, 0xe2, 0x9f, 0xed, 0xde,
    0xc5, 0x1e, 0x0c, 0x20, 0x30, 0x2c, 0x34, 0xa5, 0xd7, 0x14,
    0x0c, 0xc4, 0x6c, 0x5a, 0x89, 0x8c, 0x45, 0xbb, 0xea, 0x16,
    0xd1, 0x93, 0x36, 0x02, 0x0c, 0x86, 0x42, 0x33, 0x37, 0x0d,
    0x85, 0x8e, 0x23, 0x71, 0x71, 0x2a, 0xe4, 0x40, 0x82, 0x42,
    0x7e, 0x69, 0x50, 0x75, 0xee, 0x28, 0x34, 0x21, 0xb6, 0x19,
    0x58, 0xea, 0xdc, 0x72, 0x75, 0x0d, 0x5a, 0x53, 0xd6, 0x9e,
    0x09, 0x1f, 0x22, 0x06, 0x4e, 0x7e, 0xcc, 0xc2, 0x7d, 0x3f,
    0xe3, 0xa3, 0x91, 0xbf, 0x61, 0x43, 0xfb, 0xcd, 0xfb, 0x1c,
    0xcd, 0x12, 0x25, 0x0f, 0x30, 0x69, 0x16, 0x7a, 0x5b, 0x35,
    0x45, 0xf2, 0x47, 0x09, 0x77, 0x99, 0x62, 0xf6, 0x6f, 0x3b,
    0x53, 0x30, 0x16, 0x89, 0x81, 0x8b, 0x94, 0xc3, 0x41, 0xa2,
    0x93, 0x43, 0x88, 0x7e, 0xeb, 0xdf, 0x82, 0xd1, 0xe9, 0xaa,
    0xc9, 0xc4, 0xda, 0x9b, 0x30, 0xec, 0xa7, 0xad, 0x67, 0x78,
    0xc7, 0x50, 0x75, 0x6e, 0xa3, 0x9b, 0x7b, 0xc6, 0xaa, 0x8f,
    0x5b, 0x88, 0xfc, 0x0a, 0x97, 0x5e, 0xba, 0x32, 0xc3, 0x26,
    0xa9, 0x2c, 0x1b, 0x57, 0xef, 0x06, 0x46, 0x20, 0x28, 0xc8,
    0xcf, 0x9c, 0x34, 0xa8, 0x18, 0x30, 0xf4, 0xd7, 0x29, 0x1e,
    0xae, 0x54, 0xf9, 0x6b, 0x6b, 0x96, 0x88, 0x6b, 0x21, 0xfa,
    0x75, 0x27, 0xdd, 0x28, 0x2d, 0x37, 0x4c, 0x4d, 0xaa, 0xc9,
    0xfd, 0xd8, 0x75, 0xa5, 0x9b, 0x8d, 0xa7, 0x16, 0x23, 0xe0,
    0x2f, 0xa6, 0xc0, 0x92, 0x1e, 0xcf, 0xa4, 0xc4, 0x69, 0x3b,
    0xe3, 0x72, 0x8e, 0x29, 0xb8, 0xcb, 0xc5, 0x3b, 0x6e, 0x61,
    0x9c, 0xca, 0x1a, 0x93, 0x3e, 0xe6, 0x1d, 0x58, 0x84, 0x78,
    0xe6, 0x6f, 0x3b, 0xc8, 0x49, 0x25, 0x8c, 0x1f, 0xe9, 0xcf,
    0xfe, 0xe9, 0x0b, 0x7e, 0x4b, 0x8b, 0xf7, 0x55, 0x71, 0x35,
    0x56, 0xe3, 0xea, 0xd6, 0x42, 0xaa, 0x67, 0x55, 0x05, 0x64,
    0x85, 0x74, 0x95, 0x9d, 0xac, 0xce, 0x78, 0xed, 0x9e, 0x30,
    0x6a, 0x6a, 0x79, 0x40, 0x91, 0x0b, 0x32, 0xee, 0x83, 0x49,
    0xe8, 0x07, 0x6a, 0x68, 0x89, 0x96, 0x5f, 0x12, 0x9c, 0x06,
    0xe3, 0xfd, 0x1e, 0x2f, 0x28, 0xa1, 0x6f, 0x5f, 0xb9, 0xdc,
    0x7c, 0x80, 0x16, 0xe6, 0x16, 0xc2, 0xbe, 0x71, 0x1a, 0x28,
    0xdd, 0x30, 0x00, 0x9d, 0x6b, 0x1f, 0x35, 0xbc, 0xa1, 0x94,
    0x91, 0xdb, 0xff, 0x68, 0x97, 0x0d, 0xf3, 0xde, 0x58, 0x7c,
    0x6e, 0xe7, 0x12, 0x15, 0x18, 0x18, 0x12, 0xbd, 0x36, 0xbe,
    0xf5, 0x09, 0x81, 0xb8, 0x67, 0xcf, 0x9e, 0xd3, 0xc7, 0x0a,
    0x06, 0x6c, 0x1b, 0x28, 0x3b, 0x32, 0xb4, 0xbd, 0x83, 0x9b,
    0x64, 0x2f, 0x53, 0xf8, 0xec, 0xae, 0x7b, 0x9a, 0x75, 0xba,
    0x30, 0xeb, 0xd7, 0xe8, 0x07, 0x30, 0x2d, 0xb9, 0x66, 0x5e,
    0x39, 0x0b, 0xfd, 0x52, 0xb9, 0x1e, 0x43, 0x1d, 0x27, 0xfc,
    0x94, 0x1b, 0xb7, 0x7b, 0xbc, 0xad, 0x0f, 0x5e, 0x2d, 0x5b,
    0xe6, 0x36, 0x63, 0x22, 0x41, 0x26, 0xbe, 0x0b, 0xd9, 0xd9,
    0x2e, 0xdc, 0xec, 0xdd, 0x19, 0xe6, 0x9a, 0xf3, 0x46, 0x2a,
    0xcf, 0xc8, 0xd2, 0x9b, 0xfc, 0xc4, 0x1d, 0xf9, 0x0c, 0x00,
    0xb3, 0x77, 0xd7, 0xdd, 0x55, 0x90, 0x78, 0xf4, 0x5b, 0x0a,
    0x3f, 0x08, 0x7d, 0x65, 0x1d, 0x50, 0xd3, 0x1d, 0xea, 0xec,
    0x66, 0xf7, 0xb9, 0x71, 0x61, 0x5f, 0xbb, 0x02, 0x59, 0xa9,
    0xb9, 0x5c, 0xf6, 0x11, 0x15, 0x6f, 0x13, 0x94, 0xa1, 0xfc,
    0x7c, 0x42, 0xc3, 0x09, 0x34, 0xa3, 0x86, 0x26, 0xd2, 0xf6,
    0x6b, 0x28, 0x33, 0x4b, 0xe7, 0x34, 0xaa, 0xc4, 0x23, 0x8a,
    0x57, 0x76, 0x83, 0x0d, 0xed, 0x98, 0xb0, 0xaf, 0xae, 0xde,
    0xc0, 0xf3, 0x79, 0x40, 0x44, 0xa8, 0x48, 0x3e, 0x35, 0x67,
    0x0c, 0x0c, 0x8d, 0x26, 0x5f, 0x00, 0xed, 0xd7, 0x51, 0x01,
    0x62, 0xa6, 0xd8, 0x13, 0x10, 0x82, 0xf6, 0x43, 0xde, 0xb2,
    0x17, 0x78, 0xab, 0xb8, 0x05, 0x9c, 0x55, 0xb4, 0x3e, 0xa8,
    0xbe, 0x00, 0x18, 0x28, 0x3f, 0x50, 0x09, 0xee, 0x81, 0x19,
    0xfb, 0x82, 0x24, 0xc1, 0x94, 0x1f, 0x74, 0xa0, 0x82, 0x12,
    0x75, 0x9a, 0x8b, 0x63, 0xa4, 0x91, 0x0f, 0x48, 0x80, 0x43,
    0xae, 0xd5, 0x1e, 0xa4, 0x4d, 0x39, 0x7b, 0x68, 0x64, 0x97,
    0x03, 0x0d, 0xb2, 0xfa, 0xb4, 0xcd, 0xa2, 0x55, 0xe4, 0xd0,
    0x33, 0x66, 0xbe, 0x63, 0xaa, 0x29, 0x28, 0x90, 0x41, 0x61,
    0xd5, 0x32, 0xb2, 0xf7, 0x53, 0x5b, 0x4a, 0x30, 0x28, 0xdd,
    0xdd, 0x83, 0x54, 0x09, 0x6b, 0xc8, 0xb6, 0xf3, 0xbe, 0xfa,
    0x79, 0x1e, 0x4f, 0xda, 0x94, 0xee, 0xfa, 0xc5, 0x0d, 0x11,
    0x62, 0x26, 0x2a, 0x85, 0x52, 0xe4, 0x28, 0xf4, 0xee, 0xd7,
    0xd5, 0x1f, 0x03, 0x3a, 0x64, 0x2a, 0x6d, 0xf9, 0x2d, 0x0f,
    0xe1, 0x0e, 0x3d, 0x95, 0xb5, 0x97, 0x32, 0xf8, 0x5c, 0xb7,
    0xf1, 0x1d, 0x11, 0x5d, 0xf3, 0xac, 0xdd, 0xe7, 0xf8, 0x28,
    0x64, 0x1c, 0xf4, 0x35, 0xe7, 0x62, 0xf2, 0x43, 0x8b, 0x75,
    0x8a, 0x77, 0xd2, 0xe6, 0x40, 0xa1, 0x10, 0x31, 0x6b, 0x1e,
    0x79, 0x55, 0xef, 0x4a, 0x40, 0xe9, 0x2c, 0x07, 0x1c, 0x85,
    0xf9, 0x0b, 0xa4, 0x33, 0xb8, 0x42, 0x4d, 0x0f, 0xff, 0xec,
    0xbf, 0xcb, 0x26, 0xc3, 0x3e, 0x4b, 0x4d, 0x94, 0x87, 0x78,
    0x6b, 0x24, 0x11, 0xb5, 0xe7, 0x89, 0x6f, 0xd4, 0xae, 0x44,
    0x51, 0xd7, 0x39, 0x25, 0xa7, 0x97, 0x30, 0x9e, 0x49, 0x3a,
    0xf9, 0x3f, 0x05, 0xbd, 0xf8, 0x29, 0xf5, 0x82, 0x8a, 0x04,
    0x47, 0x63, 0x3a, 0xc1, 0x9f, 0x48, 0x6a, 0xb2, 0x88, 0x07,
    0x51, 0x27, 0xec, 0x23, 0x65, 0x2a, 0x1d, 0xfe, 0xb8, 0x99,
    0x72, 0xc1, 0x4f, 0xce, 0x30, 0x06, 0x8c, 0x66, 0x88, 0x1d,
    0xa6, 0xf9, 0xb3, 0x11, 0x9b, 0x1a, 0x39, 0xaf, 0xf7, 0x9c,
    0x0e, 0xbc, 0xb6, 0x9c, 0x47, 0x2d, 0x64, 0x8f, 0x50, 0xd4,
    0xc4, 0x4b, 0x5a, 0x70, 0x2a, 0xa5, 0x4c, 0xad, 0x6e, 0x82,
    0x76, 0x22, 0x2f, 0xf4, 0x63, 0x51, 0xf9, 0x1a, 0x87, 0x3f,
    0x2b, 0x4d, 0x8e, 0x80, 0x2d, 0x82, 0xb2, 0x92, 0xcd, 0x36,
    0x41, 0xa6, 0x68, 0xe8, 0x70, 0x17, 0x6b, 0xf3, 0x28, 0x0f,
    0xe4, 0xce, 0xb2, 0x80, 0xe9, 0x40, 0x88, 0x70, 0xab, 0x1f,
    0xf1, 0x1e, 0x26, 0x7c, 0x6d, 0x6e, 0x77, 0x2c, 0x5c, 0xf4,
    0x01, 0xdc, 0x56, 0xd9, 0xca, 0x2c, 0xeb, 0x9b, 0xdc, 0x94,
    0x7a, 0x21, 0x0b, 0x4b, 0xc0, 0x1d, 0x22, 0x18, 0xa4, 0x11,
    0x74, 0x36, 0x02, 0xe3, 0x9f, 0x29, 0x07, 0x79, 0x12, 0x25,
    0x78, 0xd2, 0x5b, 0x01, 0x7b, 0x5f, 0xac, 0xfd, 0x7d, 0xba,
    0xa2, 0x77, 0xeb, 0x19, 0x03, 0xa7, 0x79, 0xcd, 0xe1, 0xaa,
    0x3f, 0x9c, 0xf9, 0x68, 0x7a, 0x89, 0x21, 0xa4, 0x56, 0x54,
    0xbf, 0x6c, 0xad, 0xfb, 0xfd, 0x1f, 0xe6, 0xda, 0x0b, 0x58,
    0x4f, 0x9f, 0x14, 0x4e, 0x8a, 0x5e, 0xc7, 0x80, 0x51, 0xd2,
    0x04, 0x43, 0x80, 0x7f, 0x93, 0xf8, 0x4f, 0x21, 0x88, 0x11,
    0xe2, 0x3c, 0xb2, 0xe8, 0x8f, 0xaa, 0xc3, 0x3b, 0x01, 0x3e,
    0x8b, 0x14, 0x88, 0x21, 0xd6, 0x96, 0xd7, 0xe1, 0x92, 0x2d,
    0x2f, 0xc1, 0x5d, 0xcf, 0x09, 0xf3, 0x1f, 0x3d, 0x30, 0xc1,
    0x70, 0x7e, 0xd9, 0xae, 0xcf, 0x61, 0x70, 0x74, 0x70, 0x5e,
    0x0c, 0x11, 0x38, 0x14, 0x9e, 0x94, 0x3f, 0x51, 0x15, 0x03,
    0x55, 0x0d, 0xd3, 0xa7, 0x2e, 0xa3, 0xdf, 0x76, 0x70, 0xdc,
    0x03, 0x47, 0x08, 0xeb, 0x4c, 0x02, 0xa4, 0xbc, 0xb7, 0x05,
    0x7e, 0xcd, 0xa5, 0x64, 0x49, 0xcc, 0x90, 0xa8, 0x04, 0x24,
    0xde, 0x90, 0x59, 0xc2, 0x18, 0x4d, 0x33, 0x3f, 0xce, 0x81,
    0xfd, 0x74, 0x30, 0xc1, 0x77, 0x50, 0xc9, 0x4c, 0xa0, 0xa7,
    0x74, 0x9b, 0xfd, 0x9c, 0xa9, 0xb8, 0x2a, 0x8c, 0x3b, 0xea,
    0x62, 0x70, 0x25, 0xf1, 0x20, 0x1c, 0x86, 0x30, 0xb6, 0x51,
    0x0e, 0x01, 0x14, 0x45, 0x5c, 0x13, 0x04, 0x5d, 0x50, 0x52,
    0xc1, 0x45, 0xa1, 0x5a, 0xd6, 0x81, 0x99, 0x0e, 0x23, 0x13,
    0xd1, 0x15, 0xaa, 0x4d, 0x11, 0x11, 0xcd, 0x2d, 0x14, 0x8e,
    0xbe, 0x84, 0x58, 0xb4, 0x66, 0x9a, 0xda, 0xfe, 0xbe, 0x29,
    0x8e, 0x48, 0xa3, 0xf6, 0xda, 0x28, 0xa8, 0x49, 0x2b, 0x90,
    0x53, 0xaa, 0xb9, 0x19, 0xab, 0xbb, 0xd4, 0xd0, 0x88, 0x9a,
    0xe9, 0x49, 0xde, 0xe5, 0x94, 0x7e, 0x5a, 0xf1, 0x8d, 0x64,
    0x8e, 0x35, 0x42, 0x8e, 0xc2, 0x1f, 0xff, 0x35, 0xe6, 0x73,
    0x85, 0x84, 0x74, 0x30, 0x53, 0xce, 0x44, 0xed, 0xb7, 0xb1,
    0x02, 0x87, 0xb6, 0x85, 0x06, 0x95, 0x88, 0x78, 0x26, 0x78,
    0xa2, 0xb9, 0x4f, 0x42, 0x18, 0x2a, 0xf7, 0xd6, 0x30, 0xde,
    0x43, 0xa6, 0x61, 0x0e, 0xfd, 0xf5, 0x86, 0x32, 0x70, 0xea,
    0xfc, 0x27, 0x91, 0xf0, 0x78, 0x34, 0x17, 0x03, 0x61, 0x3f,
    0x58, 0xb2, 0xb6, 0x09, 0x9c, 0x6b, 0x80, 0x36, 0x00, 0x82,
    0x66, 0x3d, 0x8b, 0x3d, 0xab, 0x6c, 0xd7, 0xf3, 0x24, 0x25,
    0xcf, 0xf0, 0xbe, 0x3f, 0xbe, 0xc1, 0x7c, 0x07, 0x20, 0x6d,
    0x9b, 0xa5, 0x3f, 0x1f, 0x5c, 0xbc, 0x53, 0x64, 0x8e, 0x52,
    0xbe, 0x2c, 0x6c, 0x82, 0xdb, 0x1e, 0xee, 0x31, 0xea, 0x97,
    0x90, 0x20, 0xb7, 0xb9, 0xd6, 0x94, 0xe8, 0xa1, 0x51, 0xc9,
    0x72, 0x1d, 0xb0, 0x91, 0x9a, 0x40, 0x01, 0xaa, 0xe2, 0xe9,
    0x56, 0xed, 0xf5, 0xf2, 0x13, 0xbb, 0xa1, 0x48, 0x0b, 0x0b,
    0x6c, 0x3d, 0xde, 0x22, 0xc3, 0xd3, 0x60, 0xe0, 0xa8, 0xd7,
    0x34, 0x35, 0xf5, 0x51, 0xce, 0x75, 0x3b, 0x9e, 0x3b, 0x86,
    0xd6, 0xde, 0x33, 0x05, 0x16, 0x49, 0x52, 0x8f, 0x06, 0xd8,
    0xdd, 0x8f, 0xf3, 0x46, 0xf7, 0x1c, 0x0f, 0xa0, 0x67, 0x96,
    0x0f, 0x37, 0x7e, 0x5b, 0xfc, 0xd4, 0x55, 0x55, 0xbf, 0xf5,
    0x94, 0x8c, 0xf6, 0xc1, 0x5d, 0xd0, 0xc9, 0xe4, 0x77, 0xb3,
    0xf9, 0x0b, 0xfa, 0x05, 0x9b, 0x0c, 0x28, 0x56, 0x53, 0x44,
    0xda, 0x74, 0x68, 0xfb, 0x37, 0x91, 0xd0, 0xad, 0xb0, 0xe8,
    0xa4, 0xdc, 0xbd, 0x3b, 0xb9, 0x93, 0x8b, 0xa5, 0x88, 0x8f,
    0xa2, 0xe9, 0x92, 0x44, 0x0a, 0xab, 0x1d, 0x1a, 0x5c, 0x59,
    0x3b, 0x3b, 0xaf, 0x3b, 0x3f, 0x9d, 0xca, 0xa9, 0x28, 0xc7,
    0x02, 0xf8, 0x99, 0xe4, 0x94, 0xd8, 0x49, 0xa0, 0x48, 0x52,
    0xe1, 0x28, 0xff, 0x3f, 0xe5, 0x49, 0x23, 0x24, 0x2b, 0x55,
    0xe5, 0xf5, 0x98, 0x81, 0x15, 0x7c, 0x68, 0x0d, 0xfb, 0x2a,
    0x3f, 0x7a, 0x10, 0x68, 0xeb, 0x54, 0xce, 0xaf, 0x2f, 0xad,
    0x1e, 0x91, 0xe4, 0xd9, 0x40, 0xd9, 0x2f, 0x17, 0x97, 0xc9,
    0x5b, 0xa3, 0x8e, 0x36, 0x47, 0xdc, 0x67, 0x61, 0x0d, 0xaf,
    0x5d, 0x32, 0xb7, 0xf2, 0xf4, 0x6f, 0xb9, 0x31, 0x68, 0x57,
    0xf3, 0x1f, 0x77, 0xc0, 0x01, 0x81, 0x33, 0x87, 0xdb, 0x2f,
    0xf5, 0xb5, 0x48, 0x46, 0x31, 0xc1, 0x48, 0x1f, 0x1a, 0x1e,
    0x7e, 0x30, 0x19, 0x24, 0x08, 0x62, 0x6d, 0x9f, 0x0d, 0x0f,
    0xdd, 0x70, 0xa6, 0x05, 0xf0, 0x91, 0x53, 0x3c, 0x9a, 0x42,
    0xc8, 0x6f, 0x97, 0x41, 0x93, 0xc4, 0x85, 0xf8, 0x67, 0x04,
    0x1b, 0xac, 0xa7, 0x8e, 0xf6, 0x2d, 0xc6, 0x97, 0xc9, 0xdb,
    0x86, 0x65, 0x4e, 0x1e, 0x86, 0x45, 0xdc, 0x38, 0x20, 0x4c,
    0x8b, 0x9d, 0xe7, 0x88, 0x5e, 0x2d, 0xcf, 0x95, 0xa8, 0xdb,
    0x4a, 0xa3, 0x8e, 0x64, 0x28, 0xb4, 0x95, 0x56, 0x90, 0x61,
    0x4a, 0x29, 0xe8, 0x12, 0x68, 0xaa, 0x47, 0x28, 0xde, 0x4d,
    0xe6, 0xf0, 0xfa, 0x12, 0x43, 0x6b, 0xce, 0xcb, 0xe3, 0x16,
    0x14, 0xa3, 0x76, 0x8a, 0xad, 0x2a, 0x04, 0x85, 0xaf, 0xe4,
    0x99, 0x8d, 0xb7, 0xb2, 0x50, 0xe8, 0xd7, 0xb8, 0x4d, 0x5b,
    0x52, 0x41, 0x10, 0xe1, 0x90, 0x7b, 0x8b, 0x28, 0x40, 0x2d,
    0x53, 0x92, 0xca, 0x1a, 0x76, 0x63, 0xef, 0x02, 0x57, 0x5c,
    0xd6, 0x0b, 0x2f, 0x6f, 0x5c, 0xa9, 0x53, 0xf3, 0xcb, 0xaa,
    0xf0, 0xc9, 0x57, 0x49, 0x43, 0x3a, 0xa0, 0xea, 0xd1, 0xfe,
    0x42, 0x17, 0xad, 0x88, 0x35, 0xb0, 0x42, 0xa3, 0x60, 0x9c,
    0x36, 0xf2, 0x68, 0xb4, 0x0a, 0xec, 0xb0, 0x58, 0xb2, 0xcc,
    0x1a, 0xd8, 0x5a, 0x10, 0x1b, 0x66, 0x8f, 0x89, 0x8d, 0x02,
    0x2f, 0x8b, 0x87, 0x7f, 0x0f, 0x17, 0x98, 0x55, 0xdd, 0x2a,
    0x49, 0x55, 0xd9, 0xa5, 0x6a, 0xa6, 0x93, 0xe5, 0xc4, 0xee,
    0xd1, 0x64, 0xbb, 0x66, 0xbd, 0xca, 0xe9, 0xbd, 0x56, 0x54,
    0x07, 0x91, 0xd7, 0xa0, 0x91, 0xf3, 0x24, 0x24, 0x6d, 0xe6,
    0xa6, 0xe0, 0x0b, 0xf8, 0xc1, 0x16, 0x58, 0x77, 0x7c, 0x9b,
    0xcd, 0xcf, 0x46, 0x44, 0xfb, 0xcf, 0x18, 0xa1, 0xfa, 0xfc,
    0x57, 0x46, 0xf7, 0x44, 0x8f, 0x19, 0x00, 0x8a, 0xb5, 0x03,
    0x09, 0x1d, 0x35, 0xeb, 0x65, 0x93, 0x92, 0x3e, 0xeb, 0x2c,
    0xcd, 0x90, 0x24, 0xdb, 0x73, 0x4e, 0x23, 0x02, 0x07, 0x50,
    0xf4, 0x5d, 0x40, 0x58, 0x8c, 0x80, 0x02, 0x4f, 0x9c, 0xee,
    0x9f, 0x94, 0x86, 0x11, 0x6b, 0xc7, 0xa4, 0x7b, 0x5a, 0xb7,
    0xfe, 0xdb, 0x2a, 0x59, 0x6e, 0x97, 0x1d, 0x95, 0x8b, 0x5e,
    0x32, 0x50, 0x2d, 0xd8, 0x90, 0xc5, 0x73, 0xce, 0x1d, 0xbd,
    0xaf, 0x7b, 0xf4, 0x58, 0xb0, 0x97, 0x25, 0xfc, 0x1d, 0x8f,
    0x39, 0xe1, 0x4e, 0x63, 0x1e, 0x28, 0x64, 0xde, 0x5c, 0xba,
    0x13, 0xfb, 0x2e, 0x2c, 0x62, 0xae, 0xfe, 0x83, 0xd1, 0x93,
    0xbf, 0xe1, 0xb0, 0x3c, 0xb2, 0x85, 0xa8, 0x38, 0x7b, 0x0c,
    0xe1, 0x98, 0x63, 0xf2, 0x97, 0xa5, 0x62, 0xf9, 0xec, 0x57,
    0x2f, 0x03, 0x1d, 0xf6, 0x3e, 0x7e, 0xb9, 0xa2, 0x28, 0xc6,
    0x3b, 0x85, 0xb3, 0x8f, 0xcb, 0x30, 0x97, 0xdc, 0xad, 0x4c,
    0x6a, 0x6c, 0x91, 0xf0, 0x38, 0x37, 0x83, 0xfd, 0x16, 0xb3,
    0x5b, 0x57, 0x45, 0x8f, 0x9a, 0xca, 0x42, 0x54, 0xc8, 0x2b,
    0xc4, 0x1a, 0x04, 0x1d, 0xab, 0x1c, 0x33, 0xfc, 0xfa, 0x96,
    0x7e, 0x58, 0xdd, 0x23, 0x06, 0x2b, 0xe0, 0xad, 0x73, 0xcd,
    0xa6, 0xf9, 0xbc, 0x1e, 0x7f, 0x8d, 0x42, 0x22, 0x9d, 0xcc,
    0x2d, 0x4a, 0x4f, 0x5e, 0x67, 0x59, 0xe0, 0xa5, 0xe2, 0x3e,
    0x7a, 0x7f, 0x63, 0xb0, 0x13, 0x43, 0xbd, 0x40, 0xf2, 0x46,
    0xa9, 0x8d, 0x9f, 0x34, 0x7b, 0x7c, 0x4f, 0xb9, 0x38, 0x36,
    0xb0, 0xfd, 0x51, 0x22, 0xb2, 0xdc, 0x78, 0x1f, 0xe2, 0xec,
    0x26, 0x92, 0x63, 0xfc, 0x49, 0x73, 0xb5, 0xf9, 0xc5, 0x6e,
    0xd2, 0x8b, 0xca, 0x79, 0x82, 0x37, 0x95, 0x67, 0x1e, 0x16,
    0x91, 0x64, 0xbd, 0x05, 0x3c, 0x56, 0x2d, 0xf3, 0xba, 0xf3,
    0xdb, 0xfd, 0x62, 0x41, 0x39, 0xa9, 0x33, 0x6c, 0xed, 0x93,
    0xd0, 0x27, 0xe5, 0x77, 0x14, 0x01, 0x97, 0x75, 0x88, 0xba,
    0xf3, 0x2e, 0x9c, 0x41, 0xfc, 0xe2, 0xba, 0xf1, 0x59, 0x5e,
    0xe5, 0xda, 0xa1, 0x5a, 0xac, 0x97, 0x4e, 0xa9, 0xf2, 0xa5,
    0x09, 0x6a, 0xc0, 0x84, 0x14, 0xe2, 0x63, 0xe7, 0xe8, 0x2e,
    0x37, 0x62, 0x20, 0xb2, 0x05, 0x63, 0xbe, 0xc8, 0x4d, 0xab,
    0xd6, 0x75, 0x3b, 0x5a, 0x4a, 0xdd, 0x1a, 0xb2, 0xec, 0x15,
    0xbb, 0xc9, 0x69, 0x2a, 0xd5, 0x74, 0x24, 0x57, 0x8c, 0x4e,
    0xa9, 0xa5, 0xb7, 0xb5, 0x44, 0xfb, 0xf7, 0xd1, 0x72, 0x11,
    0xf7, 0xe7, 0x62, 0x52, 0xe6, 0xd1, 0xc6, 0x18, 0x26, 0xe0,
    0xdc, 0xc1, 0xaa, 0x13, 0xa2, 0xb0, 0x1e, 0x10, 0xbb, 0x10,
    0xce, 0x70, 0x55, 0x04, 0x84, 0x75, 0x16, 0x1d, 0x3b, 0x45,
    0xcd, 0xbf, 0x01, 0x27, 0x1d, 0xbd, 0xb7, 0xb1, 0x4d, 0xf4,
    0x5c, 0x7c, 0xd8, 0xf7, 0x18, 0x82, 0xc0, 0x5d, 0x26, 0x0d,
    0x73, 0xa5, 0x96, 0xba, 0x5f, 0x95, 0xd9, 0x81, 0xee, 0x4a,
    0xe1, 0x4b, 0x89, 0xb2, 0xee, 0x62, 0x51, 0x2c, 0x0e, 0x35,
    0x7e, 0x14, 0x19, 0xa0, 0x56, 0x82, 0x5d, 0x3f, 0x87, 0x46,
    0x39, 0x87, 0x9f, 0xe0, 0xdb, 0x94, 0x50, 0xbf, 0x88, 0xd8,
    0x8d, 0xe2, 0x81, 0x4d, 0x6f, 0xeb, 0x93, 0xfe, 0xd9, 0xd2,
    0xac, 0x7d, 0x6f, 0x2b, 0x1b, 0x0f, 0xf3, 0xbf, 0xff, 0xb9,
    0x00, 0x71, 0xfa, 0x12, 0xfc, 0x95, 0x9e, 0xec, 0xe8, 0x66,
    0x6a, 0xc8, 0x59, 0xc7, 0xd9, 0x5b, 0x7d, 0xa6, 0xbf, 0x7a,
    0x1a, 0xf7, 0xb8, 0x11, 0x13, 0xee, 0xc0, 0xfc, 0xfa, 0x43,
    0x5d, 0x56, 0x0c, 0x74, 0x08, 0x1d, 0x09, 0xd8, 0xd4, 0x1a,
    0x63, 0xea, 0xb9, 0x5e, 0xef, 0xcb, 0xbd, 0xc7, 0x22, 0x29,
    0x0a, 0x3d, 0xea, 0xa1, 0x82, 0x04, 0x7e, 0x93, 0x60, 0xe0,
    0x56, 0xf1, 0x1b, 0x16, 0x86, 0x14, 0x88, 0x27, 0xac, 0x95,
    0xaf, 0x55, 0xf9, 0xb2, 0x06, 0xc6, 0xb8, 0x53, 0x76, 0x4f,
    0xaf, 0x78, 0xa6, 0xa4, 0x7c, 0x8f, 0xa7, 0x0f, 0x54, 0x15,
    0xd9, 0xf9, 0xda, 0x05, 0x69, 0x94, 0x65, 0xa1, 0x9c, 0xc0,
    0x8f, 0x7a, 0x32, 0x02, 0x5e, 0x3e, 0x10, 0xa8, 0xf5, 0x39,
    0xdd, 0x94, 0x85, 0x13, 0xc6, 0x55, 0xec, 0x9c, 0x5a, 0x9b,
    0x66, 0xc4, 0x3d, 0x64, 0x2b, 0xf9, 0xff, 0xf6, 0xe7, 0xd4,
    0xbb, 0x0d, 0x4b, 0xd8, 0x95, 0xfd, 0x2a, 0x14, 0xc2, 0x23,
    0xb7, 0x6e, 0x76, 0x75, 0x4e, 0x16, 0x45, 0x15, 0x43, 0x34,
    0x9d, 0x45, 0x54, 0x02, 0x24, 0x0b, 0x16, 0x9a, 0x7c, 0x44,
    0x18, 0x6d, 0x02, 0xb9, 0x2b, 0x4c, 0xc0, 0xc8, 0x45, 0xb6,
    0x5c, 0x96, 0xdb, 0x1e, 0xf1, 0xbd, 0xd4, 0x06, 0x7c, 0x37,
    0xb6, 0x6a, 0xfa, 0x89, 0x39, 0xdc, 0xb3, 0xdc, 0x23, 0x1e,
    0x4e, 0x90, 0xd2, 0x8c, 0x8c, 0xa1, 0xca, 0x7f, 0x66, 0xb4,
    0xc1, 0x8d, 0x3f, 0xc6, 0xd7, 0xac, 0x32, 0x84, 0x99, 0x1f,
    0x81, 0xc9, 0x3e, 0xb2, 0xdb, 0xad, 0x1c, 0xb6, 0x2c, 0x6a,
    0xf9, 0x76, 0x53, 0x77, 0x95, 0xf9, 0xbb, 0x34, 0x36, 0xbb,
    0x50, 0x6d, 0x5e, 0x8a, 0x97, 0x61, 0x8a, 0x28, 0xcc, 0x7c,
    0x86, 0xb5, 0xaa, 0x9f, 0x37, 0x5d, 0xf0, 0x1b, 0x2d, 0xee,
    0x02, 0x27, 0x1c, 0x9d, 0xf5, 0x7c, 0xad, 0xe5, 0x52, 0xfe,
    0x18, 0x91, 0x0b, 0x5f, 0x57, 0xcf, 0x7d, 0xfe, 0x0d, 0xd1,
    0xfb, 0xaf, 0xfd, 0x21, 0xca, 0x2e, 0x39, 0x6e, 0xb3, 0xf8,
    0x92, 0x16, 0xef, 0xc0, 0x3d, 0xed, 0xd0, 0x83, 0xcf, 0x77,
    0xb3, 0x98, 0x97, 0x3d, 0x6d, 0xb7, 0x88, 0xe4, 0x24, 0xcc,
    0x7f, 0xf3, 0x55, 0x04, 0x14, 0x2b, 0x1a, 0xb5, 0xe7, 0x65,
    0xc9, 0x44, 0xfb, 0xf0, 0x5f, 0xb0, 0x79, 0xae, 0x1c, 0x3e,
    0x57, 0x4e, 0x78, 0xfe, 0x1e, 0xf8, 0x5f, 0xd0, 0x14, 0x1f,
    0x25, 0x95, 0x84, 0x73, 0xc4, 0xe8, 0xd9, 0xd3, 0x70, 0xfb,
    0x2e, 0x9f, 0xce, 0xf8, 0x04, 0xdd, 0xf1, 0x50, 0xd0, 0xfc,
    0x53, 0x5d, 0xe5, 0x2b, 0xbb, 0x1c, 0x86, 0xb4, 0x80, 0xc0,
    0x55, 0xa3, 0x01, 0xaa, 0x6d, 0x60, 0x93, 0x0a, 0x13, 0x6c,
    0x7a, 0x66, 0x75, 0x5b, 0x15, 0x13, 0x70, 0x28, 0x17, 0xfc,
    0xe2, 0x24, 0x91, 0xda, 0xd2, 0xdd, 0xbe, 0x70, 0x4d, 0x79,
    0x17, 0x6f, 0x7c, 0x46, 0xaf, 0xe0, 0x67, 0x68, 0x97, 0xb1,
    0x1f, 0xac, 0x97, 0xe8, 0x3d, 0xbe, 0x6f, 0x61, 0xd7, 0xda,
    0xa5, 0xab, 0xb0, 0xf2, 0xcd, 0x75, 0x32, 0x4c, 0x4b, 0xb0,
    0xd3, 0xb4, 0x51, 0x91, 0x73, 0x3e, 0xa4, 0xbc, 0x35, 0x17,
    0x0f, 0x04, 0x71, 0x31, 0xda, 0x48, 0xff, 0x95, 0x35, 0x78,
    0x82, 0x19, 0x05, 0x2d, 0x33, 0x83, 0xb7, 0xfe, 0x41, 0xa1,
    0x2f, 0x22, 0x34, 0xb1, 0x8f, 0xa7, 0xcd, 0x48, 0x8d, 0xf0,
    0xc8, 0x35, 0x74, 0x7b, 0xf0, 0xde, 0x4b, 0x6e, 0xc2, 0x5c,
    0x21, 0xf8, 0xae, 0x25, 0x3f, 0xa4, 0x64, 0x0a, 0xc0, 0xcf,
    0xcf, 0xe1, 0x4d, 0xa0, 0xe7, 0xf0, 0x90, 0x0a, 0x18, 0x1b,
    0xce, 0xc3, 0xee, 0xef, 0x0d, 0x4c, 0x6f, 0x41, 0x4d, 0xdc,
    0x02, 0xb0, 0xc2, 0x8a, 0xd9, 0x4f, 0xa2, 0xaa, 0x11, 0x9d,
    0x5c, 0x2d, 0x24, 0x55, 0x3e, 0x9d, 0xcf, 0x8a, 0xb6, 0x99,
    0x16, 0xbe, 0xda, 0x13, 0xb2, 0xb2, 0xd6, 0x3d, 0xa4, 0xbb,
    0xfb, 0xb2, 0x21, 0x1a, 0xf3, 0x77, 0x85, 0x0a, 0x2b, 0x73,
    0xa0, 0xb1, 0x50, 0x1f, 0x49, 0xac, 0x19, 0x8e, 0x47, 0x97,
    0xc9, 0x9a, 0xef, 0x43, 0x2d, 0xb6, 0xbd, 0xa8, 0x3b, 0x96,
    0xc6, 0x80, 0x18, 0x78, 0x39, 0x51, 0xc4, 0xf2, 0x48, 0x86,
    0x05, 0xdb, 0x60, 0x55, 0x58, 0x8a, 0x61, 0xc2, 0x35, 0x7f,
    0xd0, 0x27, 0xf0, 0x1c, 0xef, 0x5c, 0xd9, 0x3f, 0xec, 0x5c,
    0xba, 0x73, 0x48, 0x59, 0xfe, 0x1c, 0xb8, 0x32, 0xf6, 0xbe,
    0x0d, 0x16, 0x48, 0x46, 0x3b, 0x2e, 0x0e, 0x2d, 0x24, 0x53,
    0x04, 0x43, 0xd2, 0x2f, 0x8f, 0xc3, 0x97, 0x2e, 0x15, 0x5a,
    0x67, 0x5e, 0xbe, 0xb9, 0xd0, 0x97, 0x9b, 0x22, 0xb8, 0x09,
    0x5a, 0xac, 0x8f, 0xd7, 0x92, 0xad, 0xa4, 0xbc, 0xdf, 0x68,
    0xf5, 0xce, 0x12, 0xda, 0x77, 0x2c, 0x25, 0xf3, 0x79, 0x52,
    0x07, 0x10, 0x80, 0xb7, 0x3b, 0x43, 0x91, 0xc6, 0xf8, 0x5d,
    0x7b, 0x59, 0x68, 0xc1, 0x84, 0xcd, 0xc9, 0x91, 0xa3, 0xc5,
    0x26, 0xf2, 0xbd, 0x3e, 0x73, 0x28, 0x9e, 0xed, 0x0d, 0x40,
    0x7e, 0x82, 0x96, 0x9e, 0xa3, 0xc1, 0xd2, 0xeb, 0x11, 0x52,
    0x7c, 0xa2, 0xd1, 0x04, 0x42, 0x88, 0xb1, 0xee, 0x1e, 0x26,
    0x37, 0x7d, 0x93, 0x9d, 0x09, 0x0d, 0x41, 0x69, 0x7f, 0xa1,
    0xa2, 0xb6, 0xc5, 0xca, 0xd2, 0x1e, 0x9c, 0x9e, 0xd4, 0xee,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x0a, 0x0f, 0x14, 0x1a, 0x25, 0x2a
};
static const int sizeof_bench_mldsa_65_sig =
    sizeof(bench_mldsa_65_sig);
#endif

#ifndef WOLFSSL_NO_ML_DSA_87
/* ML-DSA-87 signature over the 512-byte bench message,
 * produced from certs/mldsa/mldsa87_priv-only.der. */
static const unsigned char bench_mldsa_87_sig[] = {
    0xdf, 0x20, 0x7b, 0xe9, 0xd3, 0xd1, 0xf0, 0xfe, 0x8b, 0xa2,
    0xfb, 0xd5, 0xb1, 0x0d, 0x3d, 0xd9, 0x4e, 0x2b, 0xdd, 0x2b,
    0xca, 0x37, 0x15, 0x64, 0x7d, 0x36, 0x86, 0x70, 0xba, 0x16,
    0x62, 0xd0, 0x63, 0x21, 0x69, 0xe7, 0xc6, 0xa9, 0xf8, 0x7d,
    0x53, 0xe3, 0xad, 0x18, 0x18, 0x13, 0xd4, 0x68, 0x72, 0xf0,
    0xce, 0xf5, 0x2b, 0x0b, 0x58, 0x69, 0x1a, 0x79, 0x42, 0x41,
    0x3f, 0x45, 0x86, 0x0c, 0x59, 0xad, 0x28, 0x09, 0xce, 0xa2,
    0xc8, 0x78, 0x30, 0xec, 0xd9, 0xc7, 0xcd, 0xc6, 0xc7, 0xc6,
    0xce, 0xf0, 0x25, 0x06, 0x3e, 0xbf, 0x7b, 0xfe, 0x7d, 0x2c,
    0x6f, 0xbc, 0x2c, 0x5d, 0x6e, 0x55, 0xf2, 0x20, 0x8a, 0x68,
    0x05, 0xa5, 0xa7, 0x6d, 0xf0, 0x53, 0x9e, 0xb5, 0x69, 0x7e,
    0xd7, 0xdc, 0x4b, 0x8b, 0xdb, 0x43, 0x8f, 0x30, 0xb7, 0xfe,
    0x2f, 0xf9, 0xd5, 0xdf, 0xdf, 0x8b, 0x2d, 0xb1, 0xd0, 0xd2,
    0x10, 0x96, 0xf6, 0xf2, 0x77, 0xa1, 0x8e, 0x63, 0x19, 0x68,
    0x6c, 0xcc, 0xd1, 0x08, 0x6a, 0x07, 0xe3, 0x1d, 0xe4, 0xff,
    0x43, 0xa3, 0x86, 0x8d, 0x60, 0xa9, 0xce, 0x46, 0x28, 0x1e,
    0xc2, 0x9b, 0x90, 0x02, 0x91, 0x54, 0x8e, 0xff, 0xd6, 0xac,
    0x74, 0xc5, 0x33, 0xa1, 0x60, 0x7d, 0x36, 0x6d, 0xcf, 0x67,
    0x5a, 0x4d, 0x15, 0x18, 0x73, 0x50, 0x4e, 0x52, 0x80, 0x60,
    0xeb, 0x67, 0xb5, 0xa3, 0x17, 0xf4, 0xbe, 0x9f, 0x44, 0x3a,
    0x03, 0x9c, 0x52, 0x55, 0xc8, 0xbc, 0xb1, 0x3b, 0x48, 0x5b,
    0x8c, 0xb2, 0xff, 0x01, 0x29, 0xe2, 0xa8, 0xf0, 0x9f, 0x8b,
    0x0d, 0x94, 0xd0, 0xdf, 0xe0, 0x13, 0xa1, 0x44, 0x44, 0x86,
    0x12, 0x0e, 0x31, 0xec, 0x0c, 0x91, 0x91, 0x25, 0xfb, 0x78,
    0x8f, 0xed, 0x88, 0x6a, 0xff, 0x04, 0x64, 0x76, 0xc4, 0x07,
    0x91, 0x71, 0x2c, 0xbd, 0x1a, 0xff, 0x0f, 0xe5, 0x51, 0xd7,
    0xcb, 0xba, 0x53, 0xc5, 0x0f, 0x3c, 0xab, 0xdf, 0x12, 0x3b,
    0x23, 0x78, 0x3b, 0xc4, 0x61, 0xa6, 0x9c, 0xfe, 0x10, 0x7b,
    0xeb, 0xf1, 0xa9, 0x7e, 0x46, 0x41, 0xaa, 0xbf, 0x58, 0x7e,
    0xd7, 0x11, 0x0a, 0x34, 0xad, 0xa9, 0x98, 0x3d, 0x19, 0x05,
    0x23, 0x24, 0x2d, 0x66, 0xf3, 0x34, 0x7a, 0x85, 0x10, 0x72,
    0xd7, 0x49, 0xaa, 0x18, 0x88, 0x83, 0xba, 0xc6, 0x28, 0x19,
    0xcd, 0xd5, 0xf1, 0x39, 0xba, 0x57, 0x5d, 0xe0, 0x91, 0x7a,
    0x2d, 0x23, 0x54, 0x66, 0x4f, 0xf9, 0xe3, 0x6f, 0x8f, 0xb1,
    0x7d, 0xfb, 0x11, 0x89, 0x23, 0x86, 0x04, 0xff, 0x86, 0x04,
    0x09, 0x61, 0x2f, 0x49, 0xee, 0x5f, 0x9e, 0xbd, 0x16, 0x44,
    0x2a, 0x7f, 0x90, 0x02, 0xb3, 0xa8, 0x42, 0xfb, 0xd9, 0x06,
    0x70, 0x3c, 0xaf, 0x4e, 0x1f, 0xf7, 0x8c, 0x57, 0xdc, 0x7e,
    0x10, 0xf3, 0x39, 0x19, 0x7f, 0xbc, 0x76, 0xc9, 0x4e, 0xa6,
    0x85, 0x3c, 0xff, 0xd5, 0x98, 0x23, 0x01, 0x80, 0xf2, 0xce,
    0x2f, 0xe4, 0x5a, 0xde, 0xaa, 0x53, 0xed, 0x9b, 0x74, 0x72,
    0x3c, 0x4d, 0x67, 0x09, 0xbb, 0x0f, 0xa7, 0xd8, 0x8f, 0x99,
    0x91, 0xb5, 0x89, 0xc5, 0xf2, 0xa9, 0xb5, 0x19, 0xab, 0x5a,
    0x40, 0xae, 0x36, 0x20, 0x72, 0xec, 0xe7, 0xe8, 0x9f, 0xa3,
    0xc7, 0x3d, 0x16, 0xaf, 0xd1, 0x1b, 0x1d, 0x54, 0x51, 0xef,
    0x3c, 0xd5, 0x2f, 0x47, 0x70, 0x48, 0x01, 0xc6, 0xf6, 0x21,
    0x1c, 0x7f, 0xc9, 0x32, 0x39, 0xdc, 0x5a, 0x61, 0x5b, 0xd6,
    0xe8, 0x93, 0x14, 0x97, 0x39, 0xb6, 0x01, 0xa3, 0x5e, 0x52,
    0x72, 0xb2, 0xe5, 0x4d, 0x3e, 0x22, 0x7f, 0xb7, 0x62, 0x27,
    0xcc, 0xd0, 0x44, 0xbe, 0x74, 0x15, 0x09, 0xe4, 0xea, 0x9b,
    0x76, 0x56, 0x77, 0x09, 0x0d, 0x8b, 0xe1, 0xe0, 0x2e, 0x8e,
    0x65, 0xb4, 0xb1, 0x7a, 0x2c, 0xf6, 0x95, 0xc3, 0x4d, 0x6d,
    0xb4, 0x4e, 0x45, 0xed, 0x70, 0x23, 0x2c, 0x6b, 0x21, 0x98,
    0x97, 0xf0, 0x2a, 0x37, 0x07, 0xf5, 0x7f, 0x24, 0x46, 0xf5,
    0x3c, 0x6c, 0x61, 0x07, 0x4c, 0x67, 0xd5, 0x2b, 0x00, 0xbc,
    0xa6, 0xec, 0xce, 0xb8, 0xa5, 0xba, 0x5e, 0x9d, 0x02, 0x9a,
    0xa5, 0x9d, 0xb6, 0x54, 0xcd, 0x31, 0x9b, 0x75, 0x96, 0xb7,
    0xb5, 0xc1, 0xaf, 0xd5, 0x50, 0xda, 0x11, 0x09, 0x38, 0x04,
    0x6d, 0x6d, 0x65, 0xd3, 0x4e, 0xc1, 0x21, 0x70, 0x4b, 0x63,
    0x9c, 0xa8, 0xe6, 0xd3, 0x3d, 0x16, 0xdd, 0xab, 0x27, 0x84,
    0x41, 0x60, 0x5e, 0x41, 0x12, 0x0d, 0xd9, 0xd5, 0x02, 0xbf,
    0xcf, 0x63, 0xab, 0x12, 0xf1, 0xb0, 0xe7, 0x1d, 0xb3, 0x39,
    0xce, 0xca, 0x27, 0xca, 0xd2, 0x6c, 0xa2, 0x30, 0x08, 0xe7,
    0x34, 0x7f, 0x2a, 0xc5, 0xa3, 0xdf, 0x19, 0x14, 0xd1, 0x05,
    0xad, 0x97, 0x4b, 0x8c, 0x69, 0x03, 0xe0, 0xf1, 0x72, 0xd6,
    0x90, 0x14, 0xbd, 0x55, 0x90, 0x45, 0x2d, 0xb3, 0x00, 0xd1,
    0x58, 0xc0, 0x39, 0x5f, 0xfa, 0xac, 0xdf, 0xb0, 0x4b, 0x60,
    0xd3, 0x22, 0xa3, 0x41, 0x36, 0x4f, 0x4e, 0x05, 0x98, 0xcb,
    0x57, 0x12, 0xd4, 0x9e, 0x5f, 0xb8, 0x4c, 0xc9, 0xb4, 0xab,
    0xa2, 0x36, 0x3b, 0xb7, 0x4d, 0x7c, 0xfd, 0xb4, 0xd8, 0x98,
    0x3e, 0x14, 0x43, 0x31, 0x71, 0x75, 0xf5, 0x4c, 0x6d, 0x7a,
    0x74, 0x90, 0x27, 0xb3, 0x89, 0xb5, 0xa5, 0x92, 0x13, 0x32,
    0x46, 0xae, 0x9c, 0xda, 0x3b, 0xd0, 0xaf, 0x7f, 0xc0, 0xc6,
    0x81, 0xc7, 0x71, 0x51, 0x7e, 0xfc, 0xbd, 0x7d, 0x1b, 0xf1,
    0x1a, 0x29, 0x00, 0xea, 0xf3, 0x65, 0x9a, 0x01, 0xa3, 0xfe,
    0xe4, 0x9f, 0x2b, 0x01, 0x6d, 0xe2, 0x87, 0x17, 0xcc, 0xcf,
    0x3d, 0x9b, 0x74, 0x0f, 0x51, 0x03, 0x31, 0x70, 0x85, 0x26,
    0x7f, 0xc0, 0x6a, 0x22, 0xcc, 0xf9, 0xcf, 0xde, 0x9f, 0x85,
    0xb4, 0x8f, 0xa9, 0xf9, 0xf3, 0x18, 0xb9, 0x33, 0x22, 0x5b,
    0x15, 0x63, 0xb4, 0x0c, 0x53, 0x1f, 0x3d, 0xca, 0xd0, 0xdb,
    0x93, 0xfc, 0xe3, 0x40, 0x59, 0x5b, 0x25, 0x40, 0xd6, 0x6e,
    0x54, 0xba, 0x3c, 0xd7, 0xc1, 0xb7, 0xa3, 0xcd, 0x11, 0x21,
    0xff, 0x60, 0xe7, 0x16, 0x42, 0x72, 0xe1, 0xf6, 0x57, 0x56,
    0x33, 0x6c, 0x89, 0x19, 0x9d, 0xf3, 0x4f, 0x6d, 0x2d, 0x7e,
    0xbf, 0xd1, 0xa2, 0x4b, 0x49, 0x86, 0x75, 0x3a, 0xa6, 0x41,
    0x6a, 0xc4, 0x29, 0x5d, 0xab, 0xfe, 0x43, 0x85, 0x9c, 0x8a,
    0x17, 0xb7, 0x07, 0xa3, 0x0e, 0x0d, 0x21, 0x55, 0x3a, 0x22,
    0x95, 0x73, 0xa3, 0x66, 0x4e, 0x52, 0x30, 0xdc, 0x14, 0x0f,
    0x4f, 0x9a, 0x74, 0xea, 0xf9, 0xa3, 0x82, 0xaf, 0xaa, 0x1b,
    0xb3, 0x87, 0xdc, 0xd6, 0x04, 0x7b, 0x4a, 0x04, 0x8b, 0xb2,
    0x83, 0x44, 0x76, 0x40, 0xb5, 0x8e, 0xdf, 0x11, 0xb7, 0xac,
    0x74, 0x6f, 0xc2, 0xbe, 0xc4, 0x68, 0x97, 0x0d, 0xb6, 0x74,
    0x51, 0xa3, 0xe0, 0xf9, 0x97, 0x58, 0xeb, 0xe0, 0x05, 0x29,
    0x6e, 0xaa, 0x05, 0x85, 0x64, 0xe9, 0xb8, 0x36, 0x7b, 0x50,
    0x88, 0x06, 0xe6, 0x9b, 0x09, 0x84, 0x63, 0x27, 0xd2, 0x7f,
    0x59, 0xb5, 0xa8, 0xc4, 0xc0, 0x42, 0x50, 0x3f, 0x3a, 0xc9,
    0xb2, 0xa5, 0x7f, 0x54, 0xb2, 0x25, 0xf9, 0xb4, 0x41, 0xc7,
    0xe2, 0xf8, 0x7a, 0xf1, 0x1b, 0xda, 0x7a, 0x71, 0x65, 0xb2,
    0xc7, 0x42, 0x12, 0xc2, 0xa1, 0x51, 0x35, 0x09, 0xa4, 0x81,
    0x14, 0xc9, 0x2c, 0x3d, 0xe5, 0x37, 0x71, 0xa3, 0xe5, 0x96,
    0xc4, 0xcc, 0x63, 0x97, 0x8d, 0xb9, 0x6f, 0xf7, 0x7c, 0xb4,
    0x36, 0xcf, 0x1d, 0x2a, 0xa4, 0xb0, 0x32, 0xe4, 0x73, 0x0c,
    0xef, 0xaf, 0x65, 0x4d, 0xe2, 0xf8, 0x02, 0x2d, 0x0b, 0x68,
    0x5f, 0x5e, 0x1f, 0x9f, 0x76, 0xcc, 0x08, 0x61, 0xba, 0xeb,
    0x14, 0x17, 0x8c, 0x9d, 0x4d, 0xe2, 0x4a, 0xb5, 0x26, 0xf8,
    0x12, 0xea, 0x42, 0xcd, 0x70, 0xed, 0x01, 0x8f, 0xa0, 0x22,
    0xa0, 0xfc, 0xe1, 0xb5, 0x91, 0xb9, 0x45, 0x2a, 0xa8, 0x9a,
    0x15, 0xda, 0xd3, 0x3b, 0xdf, 0x6f, 0x0e, 0x12, 0x4a, 0x06,
    0x92, 0xf9, 0x82, 0xc0, 0x28, 0x01, 0xae, 0x35, 0x96, 0x00,
    0x2c, 0xf0, 0xab, 0x5e, 0x80, 0x4c, 0xab, 0xb5, 0x7b, 0x28,
    0x81, 0x94, 0xa4, 0x2d, 0xfb, 0x80, 0x87, 0x89, 0xf6, 0xb5,
    0xa7, 0x0a, 0x8f, 0x59, 0xbe, 0xfd, 0x81, 0xf2, 0x31, 0x1a,
    0x29, 0x57, 0x9e, 0x67, 0xa8, 0x6e, 0x25, 0x1e, 0x82, 0x02,
    0x48, 0x46, 0x98, 0x00, 0xd6, 0xf7, 0x22, 0x6c, 0x33, 0xc6,
    0xc8, 0xc5, 0xc5, 0x3d, 0x80, 0xf5, 0xab, 0x39, 0x0d, 0xee,
    0xb0, 0xfa, 0x25, 0xeb, 0xe1, 0x33, 0xf3, 0x96, 0xa3, 0xcc,
    0x3b, 0xe8, 0x92, 0xb0, 0x19, 0x09, 0x6f, 0x12, 0xae, 0x68,
    0xe7, 0xc6, 0x51, 0x51, 0xe5, 0x90, 0x6f, 0xba, 0xc2, 0x40,
    0x53, 0xe2, 0x83, 0xf1, 0x68, 0x71, 0x2a, 0x0f, 0xdd, 0x54,
    0x8e, 0x76, 0x50, 0x31, 0x38, 0xfd, 0xf8, 0x7e, 0xe3, 0x11,
    0xda, 0x3c, 0xf7, 0x2f, 0x5d, 0xbf, 0x59, 0x99, 0x1d, 0x3e,
    0xf2, 0x76, 0x16, 0xed, 0xb8, 0x1e, 0x6c, 0xe2, 0xb9, 0x5e,
    0xa4, 0xbb, 0x19, 0x2f, 0x42, 0x80, 0x43, 0x22, 0x25, 0x85,
    0xe9, 0x61, 0x8c, 0x3c, 0xc4, 0xdc, 0x63, 0x5e, 0xaf, 0x7a,
    0x14, 0x72, 0x6f, 0xae, 0x4c, 0x20, 0x1b, 0x08, 0x8a, 0x29,
    0x65, 0xec, 0xca, 0xe0, 0x79, 0x0c, 0x30, 0x6d, 0xb8, 0x0d,
    0xe1, 0x98, 0x19, 0x8d, 0xba, 0x73, 0x25, 0xf2, 0xa0, 0x16,
    0x25, 0x2e, 0x0b, 0xf8, 0xc6, 0xb2, 0xe8, 0xa6, 0x5f, 0x48,
    0xa9, 0x59, 0x6c, 0x4a, 0x51, 0xb9, 0xc1, 0x7d, 0x96, 0x90,
    0xa7, 0x3b, 0x7c, 0x8f, 0x84, 0xea, 0x27, 0x5f, 0xd8, 0xdf,
    0xde, 0x33, 0x22, 0x05, 0xd4, 0x04, 0x09, 0x95, 0x94, 0x74,
    0x63, 0x6a, 0x16, 0x0f, 0x4d, 0x8a, 0x31, 0x0b, 0x6f, 0x14,
    0x33, 0x55, 0x9c, 0x1a, 0xf1, 0xb9, 0xb7, 0xbe, 0x27, 0xf1,
    0xd4, 0xcd, 0xfb, 0xb8, 0xb2, 0x7b, 0x24, 0x94, 0x91, 0x26,
    0xc6, 0x6f, 0x1f, 0x72, 0x7b, 0x19, 0xd5, 0xaf, 0x1d, 0xc4,
    0x62, 0xd1, 0x65, 0x9a, 0xfc, 0xa2, 0x25, 0xe5, 0x08, 0x42,
    0x9a, 0x98, 0x94, 0x76, 0xd3, 0x6d, 0xeb, 0x58, 0x86, 0xc1,
    0x9b, 0x08, 0x79, 0xd2, 0x09, 0xdc, 0xd0, 0x8a, 0x3a, 0xb2,
    0xd7, 0xa6, 0x9a, 0xf1, 0x08, 0x94, 0xfa, 0x7f, 0x70, 0x75,
    0xb2, 0x5c, 0x20, 0x27, 0x25, 0x4d, 0x1b, 0xa9, 0x0c, 0x70,
    0xd0, 0xf5, 0xe5, 0x09, 0xc3, 0xe0, 0xdb, 0x3e, 0x2e, 0xf4,
    0xeb, 0x74, 0x41, 0xa1, 0x7a, 0x00, 0x89, 0x8f, 0x9f, 0x83,
    0x4c, 0x42, 0x4c, 0x09, 0x79, 0x52, 0x4f, 0x25, 0x5e, 0xd2,
    0x9e, 0x9c, 0x9e, 0xcf, 0x87, 0x8e, 0xff, 0x91, 0x4b, 0x43,
    0x12, 0xf7, 0xab, 0x93, 0x63, 0xdd, 0x7c, 0xe0, 0x48, 0x5c,
    0x57, 0xda, 0x9b, 0xd4, 0x4c, 0xe7, 0x35, 0xb6, 0xdf, 0xa0,
    0x49, 0xa9, 0xb8, 0x2f, 0x4c, 0x6e, 0x7b, 0xda, 0x85, 0x20,
    0x48, 0x41, 0x64, 0xaf, 0x34, 0xfe, 0x5d, 0x63, 0xb0, 0x77,
    0xc4, 0xc6, 0xa9, 0xbf, 0xd3, 0x39, 0x31, 0x25, 0xbe, 0x57,
    0x1a, 0xf4, 0xef, 0x84, 0xcc, 0x74, 0xb6, 0xa7, 0xd6, 0x23,
    0x62, 0x6e, 0xf5, 0x30, 0x5b, 0xac, 0xd7, 0x44, 0x9a, 0x24,
    0x1b, 0x68, 0xa9, 0x71, 0x50, 0xdd, 0x15, 0x05, 0x9b, 0x78,
    0x0e, 0x87, 0x55, 0xde, 0x18, 0x41, 0xe3, 0x83, 0xcf, 0xf5,
    0xff, 0x3b, 0x6f, 0x29, 0x97, 0xa3, 0x3b, 0x1a, 0x58, 0x99,
    0xf0, 0x7f, 0x38, 0xf0, 0x96, 0x7d, 0xfe, 0x7c, 0xeb, 0xb3,
    0xdd, 0x18, 0x2f, 0xc0, 0x84, 0xf0, 0xb8, 0x64, 0x7e, 0xa6,
    0x4c, 0xd3, 0x62, 0xeb, 0x0b, 0x4a, 0x37, 0x08, 0xe5, 0xd2,
    0xa9, 0xe2, 0x6b, 0xe8, 0x0f, 0x54, 0x3b, 0x9c, 0xb1, 0xf5,
    0xd8, 0x6f, 0x1a, 0x1a, 0xc3, 0x74, 0x67, 0xfa, 0xfe, 0xff,
    0x95, 0xd0, 0x38, 0x54, 0xac, 0x25, 0x51, 0xea, 0x8c, 0x09,
    0x2e, 0x1d, 0x33, 0xe1, 0x1d, 0x36, 0xfb, 0xd6, 0xec, 0x82,
    0xdc, 0x91, 0x1e, 0x3b, 0xb9, 0x27, 0x74, 0x52, 0x71, 0x7f,
    0x16, 0xe3, 0xaa, 0x41, 0xfb, 0x36, 0x96, 0x25, 0xbd, 0xb7,
    0x3e, 0x5b, 0x1a, 0xd8, 0xb3, 0x59, 0x32, 0xd8, 0x5b, 0xb1,
    0x1a, 0xec, 0x74, 0xbc, 0x84, 0xdc, 0x5a, 0x59, 0xa5, 0x99,
    0x08, 0xda, 0xad, 0x28, 0xfa, 0x64, 0x44, 0x4e, 0x52, 0x12,
    0x1f, 0x50, 0xb5, 0x92, 0xe6, 0x97, 0x4d, 0x15, 0xf9, 0x27,
    0x8d, 0xd4, 0xe6, 0xb7, 0xae, 0x45, 0x49, 0x6f, 0x6c, 0x10,
    0xdb, 0x09, 0x74, 0xe7, 0x89, 0x64, 0x0e, 0x70, 0x86, 0x8d,
    0x88, 0x98, 0xc6, 0xbd, 0x1e, 0xef, 0x56, 0x83, 0x5d, 0xc9,
    0xd3, 0xa3, 0xf6, 0x11, 0xbf, 0x7e, 0x61, 0x23, 0x26, 0xc7,
    0x13, 0x56, 0x4c, 0x81, 0x8a, 0x02, 0x3f, 0x26, 0x67, 0xc8,
    0x40, 0x14, 0xe1, 0x70, 0x84, 0x25, 0x5d, 0xa1, 0xe0, 0xe7,
    0x43, 0x02, 0x08, 0xb2, 0x77, 0xaa, 0x6e, 0x55, 0xfa, 0x65,
    0x4d, 0x73, 0x3e, 0x3d, 0x29, 0x8b, 0xae, 0x2b, 0x22, 0x00,
    0x37, 0x1e, 0x2e, 0x7a, 0x88, 0xce, 0x34, 0xd1, 0x16, 0xf2,
    0xf3, 0xad, 0x39, 0xb3, 0xb1, 0x66, 0xd6, 0xed, 0xf6, 0xad,
    0x6c, 0x46, 0xd4, 0xdc, 0x2a, 0x4c, 0x0d, 0x1a, 0x99, 0xa7,
    0x89, 0xa0, 0x51, 0x2c, 0xf0, 0xb2, 0x56, 0xe7, 0xbc, 0x3d,
    0xeb, 0x72, 0xa2, 0x2a, 0x4b, 0xca, 0xbc, 0xf7, 0x91, 0x51,
    0x02, 0xc1, 0x39, 0xe3, 0x51, 0x06, 0xe7, 0x6e, 0x9e, 0xff,
    0x8b, 0xc3, 0xc4, 0x73, 0xac, 0xc5, 0xc5, 0x42, 0x9d, 0x86,
    0x51, 0x66, 0x88, 0xbd, 0x30, 0xf2, 0x16, 0x48, 0xa4, 0x58,
    0xdb, 0xfb, 0x52, 0x68, 0x4d, 0x37, 0x40, 0xf4, 0x67, 0xc7,
    0x15, 0xd7, 0x38, 0x0a, 0x7b, 0xba, 0xbb, 0x85, 0x59, 0x5b,
    0xe9, 0x09, 0x82, 0x4f, 0x0f, 0x96, 0x76, 0x3a, 0x87, 0x2e,
    0x53, 0x89, 0x4f, 0x21, 0xc4, 0x21, 0x17, 0x7a, 0x5e, 0x4f,
    0x41, 0x67, 0x97, 0x14, 0x13, 0xaa, 0x46, 0xbb, 0x04, 0x0b,
    0xe9, 0xa4, 0x09, 0x5d, 0x0d, 0x9b, 0x4f, 0x4f, 0x1b, 0x9f,
    0x43, 0x2d, 0x34, 0xac, 0x34, 0x95, 0xd2, 0x65, 0xe8, 0xc7,
    0x44, 0x4e, 0x42, 0xae, 0x88, 0xa8, 0x92, 0xfb, 0x2c, 0xe8,
    0x52, 0x3b, 0x2f, 0xa2, 0x94, 0xbe, 0x63, 0xa6, 0x60, 0xf0,
    0x6c, 0xcc, 0x94, 0x77, 0xff, 0x84, 0xf0, 0xb9, 0x12, 0xb8,
    0xc8, 0x39, 0x75, 0x13, 0x67, 0x8c, 0xae, 0x16, 0xd2, 0xaa,
    0xea, 0xed, 0x1d, 0x85, 0xc0, 0x36, 0xca, 0xa6, 0x10, 0x49,
    0xf7, 0x5e, 0x5e, 0x58, 0xc6, 0x66, 0x11, 0x99, 0xf6, 0xd7,
    0x6d, 0x14, 0xb3, 0xc6, 0xa4, 0xed, 0xc6, 0x23, 0xa8, 0xed,
    0xe3, 0xbe, 0xaa, 0xdb, 0x97, 0xde, 0x6d, 0x62, 0xb7, 0x4d,
    0xcc, 0xc0, 0x08, 0x1c, 0x33, 0x45, 0xf4, 0xf5, 0xcd, 0xc6,
    0x6e, 0x5c, 0x53, 0xd6, 0x4c, 0x86, 0x7b, 0x47, 0x21, 0x70,
    0x6e, 0xb8, 0xed, 0xb8, 0xd4, 0x16, 0x2e, 0x37, 0x04, 0xb2,
    0xae, 0x4c, 0x5c, 0x8c, 0x72, 0x17, 0x7d, 0x46, 0x7f, 0x83,
    0x95, 0x4a, 0x8f, 0x11, 0xc2, 0xb1, 0xc6, 0x46, 0xf3, 0xd3,
    0x1e, 0x01, 0xa7, 0x2b, 0xbb, 0x76, 0x43, 0x99, 0x74, 0x8b,
    0x44, 0x29, 0x80, 0x04, 0x1e, 0x67, 0xe9, 0x81, 0xee, 0xb1,
    0xe8, 0xe8, 0x1f, 0x17, 0xec, 0xd1, 0x25, 0x25, 0x24, 0x6f,
    0x65, 0x4e, 0xc8, 0x60, 0x7d, 0xa9, 0x90, 0xd2, 0xb5, 0xe4,
    0x43, 0xd2, 0x62, 0xa4, 0x50, 0xa9, 0x17, 0x27, 0x18, 0xf0,
    0xce, 0x94, 0x68, 0xbf, 0x2b, 0x78, 0x61, 0xb2, 0xd0, 0xb6,
    0x43, 0xa6, 0xcc, 0x9b, 0x9d, 0xd8, 0xb3, 0x7c, 0x28, 0x2b,
    0xae, 0x39, 0x84, 0xd7, 0xd6, 0x07, 0x80, 0x75, 0xd7, 0xfc,
    0x76, 0x37, 0xb7, 0x6c, 0xf4, 0x7b, 0x3e, 0x33, 0x33, 0x09,
    0x72, 0x25, 0x61, 0xe6, 0x54, 0x12, 0xfd, 0x52, 0x19, 0xe7,
    0x31, 0x15, 0x39, 0xbb, 0x37, 0x94, 0x9b, 0x38, 0x58, 0x15,
    0x15, 0x48, 0x44, 0xc9, 0x8f, 0x7f, 0xe5, 0x8b, 0xe7, 0x12,
    0xab, 0x16, 0x32, 0x63, 0x98, 0x3c, 0x6b, 0xb7, 0x4a, 0x43,
    0xb3, 0x40, 0x94, 0x0b, 0xde, 0xdb, 0x0d, 0xf8, 0x3f, 0x23,
    0x0f, 0x84, 0x6c, 0x02, 0x32, 0x98, 0x52, 0xb7, 0x5c, 0x87,
    0x73, 0xed, 0x32, 0xca, 0xd6, 0xb0, 0x1e, 0x1a, 0x52, 0xdc,
    0x1f, 0xf4, 0xc5, 0x35, 0xe0, 0xdc, 0x44, 0x72, 0x9a, 0xf5,
    0x84, 0x6d, 0xd3, 0xa5, 0xe9, 0xb1, 0xfa, 0x49, 0x2f, 0x53,
    0x26, 0xa4, 0x20, 0xa7, 0x65, 0x2e, 0xa4, 0xd1, 0x6f, 0x33,
    0xc1, 0x9d, 0x8a, 0x9c, 0xc8, 0xf4, 0x23, 0x31, 0x83, 0xdd,
    0x63, 0x9c, 0xd2, 0x6f, 0xae, 0x1e, 0x1b, 0xda, 0x16, 0x4b,
    0xaf, 0x10, 0xf0, 0xc9, 0xea, 0xf6, 0x24, 0x14, 0xf9, 0x06,
    0x25, 0x60, 0xec, 0x44, 0xcb, 0xea, 0xf1, 0xa0, 0x30, 0x7a,
    0xbf, 0x06, 0x88, 0xde, 0xd2, 0x0e, 0x91, 0xae, 0x58, 0xaf,
    0xf7, 0x7e, 0x58, 0xd9, 0xc8, 0x56, 0x48, 0x3a, 0x7f, 0x9d,
    0x60, 0x5e, 0xf1, 0xc3, 0xbc, 0x14, 0xba, 0x7b, 0xed, 0x4a,
    0xfa, 0x42, 0x63, 0x3f, 0x31, 0x88, 0x0b, 0x8d, 0x8d, 0x10,
    0xfc, 0x70, 0x33, 0xc5, 0x79, 0x11, 0xbd, 0xa3, 0x8e, 0xd2,
    0x03, 0x2e, 0xd3, 0x73, 0x2b, 0xdf, 0x91, 0x45, 0x13, 0xa4,
    0xbd, 0x8a, 0x97, 0x90, 0x7a, 0x2e, 0x49, 0x2f, 0x32, 0x2e,
    0x34, 0x8a, 0x2b, 0xdc, 0x69, 0xf5, 0x09, 0x09, 0xff, 0x6a,
    0x03, 0x25, 0x3c, 0x52, 0x30, 0x41, 0xe4, 0x9a, 0x76, 0x66,
    0xc7, 0x0f, 0x1b, 0x91, 0xd6, 0xe1, 0x39, 0xf0, 0x73, 0x08,
    0x1d, 0xf3, 0x43, 0xd0, 0x7d, 0x61, 0xf3, 0xd2, 0xf6, 0x2b,
    0xb6, 0x69, 0x07, 0xb1, 0xc3, 0x4c, 0x99, 0xcc, 0x63, 0x3a,
    0xd5, 0x49, 0x43, 0x30, 0xae, 0x5a, 0xbf, 0x94, 0x06, 0x2f,
    0x65, 0x37, 0xb3, 0x88, 0xe8, 0x33, 0x80, 0x68, 0xd6, 0xa9,
    0x0a, 0xce, 0xae, 0xaf, 0xea, 0x3c, 0x16, 0x21, 0xfe, 0x1b,
    0xd3, 0x34, 0x14, 0xdf, 0x77, 0x68, 0x57, 0x5f, 0x52, 0xad,
    0x19, 0x40, 0xbc, 0xac, 0xa1, 0x14, 0xf4, 0xdd, 0x69, 0xcc,
    0x21, 0x4e, 0xe1, 0xad, 0xb6, 0x9f, 0x74, 0x02, 0x56, 0x9d,
    0x98, 0x34, 0x3f, 0x91, 0xd1, 0x8b, 0x25, 0xbb, 0x3c, 0xd1,
    0x7c, 0xb1, 0x59, 0xcb, 0x30, 0xc5, 0x0a, 0x68, 0x13, 0x69,
    0x0c, 0x15, 0x75, 0x6b, 0xa9, 0xb4, 0xf1, 0xba, 0xaf, 0x86,
    0xba, 0x86, 0xac, 0x43, 0x5a, 0x71, 0x1b, 0x98, 0x4b, 0x55,
    0xeb, 0xbf, 0x58, 0xfe, 0xb5, 0x39, 0x8f, 0xd2, 0x47, 0xcd,
    0x46, 0x55, 0xc0, 0x15, 0x16, 0x99, 0x96, 0x2d, 0x73, 0xe2,
    0x4c, 0x9a, 0xe2, 0x84, 0xce, 0x3c, 0xd2, 0x62, 0xc7, 0x01,
    0xab, 0x05, 0xd3, 0x15, 0x17, 0x0d, 0xed, 0x7d, 0x6e, 0xb0,
    0xf3, 0x37, 0x74, 0x18, 0x04, 0xad, 0x94, 0x33, 0xd6, 0xbd,
    0x70, 0x1d, 0x86, 0x67, 0x01, 0x42, 0x1e, 0x52, 0x28, 0x79,
    0x94, 0x26, 0x94, 0x09, 0xe3, 0xea, 0x86, 0xd4, 0x06, 0x4e,
    0xcb, 0x49, 0x1b, 0x66, 0xec, 0x20, 0x31, 0x08, 0x60, 0x58,
    0x8f, 0xad, 0x50, 0xb9, 0x5c, 0xd4, 0x77, 0xca, 0x46, 0xb2,
    0x1f, 0x71, 0x34, 0x12, 0xd9, 0x2a, 0xe0, 0xe7, 0x8f, 0x6f,
    0x1f, 0x92, 0xd5, 0x4e, 0x2d, 0xab, 0x13, 0x22, 0x07, 0x86,
    0x74, 0x01, 0xae, 0x8a, 0xb8, 0x2f, 0xe5, 0x67, 0x21, 0xa9,
    0x1e, 0x70, 0x3f, 0x83, 0xe4, 0xe9, 0x93, 0x5d, 0xd2, 0xee,
    0x04, 0x01, 0x62, 0xab, 0xda, 0x65, 0x44, 0x16, 0xbb, 0xfd,
    0x3e, 0xfd, 0x94, 0xfc, 0x69, 0xf3, 0x92, 0xb7, 0xbd, 0x4a,
    0x41, 0x1d, 0x18, 0x6a, 0x6e, 0x36, 0x07, 0x87, 0xc2, 0xdc,
    0x0e, 0x28, 0xea, 0xa4, 0x10, 0x7a, 0x3e, 0xd0, 0x89, 0x4e,
    0x51, 0x3e, 0x40, 0xd1, 0x7c, 0x31, 0xae, 0x09, 0xa3, 0xa0,
    0x2a, 0x8a, 0xde, 0x02, 0x98, 0x50, 0x95, 0x81, 0xa7, 0x8f,
    0x94, 0xe6, 0x9f, 0x45, 0xfa, 0x41, 0xc1, 0x97, 0xf0, 0x67,
    0x9b, 0xbd, 0x9a, 0x32, 0xdd, 0x6e, 0x27, 0xc7, 0xde, 0xd2,
    0x75, 0xea, 0x4f, 0xad, 0x5f, 0x01, 0xaf, 0xc0, 0x2f, 0xb1,
    0xcb, 0x5b, 0x79, 0xd5, 0x5f, 0x38, 0x21, 0xf9, 0x92, 0x11,
    0xae, 0x99, 0xc6, 0x78, 0xd6, 0x44, 0x15, 0xc5, 0x3c, 0xf0,
    0xe7, 0x6c, 0x2e, 0x42, 0xc1, 0xdf, 0x7a, 0x94, 0x58, 0xe9,
    0x02, 0x5d, 0x4b, 0x85, 0xc6, 0x2b, 0x69, 0xd4, 0x34, 0x79,
    0x36, 0xad, 0xfc, 0xa4, 0x92, 0xcd, 0xcd, 0x00, 0xb2, 0xc7,
    0x94, 0x89, 0x3c, 0xc9, 0x08, 0xa5, 0x8d, 0x47, 0x3e, 0xd0,
    0x23, 0xd2, 0xbc, 0x94, 0x75, 0x66, 0xbb, 0x9e, 0xa7, 0x73,
    0xd7, 0x90, 0xde, 0xd7, 0xf9, 0x60, 0x91, 0x45, 0x70, 0x49,
    0x59, 0x21, 0xa8, 0x33, 0xa3, 0xc4, 0xd3, 0xb4, 0x6b, 0x76,
    0x63, 0x3f, 0xd1, 0x76, 0x13, 0x01, 0xcb, 0x1c, 0xee, 0x6e,
    0x24, 0x8c, 0x89, 0x35, 0x90, 0x80, 0x92, 0x74, 0xa5, 0x1a,
    0xea, 0x05, 0x25, 0xdf, 0x86, 0x38, 0x71, 0x5d, 0xc6, 0x98,
    0x73, 0x8b, 0xe9, 0xdc, 0x47, 0x1d, 0xe9, 0x21, 0x82, 0x28,
    0x72, 0x9f, 0xec, 0xb1, 0x8c, 0xdd, 0x5d, 0x4f, 0x17, 0x6a,
    0xe2, 0xfe, 0x3f, 0x1e, 0x20, 0x6f, 0xa5, 0x30, 0x68, 0xca,
    0xfb, 0xbb, 0x70, 0x50, 0x5c, 0x03, 0xe3, 0x9f, 0x42, 0xe4,
    0xc0, 0x5f, 0x41, 0xdc, 0x69, 0x24, 0xe5, 0xc8, 0x74, 0xab,
    0x14, 0x1e, 0x81, 0x88, 0xba, 0xbd, 0x47, 0x91, 0x84, 0x70,
    0xe8, 0x76, 0x33, 0xbb, 0x20, 0x01, 0x1a, 0x62, 0x65, 0xca,
    0x88, 0x2d, 0x12, 0x74, 0x92, 0x1d, 0x3c, 0x1b, 0xa2, 0x85,
    0x2a, 0xe7, 0xb8, 0x67, 0x08, 0x10, 0x6e, 0xfa, 0x8b, 0x05,
    0x68, 0x60, 0x7b, 0x87, 0x5f, 0xf3, 0xce, 0xa0, 0xd6, 0x6c,
    0x76, 0x6f, 0x17, 0x73, 0x16, 0x3b, 0x7e, 0xb5, 0x9f, 0x73,
    0xb6, 0xa8, 0x9c, 0xf5, 0xb8, 0x1b, 0x0f, 0xb4, 0xa4, 0xc0,
    0x0a, 0xef, 0xd0, 0xf7, 0xf6, 0x33, 0xe3, 0xac, 0x9b, 0xaf,
    0x27, 0x28, 0xd6, 0x2c, 0x5f, 0xa3, 0xc1, 0x79, 0xc5, 0xe4,
    0x26, 0xa5, 0x2f, 0xca, 0x1f, 0x68, 0x9a, 0x34, 0xf8, 0x90,
    0x72, 0x5d, 0x51, 0x0c, 0x3a, 0xf9, 0x5b, 0x47, 0x3e, 0xec,
    0x53, 0xb8, 0xa8, 0x10, 0x96, 0x5a, 0x63, 0x69, 0x26, 0xe4,
    0xae, 0x5b, 0x99, 0x21, 0x04, 0x9e, 0x54, 0x85, 0x7a, 0x96,
    0xc8, 0x35, 0x06, 0xcd, 0x6a, 0xfa, 0x79, 0x2d, 0x39, 0xeb,
    0xde, 0xb3, 0x14, 0x26, 0xc3, 0x2e, 0xca, 0x4a, 0xbe, 0xb6,
    0x6f, 0x9b, 0x77, 0xf5, 0x11, 0xd8, 0x20, 0xff, 0x04, 0x87,
    0x1c, 0xeb, 0x8b, 0xc2, 0x52, 0x4f, 0xc9, 0xef, 0xe1, 0x9e,
    0xb8, 0xa8, 0x15, 0xee, 0x89, 0x0b, 0xe2, 0xe5, 0xf7, 0xc3,
    0xfa, 0x48, 0x33, 0xb7, 0xa7, 0x41, 0xdf, 0x3b, 0xdc, 0x56,
    0x8f, 0xbf, 0x43, 0x03, 0x06, 0xae, 0x66, 0x85, 0xa7, 0x00,
    0x16, 0x2d, 0xf0, 0x1a, 0xc4, 0x76, 0xe0, 0x69, 0xdb, 0x8e,
    0x81, 0x2e, 0x2b, 0xd9, 0xaa, 0x22, 0x17, 0xf2, 0x0e, 0xe9,
    0x79, 0xce, 0x16, 0xb0, 0xbf, 0x1d, 0x48, 0xd3, 0x26, 0x62,
    0x49, 0x5c, 0xd9, 0x6b, 0x3a, 0x04, 0xb9, 0x70, 0xf4, 0x0a,
    0x6d, 0xdc, 0xac, 0x49, 0x35, 0xdb, 0xb6, 0xe9, 0xb8, 0x15,
    0x29, 0xea, 0x6d, 0xf2, 0x93, 0x43, 0xcd, 0x4d, 0x17, 0x6c,
    0xf6, 0x3f, 0x4c, 0x01, 0x66, 0x09, 0x9b, 0xf8, 0x47, 0x0e,
    0xfa, 0x9c, 0x4b, 0x90, 0xb0, 0x66, 0xce, 0xd5, 0x34, 0x9b,
    0x36, 0xb1, 0xbe, 0x71, 0x5c, 0x07, 0xd4, 0xfd, 0x7b, 0x77,
    0xf5, 0x26, 0x8e, 0x8c, 0x0f, 0x34, 0x9f, 0xc1, 0xbc, 0x66,
    0xce, 0x47, 0xc5, 0xfb, 0xc4, 0x3d, 0x12, 0xf4, 0xeb, 0x5f,
    0xde, 0xb2, 0x3f, 0x7b, 0xf0, 0xb2, 0x79, 0x16, 0x07, 0x5a,
    0xc6, 0x26, 0x27, 0x8b, 0x29, 0x67, 0x7d, 0x17, 0x02, 0x58,
    0x43, 0x72, 0x47, 0x69, 0x2d, 0x6e, 0x9b, 0xe3, 0xc9, 0x9e,
    0xae, 0x4d, 0xbb, 0x87, 0x07, 0x61, 0x4a, 0x75, 0xac, 0x65,
    0xec, 0xd5, 0x25, 0x6a, 0xc9, 0x79, 0x42, 0x7d, 0xbe, 0x74,
    0x17, 0x94, 0x13, 0x02, 0x41, 0x42, 0xdf, 0x0f, 0xe8, 0xab,
    0x94, 0xf2, 0x39, 0xf7, 0xa8, 0x89, 0x0a, 0x79, 0x68, 0x45,
    0xd1, 0xff, 0xe8, 0xce, 0x82, 0xa8, 0x61, 0x91, 0xd8, 0xb0,
    0x5b, 0xd3, 0xd3, 0xbf, 0x7f, 0x79, 0x46, 0xa9, 0x84, 0x82,
    0xc9, 0xd3, 0xc4, 0xba, 0x88, 0xec, 0x73, 0xd0, 0x68, 0x0f,
    0xd2, 0xac, 0x5f, 0x45, 0x2d, 0xda, 0xc2, 0x13, 0x9e, 0x32,
    0x9b, 0xa7, 0xf6, 0xbc, 0x48, 0x93, 0xa8, 0x7e, 0xef, 0x7d,
    0xa7, 0x40, 0x06, 0x4d, 0x08, 0x0e, 0xda, 0x4b, 0x52, 0x1a,
    0x34, 0x7a, 0x3a, 0x22, 0x6c, 0x86, 0x59, 0x2e, 0xcf, 0x3c,
    0x47, 0xc3, 0x8d, 0x07, 0x58, 0x26, 0xbd, 0x7b, 0xda, 0x80,
    0xde, 0x79, 0x0d, 0x56, 0xe6, 0xd2, 0x05, 0xfe, 0xcb, 0x9c,
    0x19, 0x66, 0xc4, 0xb9, 0x24, 0xdd, 0xfe, 0x08, 0x36, 0xb6,
    0x6c, 0xd5, 0x26, 0x3f, 0xb7, 0x20, 0x6a, 0x18, 0xa0, 0x84,
    0x3a, 0x28, 0x8c, 0x07, 0x56, 0x40, 0xcc, 0x8a, 0x43, 0x11,
    0xf6, 0xc0, 0x3c, 0x62, 0xe9, 0xc5, 0x85, 0x98, 0x14, 0x39,
    0xa1, 0x6a, 0xaa, 0x8a, 0x9a, 0x04, 0x40, 0x4b, 0xec, 0x46,
    0x67, 0xdb, 0x42, 0xae, 0x51, 0x96, 0x9b, 0x75, 0xb8, 0xd9,
    0x3f, 0xc5, 0x95, 0xb4, 0xae, 0x5b, 0x23, 0x32, 0x29, 0xe0,
    0x7d, 0x83, 0x57, 0x35, 0x10, 0xbf, 0x89, 0x02, 0x37, 0x27,
    0x87, 0x09, 0x41, 0x78, 0xae, 0xfb, 0x61, 0x05, 0x13, 0x02,
    0x56, 0x8b, 0x4b, 0x6e, 0xa0, 0xa7, 0x83, 0xa6, 0xa8, 0x39,
    0xed, 0xf0, 0x70, 0xb3, 0x73, 0x8c, 0xa7, 0x80, 0x4f, 0x2d,
    0x3d, 0xca, 0x72, 0x30, 0xd7, 0xe7, 0x45, 0xb2, 0x2f, 0xd2,
    0x44, 0xfa, 0x82, 0x40, 0x4e, 0x7a, 0xf4, 0xf7, 0x14, 0xd9,
    0x6c, 0xdd, 0x33, 0x80, 0x0a, 0x44, 0xdd, 0x7b, 0xad, 0x12,
    0x51, 0xfb, 0x12, 0xa8, 0x3d, 0x79, 0xbc, 0x94, 0xf6, 0x6d,
    0xb5, 0x1e, 0xad, 0xe1, 0x6d, 0x05, 0x3f, 0x04, 0xa2, 0xe1,
    0xf1, 0x1a, 0x8f, 0xe3, 0xf4, 0x7f, 0xf9, 0x2f, 0xb3, 0xaf,
    0x28, 0x94, 0x66, 0x53, 0x03, 0x23, 0xf3, 0xf0, 0xb2, 0xce,
    0x29, 0xed, 0x00, 0x99, 0xe6, 0xe4, 0xf1, 0x6a, 0x0d, 0x38,
    0x71, 0x5a, 0xb9, 0x95, 0x23, 0xe2, 0xea, 0xd5, 0xbb, 0xf4,
    0xe3, 0x9c, 0x86, 0x84, 0x2f, 0x4e, 0x37, 0x8c, 0xc8, 0x22,
    0xf8, 0xa0, 0x9d, 0xd7, 0xb5, 0x5c, 0x8f, 0xa9, 0x4a, 0xb0,
    0xae, 0xb3, 0xc1, 0x89, 0x0f, 0x90, 0x65, 0x5d, 0x44, 0x77,
    0xf9, 0x8e, 0x52, 0x92, 0x19, 0x04, 0xcc, 0x39, 0xc2, 0x76,
    0x1b, 0xb4, 0xe2, 0x22, 0xf9, 0x67, 0x39, 0xca, 0x32, 0x1f,
    0x32, 0xb0, 0x8b, 0x08, 0x6d, 0xd7, 0xc8, 0x5e, 0x2d, 0xc8,
    0xe1, 0xef, 0x87, 0x56, 0x47, 0x38, 0x00, 0xf9, 0xae, 0x65,
    0xc7, 0x84, 0x5f, 0xf0, 0x65, 0x19, 0x5b, 0xf0, 0xd5, 0x41,
    0xaf, 0x77, 0xef, 0xba, 0x8f, 0x68, 0xbb, 0x91, 0x80, 0x0d,
    0xb2, 0xa7, 0xc8, 0x55, 0x0d, 0x9c, 0x38, 0xac, 0xac, 0x4a,
    0x25, 0xd0, 0xc3, 0xf9, 0xfa, 0x62, 0x7a, 0x92, 0x0b, 0x30,
    0x90, 0x27, 0x52, 0x51, 0x75, 0xd1, 0x6a, 0xaf, 0x86, 0xb6,
    0x24, 0x77, 0x5c, 0x6d, 0xf6, 0x9a, 0x59, 0xe4, 0x51, 0x61,
    0xce, 0xc6, 0x32, 0x72, 0x69, 0x22, 0x6f, 0xa3, 0x9c, 0x0c,
    0x83, 0x94, 0x9d, 0xf7, 0x9a, 0x01, 0xc2, 0x42, 0xa7, 0xc2,
    0xac, 0xc2, 0xb9, 0x58, 0x44, 0x00, 0x5b, 0x50, 0x6e, 0xea,
    0x32, 0x54, 0x3f, 0xdc, 0x1b, 0x57, 0x1b, 0xde, 0x3e, 0x20,
    0x4f, 0x4d, 0x38, 0x0c, 0xca, 0x6d, 0xca, 0x9f, 0x3c, 0x0e,
    0x73, 0x24, 0xe1, 0x8a, 0x30, 0x2e, 0xc6, 0x2a, 0xe7, 0xbd,
    0x21, 0x37, 0x3f, 0x68, 0x6f, 0x7f, 0x30, 0x24, 0x19, 0x6a,
    0xee, 0x2c, 0x6f, 0x9c, 0x77, 0x06, 0xce, 0x40, 0x8a, 0x12,
    0x2b, 0x94, 0x00, 0x83, 0x27, 0x93, 0x75, 0x1f, 0x6c, 0xdb,
    0xc6, 0xbc, 0x0e, 0x2c, 0x35, 0x3d, 0xdf, 0x7f, 0xf8, 0x1f,
    0x39, 0xe0, 0xe3, 0x43, 0x0b, 0xe2, 0xfe, 0xa3, 0xfb, 0x95,
    0x13, 0x0b, 0x7a, 0x0f, 0x29, 0x8f, 0xa3, 0xc0, 0x58, 0x81,
    0x72, 0x04, 0x9e, 0x4d, 0xef, 0xff, 0x9d, 0xc6, 0xf6, 0xe1,
    0x51, 0x53, 0x30, 0xe4, 0x1b, 0x29, 0xec, 0x18, 0xf1, 0xbe,
    0x0c, 0x50, 0xbe, 0x5a, 0xe6, 0x5f, 0xd2, 0x7a, 0x2c, 0x98,
    0x8b, 0x49, 0x84, 0x85, 0xeb, 0xb8, 0x0e, 0x71, 0x5c, 0x80,
    0xdc, 0xd4, 0x7c, 0x63, 0x44, 0xf4, 0x95, 0x84, 0x83, 0x95,
    0xc4, 0xb4, 0x46, 0xd6, 0x38, 0x91, 0x23, 0xc6, 0x60, 0xb9,
    0x68, 0x1f, 0x36, 0x5d, 0x93, 0x18, 0x11, 0x24, 0x3e, 0xb7,
    0xe6, 0xb4, 0x28, 0xf6, 0x87, 0x31, 0x35, 0x70, 0xb3, 0x27,
    0x64, 0x63, 0x8a, 0xb6, 0xa8, 0x2f, 0x09, 0x92, 0x04, 0x55,
    0x56, 0x7b, 0xf1, 0xe2, 0x87, 0x68, 0xf6, 0xdd, 0x35, 0x9d,
    0xc4, 0x75, 0x77, 0x10, 0x8f, 0x2e, 0x3d, 0x1c, 0xeb, 0x5d,
    0x93, 0xc9, 0xd3, 0x35, 0xea, 0x17, 0xa9, 0xd7, 0xfc, 0xcb,
    0x39, 0x01, 0x31, 0xde, 0xb2, 0x0e, 0x16, 0xaf, 0x9d, 0x21,
    0xc4, 0x02, 0xb6, 0x1c, 0x2a, 0x7c, 0x9d, 0xb2, 0x43, 0x06,
    0x27, 0xbe, 0x75, 0x71, 0x98, 0xa3, 0x37, 0xcd, 0x28, 0x58,
    0x6d, 0xb3, 0xaa, 0xb8, 0xd0, 0xf9, 0xd9, 0x40, 0x3f, 0x11,
    0xef, 0x8c, 0xe7, 0xb7, 0x9d, 0x79, 0x5b, 0xf6, 0x0f, 0xca,
    0xef, 0xd8, 0x0c, 0x69, 0x88, 0xee, 0x47, 0x59, 0x02, 0x4c,
    0xf4, 0x9d, 0x87, 0x76, 0x10, 0x1c, 0x8e, 0x36, 0x16, 0x6f,
    0x5e, 0x4b, 0x7a, 0xd2, 0x67, 0xc6, 0xe2, 0x32, 0xd3, 0x80,
    0x12, 0x3b, 0x0c, 0xc7, 0x42, 0x6b, 0x80, 0x8f, 0xd3, 0x50,
    0xaa, 0xcb, 0x08, 0x2e, 0x5e, 0x9c, 0x17, 0x82, 0x25, 0x68,
    0xb1, 0xf5, 0x9e, 0xbe, 0x00, 0xc8, 0xec, 0x25, 0x5c, 0xa2,
    0x28, 0xd1, 0xe3, 0x5b, 0xb5, 0x14, 0xed, 0x2d, 0xc5, 0xb1,
    0x88, 0xfe, 0xbb, 0x25, 0x35, 0x4c, 0xc5, 0xa2, 0xd3, 0xcd,
    0x7d, 0xb4, 0x0c, 0x41, 0xf4, 0x34, 0x29, 0x53, 0x17, 0x67,
    0x0a, 0xb1, 0x5d, 0x53, 0x8f, 0x30, 0x15, 0xbd, 0x66, 0xc2,
    0xd7, 0x51, 0x15, 0xb5, 0xe2, 0x17, 0x0d, 0x1f, 0xc9, 0x30,
    0xb3, 0x24, 0xc8, 0xa0, 0x7d, 0x86, 0xab, 0x4a, 0xfb, 0xc5,
    0xa9, 0x71, 0x6c, 0x16, 0x64, 0xaa, 0x0f, 0x3a, 0xa7, 0xce,
    0x15, 0x26, 0xf6, 0x55, 0xd5, 0x69, 0x1b, 0x2e, 0xb1, 0x25,
    0xd6, 0x5e, 0xc3, 0x37, 0xbc, 0x81, 0x09, 0x9b, 0x39, 0xb2,
    0x33, 0x33, 0x2f, 0x5e, 0x39, 0x9d, 0x66, 0xc9, 0x53, 0xb2,
    0x8b, 0x9a, 0xf3, 0xd3, 0x45, 0x47, 0x2d, 0x03, 0xe4, 0x7b,
    0x57, 0xed, 0x1d, 0x43, 0x11, 0xf3, 0x86, 0xb7, 0xb8, 0xba,
    0x66, 0xe1, 0xe2, 0x26, 0xcd, 0xf8, 0x9a, 0xa7, 0x03, 0x39,
    0x03, 0x5b, 0xc0, 0x7a, 0x9e, 0xca, 0xd9, 0xf0, 0x1f, 0x61,
    0xb6, 0x46, 0xd2, 0xfd, 0xb3, 0x8a, 0x3b, 0xfc, 0x14, 0xdc,
    0x9b, 0xf7, 0x0a, 0x3c, 0xdf, 0x27, 0xaa, 0x75, 0x7c, 0xbf,
    0x30, 0x27, 0x6d, 0xdf, 0xba, 0x70, 0x40, 0x3b, 0x6a, 0xb3,
    0x31, 0x14, 0x6a, 0x69, 0x0d, 0x62, 0x85, 0x39, 0xc6, 0x29,
    0xba, 0x11, 0x82, 0xcc, 0x50, 0x50, 0x9b, 0x69, 0x69, 0xa5,
    0xc6, 0xb5, 0xce, 0xac, 0xc3, 0xef, 0x2e, 0x01, 0x3d, 0x3b,
    0x40, 0xa8, 0x27, 0x40, 0x81, 0xb0, 0x74, 0xf9, 0xb5, 0xee,
    0x2e, 0x16, 0x9c, 0xda, 0xc4, 0x36, 0x23, 0x4c, 0x2b, 0xb7,
    0xe6, 0x99, 0xb1, 0x7f, 0xac, 0xe0, 0x5c, 0xbe, 0xb7, 0x38,
    0x9d, 0xf5, 0xcd, 0x6f, 0x14, 0x25, 0x80, 0x8f, 0x9b, 0x26,
    0x03, 0x59, 0x80, 0x56, 0x31, 0xa0, 0xd5, 0x25, 0xdb, 0x1a,
    0x68, 0x24, 0x9d, 0xdc, 0xc7, 0x62, 0x0b, 0x25, 0x9b, 0x3e,
    0x10, 0x77, 0xe8, 0x4e, 0xdc, 0xba, 0x26, 0x61, 0xb8, 0x27,
    0xc1, 0x5b, 0x08, 0x06, 0xb4, 0x01, 0x5e, 0x0b, 0xbd, 0xf5,
    0x83, 0xd9, 0xa3, 0xb4, 0xbf, 0xf1, 0xf0, 0x14, 0x64, 0x98,
    0x93, 0xfc, 0x67, 0x29, 0x61, 0x9e, 0xff, 0x76, 0x3c, 0x76,
    0xa6, 0x9d, 0xe4, 0xa6, 0x28, 0x69, 0x32, 0x7a, 0x4f, 0xb8,
    0x92, 0xf5, 0x05, 0x0f, 0x41, 0x20, 0x73, 0xea, 0x4d, 0x62,
    0xa3, 0xb1, 0x44, 0xf9, 0xd8, 0xb4, 0x51, 0x5a, 0x43, 0x86,
    0x15, 0xd8, 0x8e, 0xa3, 0x63, 0x6b, 0x17, 0x9c, 0xb0, 0x98,
    0x3d, 0xa5, 0x9b, 0x76, 0x9b, 0x87, 0x40, 0x14, 0x45, 0xfa,
    0xd8, 0xd4, 0x7b, 0x68, 0x01, 0x75, 0x03, 0x7d, 0xb0, 0xbd,
    0x40, 0x15, 0xa3, 0xfd, 0xa1, 0x17, 0x84, 0x68, 0x51, 0x20,
    0x66, 0x96, 0x78, 0x34, 0xb9, 0x90, 0x4d, 0x7a, 0x3e, 0x24,
    0x8e, 0xd7, 0x83, 0x6f, 0x19, 0x53, 0xae, 0xb6, 0xd3, 0xab,
    0x4e, 0x38, 0x6f, 0xb7, 0x54, 0x5f, 0xb7, 0xa6, 0xc5, 0x27,
    0x5c, 0x29, 0xed, 0xd5, 0x4b, 0xa3, 0x0b, 0x9a, 0x80, 0xbc,
    0x94, 0xa8, 0x36, 0xde, 0xf2, 0x38, 0xd8, 0x84, 0x1f, 0x09,
    0x73, 0xaa, 0xcf, 0x20, 0xaf, 0xf9, 0x6f, 0xe5, 0x34, 0x9f,
    0x95, 0x0b, 0x21, 0x50, 0x4e, 0xdf, 0xe9, 0x82, 0x10, 0x16,
    0xe6, 0x6d, 0xa5, 0x3b, 0x03, 0x10, 0xdf, 0xdf, 0x7a, 0xc9,
    0x84, 0x59, 0x5e, 0xca, 0x29, 0x8b, 0xb6, 0x25, 0x6b, 0xf2,
    0x97, 0x12, 0xc2, 0xb8, 0x9a, 0x08, 0xb6, 0x27, 0x8a, 0xfa,
    0x83, 0xa5, 0x4a, 0x02, 0x7c, 0x6d, 0xe1, 0x34, 0x1d, 0xfc,
    0x41, 0x72, 0xc1, 0x7a, 0x06, 0x6c, 0xec, 0xdc, 0x69, 0xd3,
    0x9d, 0x01, 0x9c, 0xc4, 0x8f, 0x3e, 0x08, 0x6e, 0x41, 0x22,
    0x93, 0x09, 0x22, 0x68, 0xd9, 0xc3, 0x7b, 0x1c, 0x24, 0x1e,
    0x5c, 0x48, 0x95, 0x96, 0xce, 0xf3, 0x87, 0xd0, 0x0e, 0xd1,
    0xfe, 0x18, 0xe3, 0x1d, 0x13, 0x1b, 0x3b, 0x87, 0xcf, 0xd5,
    0xf4, 0x05, 0x28, 0x3d, 0x4a, 0x51, 0x56, 0xbb, 0x0b, 0x19,
    0x1d, 0x29, 0x38, 0x5f, 0x88, 0xa0, 0xf6, 0x05, 0x29, 0x37,
    0x44, 0x4a, 0x83, 0xd7, 0xd8, 0xe5, 0xef, 0xa1, 0xfb, 0x16,
    0x2c, 0x45, 0x48, 0x53, 0x6e, 0xce, 0xd1, 0xe0, 0x27, 0x6b,
    0xb3, 0xea, 0xf5, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07,
    0x0e, 0x17, 0x1d, 0x21, 0x23, 0x2c, 0x31
};
static const int sizeof_bench_mldsa_87_sig =
    sizeof(bench_mldsa_87_sig);
#endif

#endif /* !WOLFSSL_MLDSA_NO_VERIFY */


void bench_mldsaKeySign(byte level)
{
    int    ret = 0;
    double start;
    int    i, count;
#if !defined(WOLFSSL_MLDSA_NO_SIGN) || !defined(WOLFSSL_MLDSA_NO_VERIFY)
    word32 x = 0;
#endif

#define WC_MLDSA_BENCH_MSG_SIZE 512
#ifdef WOLFSSL_SMALL_STACK
    wc_MlDsaKey *key = NULL;
    #if !defined(WOLFSSL_MLDSA_NO_SIGN) || \
        !defined(WOLFSSL_MLDSA_NO_VERIFY)
    byte   *sig = NULL;
    byte   *msg = NULL;
    #endif
#else
    wc_MlDsaKey key[1];
    #if !defined(WOLFSSL_MLDSA_NO_SIGN) || \
        !defined(WOLFSSL_MLDSA_NO_VERIFY)
    byte   sig[MLDSA_MAX_SIG_SIZE];
    byte   msg[WC_MLDSA_BENCH_MSG_SIZE];
    #endif
#endif

    const char**desc = bench_desc_words[lng_index];
    DECLARE_MULTI_VALUE_STATS_VARS()
    byte params = 0;

    bench_stats_prepare();

#ifdef WOLFSSL_SMALL_STACK
    key = (wc_MlDsaKey *)XMALLOC(sizeof(*key), HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER);
    #if !defined(WOLFSSL_MLDSA_NO_SIGN) || \
        !defined(WOLFSSL_MLDSA_NO_VERIFY)
    sig = (byte *)XMALLOC(MLDSA_MAX_SIG_SIZE, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER);
    msg = (byte *)XMALLOC(WC_MLDSA_BENCH_MSG_SIZE, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER);
    #endif

    if (key == NULL) {
    #if !defined(WOLFSSL_MLDSA_NO_SIGN) || \
        !defined(WOLFSSL_MLDSA_NO_VERIFY)
        XFREE(sig, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        sig = NULL;
        XFREE(msg, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        msg = NULL;
    #endif
        goto out;
    }
    #if !defined(WOLFSSL_MLDSA_NO_SIGN) || \
        !defined(WOLFSSL_MLDSA_NO_VERIFY)
    if ((sig == NULL) || (msg == NULL)) {
        XFREE(key, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        key = NULL;
        XFREE(sig, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        sig = NULL;
        XFREE(msg, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        msg = NULL;
        goto out;
    }
    #endif
#endif /* WOLFSSL_SMALL_STACK */

    if (level == 2) {
        params = 44;
    }
    else if (level == 3) {
        params = 65;
    }
    else if (level == 5) {
        params = 87;
    }

#if !defined(WOLFSSL_MLDSA_NO_SIGN) || !defined(WOLFSSL_MLDSA_NO_VERIFY)
    /* make dummy msg */
    for (i = 0; i < WC_MLDSA_BENCH_MSG_SIZE; i++) {
        msg[i] = (byte)i;
    }
#endif

    ret = wc_MlDsaKey_Init(key, HEAP_HINT, devId);
    if (ret != 0) {
        printf("wc_MlDsaKey_Init failed %d\n", ret);
        goto out;
    }

    ret = wc_MlDsaKey_SetParams(key, level);
    if (ret != 0) {
        printf("wc_MlDsaKey_SetParams() failed %d\n", ret);
    }

#ifndef WOLFSSL_MLDSA_NO_MAKE_KEY
    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < agreeTimes; i++) {
            ret = wc_MlDsaKey_MakeKey(key, GLOBAL_RNG);
            if (ret != 0) {
                printf("wc_MlDsaKey_MakeKey failed %d\n", ret);
                goto out;
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    if (ret == 0) {
        bench_stats_asym_finish("ML-DSA", params, desc[2], 0, count,
                                start, ret);
    #ifdef MULTI_VALUE_STATISTICS
        bench_multi_value_stats(max, min, sum, squareSum, runs);
    #endif
    }

#elif !defined(WOLFSSL_MLDSA_NO_SIGN)
    {
    #ifndef WOLFSSL_MLDSA_NO_ASN1
        word32 idx = 0;
    #endif

        PRIVATE_KEY_UNLOCK();
    #ifndef WOLFSSL_NO_ML_DSA_44
        if (level == 2) {
        #ifndef WOLFSSL_MLDSA_NO_ASN1
            ret = wc_MlDsaKey_PrivateKeyDecode(key, mldsa44_priv_only,
                sizeof_mldsa44_priv_only, &idx);
        #else
            ret = wc_MlDsaKey_ImportPrivRaw(key, bench_mldsa_44_key,
                sizeof_bench_mldsa_44_key);
        #endif
        }
    #endif
    #ifndef WOLFSSL_NO_ML_DSA_65
        if (level == 3) {
        #ifndef WOLFSSL_MLDSA_NO_ASN1
            ret = wc_MlDsaKey_PrivateKeyDecode(key, mldsa65_priv_only,
                sizeof_mldsa65_priv_only, &idx);
        #else
            ret = wc_MlDsaKey_ImportPrivRaw(key, bench_mldsa_65_key,
                sizeof_bench_mldsa_65_key);
        #endif
        }
    #endif
    #ifndef WOLFSSL_NO_ML_DSA_87
        if (level == 5) {
        #ifndef WOLFSSL_MLDSA_NO_ASN1
            ret = wc_MlDsaKey_PrivateKeyDecode(key, mldsa87_priv_only,
                sizeof_mldsa87_priv_only, &idx);
        #else
            ret = wc_MlDsaKey_ImportPrivRaw(key, bench_mldsa_87_key,
                sizeof_bench_mldsa_87_key);
        #endif
        }
    #endif
        PRIVATE_KEY_LOCK();
        if (ret != 0) {
            printf("Failed to load private key\n");
            goto out;
        }
    }

#endif

#ifndef WOLFSSL_MLDSA_NO_SIGN
    if (level == 2) {
        x = WC_MLDSA_44_SIG_SIZE;
    }
    else if (level == 3) {
        x = WC_MLDSA_65_SIG_SIZE;
    }
    else {
        x = WC_MLDSA_87_SIG_SIZE;
    }

    RESET_MULTI_VALUE_STATS_VARS();

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < agreeTimes; i++) {
            if (ret == 0) {
                ret = wc_MlDsaKey_SignCtx(key, NULL, 0, sig, &x,
                    msg, WC_MLDSA_BENCH_MSG_SIZE, GLOBAL_RNG);
                if (ret != 0) {
                    printf("wc_MlDsaKey_SignCtx failed\n");
                }
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    if (ret == 0) {
        bench_stats_asym_finish("ML-DSA", params, desc[4], 0, count, start,
                                ret);
    #ifdef MULTI_VALUE_STATISTICS
        bench_multi_value_stats(max, min, sum, squareSum, runs);
    #endif
    }

#endif

#if !defined(WOLFSSL_MLDSA_NO_VERIFY) && \
    (defined(WOLFSSL_MLDSA_NO_SIGN) || \
     defined(WOLFSSL_MLDSA_NO_MAKE_KEY))
    {
    #ifndef WOLFSSL_MLDSA_NO_ASN1
        word32 idx = 0;
    #endif

    #ifndef WOLFSSL_NO_ML_DSA_44
        if (level == 2) {
        #ifdef WOLFSSL_MLDSA_NO_SIGN
            x = sizeof_bench_mldsa_44_sig;
            XMEMCPY(sig, bench_mldsa_44_sig, x);
        #endif
        #ifndef WOLFSSL_MLDSA_NO_ASN1
            ret = wc_MlDsaKey_PublicKeyDecode(key, mldsa44_pub_spki,
                sizeof_mldsa44_pub_spki, &idx);
        #elif defined(WOLFSSL_MLDSA_NO_SIGN)
            /* The baked signature above was made with
             * certs/mldsa/mldsa44_priv-only.der and verifies only under that
             * key. Take its raw encoding from the SPKI payload;
             * bench_mldsa_44_pubkey is an unrelated key pair. */
            ret = wc_MlDsaKey_ImportPubRaw(key,
                mldsa44_pub_spki + sizeof_mldsa44_pub_spki -
                    WC_MLDSA_44_PUB_KEY_SIZE,
                WC_MLDSA_44_PUB_KEY_SIZE);
        #else
            ret = wc_MlDsaKey_ImportPubRaw(key, bench_mldsa_44_pubkey,
                sizeof_bench_mldsa_44_pubkey);
        #endif
        }
    #endif
    #ifndef WOLFSSL_NO_ML_DSA_65
        if (level == 3) {
        #ifdef WOLFSSL_MLDSA_NO_SIGN
            x = sizeof_bench_mldsa_65_sig;
            XMEMCPY(sig, bench_mldsa_65_sig, x);
        #endif
        #ifndef WOLFSSL_MLDSA_NO_ASN1
            ret = wc_MlDsaKey_PublicKeyDecode(key, mldsa65_pub_spki,
                sizeof_mldsa65_pub_spki, &idx);
        #elif defined(WOLFSSL_MLDSA_NO_SIGN)
            /* The baked signature above was made with
             * certs/mldsa/mldsa65_priv-only.der and verifies only under that
             * key. Take its raw encoding from the SPKI payload;
             * bench_mldsa_65_pubkey is an unrelated key pair. */
            ret = wc_MlDsaKey_ImportPubRaw(key,
                mldsa65_pub_spki + sizeof_mldsa65_pub_spki -
                    WC_MLDSA_65_PUB_KEY_SIZE,
                WC_MLDSA_65_PUB_KEY_SIZE);
        #else
            ret = wc_MlDsaKey_ImportPubRaw(key, bench_mldsa_65_pubkey,
                sizeof_bench_mldsa_65_pubkey);
        #endif
        }
    #endif
    #ifndef WOLFSSL_NO_ML_DSA_87
        if (level == 5) {
        #ifdef WOLFSSL_MLDSA_NO_SIGN
            x = sizeof_bench_mldsa_87_sig;
            XMEMCPY(sig, bench_mldsa_87_sig, x);
        #endif
        #ifndef WOLFSSL_MLDSA_NO_ASN1
            ret = wc_MlDsaKey_PublicKeyDecode(key, mldsa87_pub_spki,
                sizeof_mldsa87_pub_spki, &idx);
        #elif defined(WOLFSSL_MLDSA_NO_SIGN)
            /* The baked signature above was made with
             * certs/mldsa/mldsa87_priv-only.der and verifies only under that
             * key. Take its raw encoding from the SPKI payload;
             * bench_mldsa_87_pubkey is an unrelated key pair. */
            ret = wc_MlDsaKey_ImportPubRaw(key,
                mldsa87_pub_spki + sizeof_mldsa87_pub_spki -
                    WC_MLDSA_87_PUB_KEY_SIZE,
                WC_MLDSA_87_PUB_KEY_SIZE);
        #else
            ret = wc_MlDsaKey_ImportPubRaw(key, bench_mldsa_87_pubkey,
                sizeof_bench_mldsa_87_pubkey);
        #endif
        }
    #endif
        if (ret != 0) {
            printf("Failed to load public key\n");
            goto out;
        }
    }

#endif

#ifndef WOLFSSL_MLDSA_NO_VERIFY
    RESET_MULTI_VALUE_STATS_VARS();

    bench_stats_start(&count, &start);
    do {
        for (i = 0; i < agreeTimes; i++) {
            if (ret == 0) {
                int verify = 0;
                ret = wc_MlDsaKey_VerifyCtx(key, sig, x, NULL, 0, msg,
                    WC_MLDSA_BENCH_MSG_SIZE, &verify);

                if (ret != 0 || verify != 1) {
                    printf("wc_MlDsaKey_VerifyCtx failed %d, verify %d\n",
                           ret, verify);
                    ret = -1;
                }
            }
            RECORD_MULTI_VALUE_STATS();
        }
        count += i;
    } while (bench_stats_check(start)
#ifdef MULTI_VALUE_STATISTICS
       || runs < minimum_runs
#endif
       );

    if (ret == 0) {
        bench_stats_asym_finish("ML-DSA", params, desc[5], 0, count, start,
                                ret);
    #ifdef MULTI_VALUE_STATISTICS
        bench_multi_value_stats(max, min, sum, squareSum, runs);
    #endif
    }
#endif

out:

#ifdef WOLFSSL_SMALL_STACK
    if (key)
#endif
    {
        wc_MlDsaKey_Free(key);
    }

#ifdef WOLFSSL_SMALL_STACK
    XFREE(key, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    #if !defined(WOLFSSL_MLDSA_NO_SIGN) || !defined(WOLFSSL_MLDSA_NO_VERIFY)
    XFREE(sig, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(msg, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    #endif
#endif
}
#endif /* WOLFSSL_HAVE_MLDSA && !WC_NO_RNG */


#if defined(_WIN32) && !defined(INTIME_RTOS)

    #define WIN32_LEAN_AND_MEAN
    #define _WINSOCKAPI_ /* block inclusion of winsock.h header file */
    #include <windows.h>
    #undef _WINSOCKAPI_ /* undefine it for MINGW winsock2.h header file */

    double current_time(int reset)
    {
        static int init = 0;
        static LARGE_INTEGER freq;

        LARGE_INTEGER count;

        (void)reset;

        if (!init) {
            QueryPerformanceFrequency(&freq);
            init = 1;
        }

        QueryPerformanceCounter(&count);

#ifdef BENCH_MICROSECOND
        return ((double)count.QuadPart * 1000000) / freq.QuadPart;
#else
        return (double)count.QuadPart / freq.QuadPart;
#endif
    }

#elif defined MICROCHIP_PIC32
    #if defined(WOLFSSL_MICROCHIP_PIC32MZ)
        #define CLOCK 80000000.0
    #else
        #define CLOCK 40000000.0
    #endif
    extern void WriteCoreTimer(word32 t);
    extern word32 ReadCoreTimer(void);
    double current_time(int reset)
    {
        unsigned int ns;

        if (reset) {
            WriteCoreTimer(0);
        }

        /* get timer in ns */
        ns = ReadCoreTimer();

        /* return seconds as a double */
        return ( ns / CLOCK * 2.0);
    }

#elif defined(WOLFSSL_IAR_ARM_TIME) || defined (WOLFSSL_MDK_ARM) || \
      defined(WOLFSSL_USER_CURRTIME) || defined(WOLFSSL_CURRTIME_REMAP)
    /* declared above at line 239 */
    /* extern   double current_time(int reset); */

#elif defined(FREERTOS)

    #ifdef PLATFORMIO
        #include <freertos/FreeRTOS.h>
        #include <freertos/task.h>
    #else
        #include "task.h"
    #endif

#if defined(WOLFSSL_ESPIDF)
    /* prototype definition */
    int construct_argv();
    extern char* __argv[22];

    /* current_time(reset)
     *
     * Benchmark passage of time, in fractional seconds.
     *   [reset] is non zero to adjust timer or counter to zero
     *
     * Use care when repeatedly calling calling. See implementation. */
    double current_time(int reset)
    {
        double ret;
    #if ESP_IDF_VERSION_MAJOR >= 4
        TickType_t tickCount; /* typically 32 bit, local FreeRTOS ticks */
    #else
        portTickType tickCount;
    #endif

    #if defined(__XTENSA__)
        (void)reset;

        if (reset) {
            /* TODO: Determine a mechanism for reset that does not interfere
             * with freeRTOS tick. Using this code for Xtensa appears to cause
             * RTOS tick timer to stick. See "last_tickCount unchanged".
            ESP_LOGW(TAG, "Current_time() reset!");
            portTICK_TYPE_ENTER_CRITICAL();
            {
                esp_cpu_set_cycle_count((esp_cpu_cycle_count_t)0);
                _esp_cpu_count_last = xthal_get_ccount();
                _esp_cpu_count_last = esp_cpu_get_cycle_count();
            }
            portTICK_TYPE_EXIT_CRITICAL();
            */
        }
    #else
        /* Only reset the CPU counter for RISC-V */
        if (reset) {
            ESP_LOGV(TAG, "current_time() reset!");
            /* TODO: why does Espressif esp_cpu_get_cycle_count() cause
             * unexpected rollovers in return values for Xtensa but not RISC-V?
             * See also esp_get_cycle_count_ex() */
            #ifdef __XTENSA__
                _esp_cpu_count_last = xthal_get_ccount();
            #else
                #if ESP_IDF_VERSION_MAJOR >= 5
                    esp_cpu_set_cycle_count((esp_cpu_cycle_count_t)0);
                    _esp_cpu_count_last = esp_cpu_get_cycle_count();
                #else
                    cpu_hal_set_cycle_count((uint32_t)0);
                    _esp_cpu_count_last = cpu_hal_get_cycle_count();
                #endif
            #endif
       }
    #endif

    /* tick count == ms, if configTICK_RATE_HZ is set to 1000 */
    tickCount = xTaskGetTickCount(); /* RTOS ticks, not CPU cycles!
      The count of ticks since vTaskStartScheduler was called,
      typiclly in app_startup.c */

    #ifdef DEBUG_WOLFSSL_BENCHMARK_TIMING
        ESP_LOGV(TAG, "tickCount = " TFMT, tickCount);
        if (tickCount == last_tickCount) {
            ESP_LOGW(TAG, "last_tickCount unchanged?" TFMT, tickCount);

        }
        if (tickCount < last_tickCount) {
            ESP_LOGW(TAG, "last_tickCount overflow?");
        }
    #endif

    if (reset) {
        #ifdef DEBUG_WOLFSSL_BENCHMARK_TIMING
            ESP_LOGW(TAG, "Assign last_tickCount = " TFMT, tickCount);
        #endif
        last_tickCount = tickCount;
    }
    else {
        #ifdef DEBUG_WOLFSSL_BENCHMARK_TIMING
            ESP_LOGV(TAG, "No Reset last_tickCount = " TFMT, tickCount);
        #endif
    }

    #if defined(configTICK_RATE_HZ) && defined(CONFIG_FREERTOS_HZ)
        ret = (double)tickCount / configTICK_RATE_HZ;
    #else
        ESP_LOGW(TAG, "Warning: configTICK_RATE_HZ not defined,"
                        "assuming 1000 Hz.");
        ret = (double)(tickCount / 1000.0);
    #endif /* configTICK_RATE_HZ */

        return ret;

    } /* current_time */
#else
    /* current_time(reset)
    *
    * Benchmark passage of time, in fractional seconds.
    *   [reset] is non zero to adjust timer or counter to zero
    *
    * Use care when repeatedly calling calling. See implementation. */
    double current_time(int reset)
    {
        portTickType tickCount = xTaskGetTickCount();
        (void)reset;
        /* if configTICK_RATE_HZ is available use if (default is 1000) */
    #ifdef configTICK_RATE_HZ
        return (double)tickCount / configTICK_RATE_HZ;
    #else
        return (double)tickCount / 1000;
    #endif
    }
#endif


#elif defined (WOLFSSL_TIRTOS)

    extern double current_time(int reset);

#elif defined(FREESCALE_MQX)

    double current_time(int reset)
    {
        TIME_STRUCT tv;
        _time_get(&tv);

        return (double)tv.SECONDS + (double)tv.MILLISECONDS / 1000;
    }

#elif (defined(WOLFSSL_MAX3266X_OLD) || defined(WOLFSSL_MAX3266X)) \
            && defined(MAX3266X_RTC)

    double current_time(int reset)
    {
        (void)reset;
        return wc_MXC_RTC_Time();
    }

#elif defined(FREESCALE_KSDK_BM)

    double current_time(int reset)
    {
        return (double)OSA_TimeGetMsec() / 1000;
    }

#elif defined(WOLFSSL_CMSIS_RTOS) || defined(WOLFSSL_CMSIS_RTOSv2)

    double current_time(int reset)
    {
        (void)reset;
        return (double)osKernelGetTickCount() / 1000.0;
    }

#elif defined(WOLFSSL_EMBOS)

    #include "RTOS.h"

    double current_time(int reset)
    {
        double time_now;
        double current_s = OS_GetTime() / 1000.0;
        double current_us = OS_GetTime_us() / MILLION_VALUE;
        time_now = (double)( current_s + current_us);

        (void) reset;

        return time_now;
    }
#elif defined(WOLFSSL_SGX)
    double current_time(int reset);

#elif defined(WOLFSSL_DEOS)
    double current_time(int reset)
    {
        const uint32_t systemTickTimeInHz
                         = 1000000 / systemTickInMicroseconds();

        const volatile uint32_t *systemTickPtr = systemTickPointer();

        (void)reset;

        return (double) *systemTickPtr/systemTickTimeInHz;
    }

#elif defined(MICRIUM)
    double current_time(int reset)
    {

#if (OS_VERSION < 50000)
        CPU_ERR err;
        (void)reset;
        return (double) CPU_TS_Get32()/CPU_TS_TmrFreqGet(&err);
#else
        RTOS_ERR  err;
        double ret = 0;
        OS_TICK tick = OSTimeGet(&err);
        OS_RATE_HZ rate = OSTimeTickRateHzGet(&err);
        (void)reset;

        if (RTOS_ERR_CODE_GET(err) == RTOS_ERR_NONE) {
            ret = ((double)tick)/rate;
        }
        return ret;
#endif
    }
#elif defined(WOLFSSL_OPTEE)

    double current_time(int reset)
    {
        TEE_Time now;

        (void)reset;

        /* Millisecond granularity, so short operations need iterations. */
        TEE_GetSystemTime(&now);

    #ifdef BENCH_MICROSECOND
        return ((double)now.seconds * 1000000.0) +
               ((double)now.millis * 1000.0);
    #else
        return (double)now.seconds + ((double)now.millis / 1000.0);
    #endif
    }

#elif defined(WOLFSSL_ZEPHYR)

    #include <time.h>

    double current_time(int reset)
    {
        int64_t t;
        (void)reset;
     #if defined(CONFIG_ARCH_POSIX)
         #if defined(CONFIG_BOARD_NATIVE_SIM)
             k_msleep(1);
         #else
             k_cpu_idle();
         #endif
     #endif
        t = k_uptime_get(); /* returns current uptime in milliseconds */
        return (double)t / 1000.0;
    }

#elif defined(WOLFSSL_NETBURNER)
    #include <predef.h>
    #include <utils.h>
    #include <constants.h>

    double current_time(int reset)
    {
        DWORD ticks = TimeTick; /* ticks since system start */
        (void)reset;

        return (double) ticks/TICKS_PER_SECOND;
    }
#elif defined(WOLFSSL_RPIPICO)
    #include "pico/stdlib.h"

    double current_time(int reset)
    {
        (void)reset;

        return (double) time_us_64() / 1000000;
    }
#elif defined(THREADX)
    #include "tx_api.h"
    double current_time(int reset)
    {
        (void)reset;
        return (double) tx_time_get() / TX_TIMER_TICKS_PER_SECOND;
    }

#elif defined(WOLFSSL_XILINX)
    #ifdef XPAR_VERSAL_CIPS_0_PSPMC_0_PSV_CORTEXA72_0_TIMESTAMP_CLK_FREQ
        #define COUNTS_PER_SECOND    \
                XPAR_VERSAL_CIPS_0_PSPMC_0_PSV_CORTEXA72_0_TIMESTAMP_CLK_FREQ
    #else
        #define COUNTS_PER_SECOND     \
                XPAR_CPU_CORTEXA53_0_TIMESTAMP_CLK_FREQ
    #endif

    double current_time(int reset)
    {
        double timer;
        uint64_t cntPct = 0;
        asm volatile("mrs %0, CNTPCT_EL0" : "=r" (cntPct));

        /* Convert to milliseconds */
        timer = (double)(cntPct / (COUNTS_PER_SECOND / 1000));
        /* Convert to seconds.millisecond */
        timer /= 1000;
        return timer;
    }

#elif defined(LINUX_RUSAGE_UTIME)

    #include <sys/time.h>
    #include <sys/resource.h>

    static struct rusage base_rusage;
    static struct rusage cur_rusage;

    double current_time(int reset)
    {
        struct rusage rusage;

        (void)reset;

        LIBCALL_CHECK_RET(getrusage(RUSAGE_SELF, &rusage));

        if (reset)
            base_rusage = rusage;
        else
            cur_rusage = rusage;

        /* only consider user time, as system time is host-related overhead
         * outside wolfcrypt.
         */
        return (double)rusage.ru_utime.tv_sec +
            (double)rusage.ru_utime.tv_usec / MILLION_VALUE;
    }

    static void check_for_excessive_stime(const char *algo,
                                          int strength,
                                          const char *desc,
                                          const char *desc_extra)
    {
        double start_utime = (double)base_rusage.ru_utime.tv_sec +
            (double)base_rusage.ru_utime.tv_usec / MILLION_VALUE;
        double start_stime = (double)base_rusage.ru_stime.tv_sec +
            (double)base_rusage.ru_stime.tv_usec / MILLION_VALUE;
        double cur_utime = (double)cur_rusage.ru_utime.tv_sec +
            (double)cur_rusage.ru_utime.tv_usec / MILLION_VALUE;
        double cur_stime = (double)cur_rusage.ru_stime.tv_sec +
            (double)cur_rusage.ru_stime.tv_usec / MILLION_VALUE;
        double stime_utime_ratio =
            (cur_stime - start_stime) / (cur_utime - start_utime);
        if (stime_utime_ratio > .1) {
            if (strength > 0) {
                printf("%swarning, "
                       "excessive system time ratio for %s-%d-%s%s (" FLT_FMT_PREC "%%).\n",
                       err_prefix, algo, strength, desc, desc_extra,
                       FLT_FMT_PREC_ARGS(3, stime_utime_ratio * 100.0));
            }
            else {
                printf("%swarning, "
                       "excessive system time ratio for %s%s%s (" FLT_FMT_PREC "%%).\n",
                       err_prefix, algo, desc, desc_extra,
                       FLT_FMT_PREC_ARGS(3, stime_utime_ratio * 100.0));
            }
        }
    }

#elif defined(WOLFSSL_LINUXKM)

    double current_time(int reset)
    {
        (void)reset;
        u64 ns = ktime_get_ns();
        return (double)ns / 1000000000.0;
    }

#elif defined(WOLFSSL_BSDKM)

    #include <sys/timex.h>
    double current_time(int reset)
    {
        (void)reset;
        struct timespec ts;
        int64_t result = 0;

        getnanouptime(&ts);
        result = (int64_t) ts.tv_sec + (int64_t) ts.tv_nsec / NANOSECOND;
        return (double)result;
    }

#elif defined(WOLFSSL_GAISLER_BCC)

    #include <bcc/bcc.h>
    double current_time(int reset)
    {
        (void)reset;
        uint32_t us = bcc_timer_get_us();
        return (double)us / 1000000.0;
    }

#elif defined(__WATCOMC__)

    #include <time.h>
    WC_INLINE double current_time(int reset)
    {
        (void)reset;
        return ((double)clock())/CLOCKS_PER_SEC;
    }
#else

    #include <time.h>
    #include <sys/time.h>

    double current_time(int reset)
    {
        struct timespec tv;

        (void)reset;

        LIBCALL_CHECK_RET(clock_gettime(CLOCK_REALTIME, &tv));

    #ifdef BENCH_MICROSECOND
        return (double)tv.tv_sec * 1000000 + (double)tv.tv_nsec / 1000;
    #else
        return (double)tv.tv_sec + (double)tv.tv_nsec / 1000000000;
    #endif
    }

#endif /* _WIN32 */

#if defined(HAVE_GET_CYCLES)

    #if defined(WOLFSSL_ESPIDF)
        /* Generic CPU cycle counter for either Xtensa or RISC-V */
        static WC_INLINE word64 esp_get_cpu_benchmark_cycles(void)
        {
            /* Reminder for long duration between calls with
             * multiple overflows will not be detected. */
            return esp_get_cycle_count_ex();
        }

    #elif defined(__aarch64__)
        static WC_INLINE word64 get_aarch64_cycles(void)
        {
            word64 ticks;
        #if defined(_MSC_VER)
            /* MSVC/ARM64: no inline asm. Read CNTVCT_EL0 (3,3,14,0,2) via the
             * system register intrinsic. */
            __isb(_ARM64_BARRIER_SY);
            ticks = (word64)_ReadStatusReg(ARM64_SYSREG(3, 3, 14, 0, 2));
        #else
            __asm__ __volatile__ (
                "isb\n\t"
           #ifdef __APPLE__
                "mrs    %[ticks], cntpct_el0\n\t"
           #else
                "mrs    %[ticks], cntvct_el0\n\t"
           #endif
                : [ticks] "=r" (ticks)
                :
                :
            );
        #endif
            if ((tick_freq != 0) && (actual_freq != 0)) {
                ticks *= actual_freq / tick_freq;
            }
            return ticks;
        }

    /* implement other architectures here */

    #else
        static WC_INLINE word64 get_intel_cycles(void)
        {
            unsigned int lo_c, hi_c;
            __asm__ __volatile__ (
                "cpuid\n\t"
                "rdtsc"
                    : "=a"(lo_c), "=d"(hi_c)   /* out */
                    : "a"(0)                   /* in */
                    : "%ebx", "%ecx");         /* clobber */
            return ((word64)lo_c) | (((word64)hi_c) << 32);
        }
    #endif

#endif /* HAVE_GET_CYCLES */

/* The fewest blocks we will ever run. Keeps a big block size from
 * dividing the block count all the way down to zero. */
#ifndef BENCH_MIN_BLOCKS
    #define BENCH_MIN_BLOCKS 1
#endif
void benchmark_configure(word32 block_size)
{
    /* must be greater than 0 */
    if (block_size > 0) {
        /* Always start over from the original constants, not the current
         * count, so testing several block sizes does not keep shrinking it. */
        if (!numBlocksSet) {
            numBlocks = (int)(NUM_BLOCKS * BENCH_SIZE / block_size);
            if (numBlocks < BENCH_MIN_BLOCKS)
                numBlocks = BENCH_MIN_BLOCKS;
        }
        bench_size = block_size;
    }
}

#ifndef NO_MAIN_DRIVER

#ifndef MAIN_NO_ARGS

#ifndef WOLFSSL_BENCHMARK_ALL
/* Display the algorithm string and keep to 80 characters per line.
 *
 * str   Algorithm string to print.
 * line  Length of line used so far.
 */
#ifndef BENCH_MAX_LINE
#define BENCH_MAX_LINE 80
#endif
static void print_alg(const char* str, int* line)
{
    const char* const ident = "             ";
    if (*line == 0) {
        printf("%s", ident);
        *line = (int)XSTRLEN(ident);
    }
    printf(" %s", str);
    *line += (int)XSTRLEN(str) + 1;
    if (*line > BENCH_MAX_LINE) {
        printf("\n");
        *line = 0;
    }
}
#endif /* WOLFSSL_BENCHMARK_ALL */

/* Display the usage options of the benchmark program. */
static void Usage(void)
{
    int e = 0;
#ifndef WOLFSSL_BENCHMARK_ALL
    int i;
    int line;
#endif

    printf("benchmark\n");
    printf("%s", bench_Usage_msg1[lng_index][e++]);    /* option -? */
    printf("%s", bench_Usage_msg1[lng_index][e++]);    /* English / Japanese */
    printf("%s", bench_Usage_msg1[lng_index][e++]);    /* option -csv */
    printf("%s", bench_Usage_msg1[lng_index][e++]);    /* option -base10 */
#if defined(HAVE_AES_CBC) || defined(WOLFSSL_AES_COUNTER) || \
    defined(HAVE_AESGCM)
    printf("%s", bench_Usage_msg1[lng_index][e++]);    /* option -same_buf */
#else
    e++;
#endif
#if defined(HAVE_AESGCM) || defined(HAVE_AESCCM)
    printf("%s", bench_Usage_msg1[lng_index][e++]);    /* option -no_aad */
    printf("%s", bench_Usage_msg1[lng_index][e++]);    /* option -aad_size */
    printf("%s", bench_Usage_msg1[lng_index][e++]);    /* option -all_aad */
#else
    e += 3;
#endif
    printf("%s", bench_Usage_msg1[lng_index][e++]);    /* option -dgst_full */
#ifndef NO_HMAC
    printf("%s", bench_Usage_msg1[lng_index][e++]);    /* option -mac_final */
#else
    e++;
#endif
#ifdef HAVE_AESGCM
    printf("%s", bench_Usage_msg1[lng_index][e++]);    /* option -aead_set_key */
#else
    e++;
#endif
#ifndef NO_RSA
    printf("%s", bench_Usage_msg1[lng_index][e++]);    /* option -rsa_sign */
    #ifdef WOLFSSL_KEY_GEN
    printf("%s", bench_Usage_msg1[lng_index][e]);    /* option -rsa-sz */
    #endif
    e++;
#else
    e += 2;
#endif
#if !defined(NO_DH) && defined(HAVE_FFDHE_2048)
    printf("%s", bench_Usage_msg1[lng_index][e]);    /* option -ffdhe2048 */
#endif
    e++;
#if !defined(NO_DH) && defined(HAVE_FFDHE_3072)
    printf("%s", bench_Usage_msg1[lng_index][e]);    /* option -ffdhe3072 */
#endif
    e++;
#if defined(HAVE_ECC) && !defined(NO_ECC256)
    printf("%s", bench_Usage_msg1[lng_index][e]);    /* option -p256 */
#endif
    e++;
#if defined(HAVE_ECC) && defined(HAVE_ECC384)
    printf("%s", bench_Usage_msg1[lng_index][e]);   /* option -p384 */
#endif
    e++;
#if defined(HAVE_ECC) && defined(HAVE_ECC521)
    printf("%s", bench_Usage_msg1[lng_index][e]);   /* option -p521 */
#endif
    e++;
#if defined(HAVE_ECC)
    printf("%s", bench_Usage_msg1[lng_index][e]);   /* option -ecc-all */
#endif
    e++;
#ifndef WOLFSSL_BENCHMARK_ALL
    printf("%s", bench_Usage_msg1[lng_index][e]);   /* option -<alg> */
    line = 0;
    for (i=0; bench_cipher_opt[i].str != NULL; i++)
        print_alg(bench_cipher_opt[i].str, &line);
    for (i=0; bench_digest_opt[i].str != NULL; i++)
        print_alg(bench_digest_opt[i].str, &line);
    for (i=0; bench_mac_opt[i].str != NULL; i++)
        print_alg(bench_mac_opt[i].str, &line);
    for (i=0; bench_kdf_opt[i].str != NULL; i++)
        print_alg(bench_kdf_opt[i].str, &line);
    for (i=0; bench_asym_opt[i].str != NULL; i++)
        print_alg(bench_asym_opt[i].str, &line);
    for (i=0; bench_other_opt[i].str != NULL; i++)
        print_alg(bench_other_opt[i].str, &line);
#if defined(WOLFSSL_HAVE_MLKEM) || defined(WOLFSSL_HAVE_FRODOKEM) || \
    defined(WOLFSSL_HAVE_HQC) || defined(HAVE_FALCON) || \
    defined(WOLFSSL_HAVE_MLDSA)
    for (i=0; bench_pq_asym_opt[i].str != NULL; i++)
        print_alg(bench_pq_asym_opt[i].str, &line);
#endif
#if defined(BENCH_PQ_STATEFUL_HBS)
    for (i=0; bench_pq_hash_sig_opt[i].str != NULL; i++)
        print_alg(bench_pq_hash_sig_opt[i].str, &line);
#endif /* BENCH_PQ_STATEFUL_HBS */
    printf("\n");
#endif /* !WOLFSSL_BENCHMARK_ALL */
    e++;
    printf("%s", bench_Usage_msg1[lng_index][e++]); /* option -lng */
    printf("%s", bench_Usage_msg1[lng_index][e++]); /* option <num> */
    printf("%s", bench_Usage_msg1[lng_index][e++]); /* option -blocks <num> */
#ifdef WC_ENABLE_BENCH_THREADING
    printf("%s", bench_Usage_msg1[lng_index][e]);   /* option -threads <num> */
#endif
    e++;
#ifdef WC_BENCH_TRACK_STATS
    printf("%s", bench_Usage_msg1[lng_index][e]);   /* option -print */
#endif
    e++;
#ifndef NO_FILESYSTEM
    printf("%s", bench_Usage_msg1[lng_index][e]);   /* option -hash_input */
#endif
    e++;
#ifndef NO_FILESYSTEM
    printf("%s", bench_Usage_msg1[lng_index][e]);   /* option -cipher_input */
#endif
    e++;
#ifdef MULTI_VALUE_STATISTICS
    printf("%s", bench_Usage_msg1[lng_index][e]);   /* option -min_runs */
#endif
    e++;
#if defined(__aarch64__)
    printf("%s", bench_Usage_msg1[lng_index][e]);   /* option -freq */
#endif
}

/* Match the command line argument with the string.
 *
 * arg  Command line argument.
 * str  String to check for.
 * return 1 if the command line argument matches the string, 0 otherwise.
 */
static int string_matches(const char* arg, const char* str)
{
    return XSTRCMP(arg, str) == 0;
}
#endif /* MAIN_NO_ARGS */

/*
** ----------------------------------------------------------------------------
** determine how the benchmarks are called, the function name varies:
** ----------------------------------------------------------------------------
*/
#if !defined(NO_MAIN_DRIVER) && !defined(NO_MAIN_FUNCTION)
    #if defined(WOLFSSL_ESPIDF) || defined(_WIN32_WCE)

        /* for some environments, we'll call a function wolf_benchmark_task: */
        int wolf_benchmark_task(void)

    #elif defined(MAIN_NO_ARGS)

        /* otherwise we'll use main() with no arguments as desired: */
        int main()

    #else

        /* else we'll be calling main with default arg parameters */
        int main(int argc, char** argv)

    #endif
{
    /* Code for main() or wolf_benchmark_task() */
    #ifdef WOLFSSL_ESPIDF
        int argc = construct_argv();
        char** argv = (char**)__argv;
    #elif defined(MAIN_NO_ARGS)
        int argc = 0;
        char** argv = NULL;
    #endif

    return wolfcrypt_benchmark_main(argc, argv);
}
#endif /* !NO_MAIN_DRIVER && !NO_MAIN_FUNCTION */

int wolfcrypt_benchmark_main(int argc, char** argv)
{
    int ret = 0;

#ifndef MAIN_NO_ARGS
    int optMatched;
    #ifndef WOLFSSL_BENCHMARK_ALL
        int i;
    #endif
#endif

    benchmark_static_init(1);

    printf("%s------------------------------------------------------------------------------\n",
           info_prefix);
    printf("%s wolfSSL version %s\n", info_prefix, LIBWOLFSSL_VERSION_STRING);
    printf("%s------------------------------------------------------------------------------\n",
           info_prefix);

#ifndef MAIN_NO_ARGS
    while (argc > 1) {
        if (string_matches(argv[1], "-?")) {
            if (--argc > 1) {
                lng_index = XATOI((++argv)[1]);
                if (lng_index<0 || lng_index>1) {
                    lng_index = 0;
                }
            }
            Usage();
            return 0;
        }
        else if (string_matches(argv[1], "-lng")) {
            argc--;
            argv++;
            if (argc > 1) {
                lng_index = XATOI(argv[1]);
                if (lng_index<0 || lng_index>1) {
                    printf("invalid number(%d) is specified. [<num> :0-1]\n",
                           lng_index);
                    lng_index = 0;
                }
            }
        }
        else if (string_matches(argv[1], "-base10"))
            base2 = 0;
#if defined(HAVE_AES_CBC) || defined(WOLFSSL_AES_COUNTER) || \
    defined(HAVE_AESGCM)
        else if (string_matches(argv[1], "-same_buf"))
            cipher_same_buffer = 1;
#endif
#if defined(HAVE_AESGCM) || defined(HAVE_AESCCM)
        else if (string_matches(argv[1], "-no_aad"))
            aes_aad_options = AAD_SIZE_ZERO;
        else if (string_matches(argv[1], "-all_aad"))
            aes_aad_options |= AAD_SIZE_ZERO | AAD_SIZE_DEFAULT;
        else if (string_matches(argv[1], "-aad_size")) {
            argc--;
            argv++;
            if (argc > 1) {
                aes_aad_size = (word32)XATOI(argv[1]);
                aes_aad_options |= AAD_SIZE_CUSTOM;
            }
        }
#endif
        else if (string_matches(argv[1], "-dgst_full"))
            digest_stream = 0;
#ifndef NO_HMAC
        else if (string_matches(argv[1], "-mac_final"))
            mac_stream = 0;
#endif
#ifdef HAVE_AESGCM
        else if (string_matches(argv[1], "-aead_set_key"))
            aead_set_key = 1;
#endif
#ifdef HAVE_CHACHA
        else if (string_matches(argv[1], "-enc_only"))
            encrypt_only = 1;
#endif
#ifndef NO_RSA
        else if (string_matches(argv[1], "-rsa_sign"))
            rsa_sign_verify = 1;
#endif
#if !defined(NO_DH) && defined(HAVE_FFDHE_2048)
        else if (string_matches(argv[1], "-ffdhe2048"))
            use_ffdhe = 2048;
#endif
#if !defined(NO_DH) && defined(HAVE_FFDHE_3072)
        else if (string_matches(argv[1], "-ffdhe3072"))
            use_ffdhe = 3072;
#endif
#if !defined(NO_DH) && defined(HAVE_FFDHE_4096)
        else if (string_matches(argv[1], "-ffdhe4096"))
            use_ffdhe = 4096;
#endif
#if defined(HAVE_ECC) && !defined(NO_ECC256)
        else if (string_matches(argv[1], "-p256"))
            bench_asym_algs |= BENCH_ECC_P256;
#endif
#if defined(HAVE_ECC) && defined(HAVE_ECC384)
        else if (string_matches(argv[1], "-p384"))
            bench_asym_algs |= BENCH_ECC_P384;
#endif
#if defined(HAVE_ECC) && defined(HAVE_ECC521)
        else if (string_matches(argv[1], "-p521"))
            bench_asym_algs |= BENCH_ECC_P521;
#endif
#ifdef BENCH_ASYM
        else if (string_matches(argv[1], "-csv")) {
            csv_format = 1;
        }
#endif

#ifdef WC_ENABLE_BENCH_THREADING
        else if (string_matches(argv[1], "-threads")) {
            argc--;
            argv++;
            if (argc > 1) {
                g_threadCount = XATOI(argv[1]);
                if (g_threadCount < 1 || lng_index > 128){
                    printf("invalid number(%d) is specified. [<num> :1-128]\n",
                        g_threadCount);
                    g_threadCount = 0;
                }
            }
        }
#endif
#ifdef WC_BENCH_TRACK_STATS
        else if (string_matches(argv[1], "-print")) {
            gPrintStats = 1;
        }
#endif
        else if (string_matches(argv[1], "-blocks")) {
            argc--;
            argv++;
            if (argc > 1) {
                numBlocks = XATOI(argv[1]);
                numBlocksSet = 1;
            }
        }
#ifndef NO_FILESYSTEM
        else if (string_matches(argv[1], "-hash_input")) {
            argc--;
            argv++;
            if (argc > 1)
                hash_input = argv[1];
        }
        else if (string_matches(argv[1], "-cipher_input")) {
            argc--;
            argv++;
            if (argc > 1)
                cipher_input = argv[1];
        }
#endif
#ifdef MULTI_VALUE_STATISTICS
        else if (string_matches(argv[1], "-min_runs")) {
            argc--;
            argv++;
            if (argc > 1) {
                minimum_runs = XATOI(argv[1]);
            }
        }
#endif
#ifdef __aarch64__
        else if (string_matches(argv[1], "-freq")) {
            argc--;
            argv++;
            if (argc > 1) {
                actual_freq = strtol(argv[1], NULL, 10);
            }
        }
#endif
        else if (argv[1][0] == '-') {
            optMatched = 0;
#ifndef WOLFSSL_BENCHMARK_ALL
            /* Check known algorithm choosing command line options. */
            /* Known cipher algorithms */
            for (i=0; !optMatched && bench_cipher_opt[i].str != NULL; i++) {
                if (string_matches(argv[1], bench_cipher_opt[i].str)) {
                    bench_cipher_algs |= bench_cipher_opt[i].val;
                    bench_all = 0;
                    optMatched = 1;
                }
            }
            /* Known digest algorithms */
            for (i=0; !optMatched && bench_digest_opt[i].str != NULL; i++) {
                if (string_matches(argv[1], bench_digest_opt[i].str)) {
                    bench_digest_algs |= bench_digest_opt[i].val;
                    bench_all = 0;
                    optMatched = 1;
                }
            }
            /* Known MAC algorithms */
            for (i=0; !optMatched && bench_mac_opt[i].str != NULL; i++) {
                if (string_matches(argv[1], bench_mac_opt[i].str)) {
                    bench_mac_algs |= bench_mac_opt[i].val;
                    bench_all = 0;
                    optMatched = 1;
                }
            }
            /* Known KDF algorithms */
            for (i=0; !optMatched && bench_kdf_opt[i].str != NULL; i++) {
                if (string_matches(argv[1], bench_kdf_opt[i].str)) {
                    bench_kdf_algs |= bench_kdf_opt[i].val;
                    bench_all = 0;
                    optMatched = 1;
                }
            }
            /* Known asymmetric algorithms */
            for (i=0; !optMatched && bench_asym_opt[i].str != NULL; i++) {
                if (string_matches(argv[1], bench_asym_opt[i].str)) {
                    bench_asym_algs |= bench_asym_opt[i].val;
                    bench_all = 0;
                    optMatched = 1;
                }
            }
        #if defined(WOLFSSL_HAVE_MLKEM) || defined(WOLFSSL_HAVE_FRODOKEM) || \
            defined(WOLFSSL_HAVE_HQC) || defined(HAVE_FALCON) || \
            defined(WOLFSSL_HAVE_MLDSA)
            /* Known asymmetric post-quantum algorithms */
            for (i=0; !optMatched && bench_pq_asym_opt[i].str != NULL; i++) {
                if (string_matches(argv[1], bench_pq_asym_opt[i].str)) {
                    bench_pq_asym_algs |= bench_pq_asym_opt[i].val;
                    bench_all = 0;
                    optMatched = 1;
                }
            }
        #endif
            /* Other known cryptographic algorithms */
            for (i=0; !optMatched && bench_other_opt[i].str != NULL; i++) {
                if (string_matches(argv[1], bench_other_opt[i].str)) {
                    bench_other_algs |= bench_other_opt[i].val;
                    bench_all = 0;
                    optMatched = 1;
                }
            }

        #if defined(BENCH_PQ_STATEFUL_HBS)
            /* post-quantum stateful hash-based signatures */
            for (i=0; !optMatched && bench_pq_hash_sig_opt[i].str != NULL; i++) {
                if (string_matches(argv[1], bench_pq_hash_sig_opt[i].str)) {
                    bench_pq_hash_sig_algs |= bench_pq_hash_sig_opt[i].val;
                    bench_all = 0;
                    optMatched = 1;
                }
            }
        #endif /* BENCH_PQ_STATEFUL_HBS */
#endif
            if (!optMatched) {
                printf("Option not recognized: %s\n", argv[1]);
                Usage();
                return 1;
            }
        }
        else {
            /* parse for block size */
            benchmark_configure((word32)XATOI(argv[1]));
        }
        argc--;
        argv++;
    }
#endif /* !MAIN_NO_ARGS */

#if defined(WOLFSSL_BENCHMARK_FIXED_CSV)
    /* when defined, we'll always output CSV regardless of params.
    ** this is typically convenient in embedded environments.
    */
    csv_format = 1;
#endif

#if defined(WC_ENABLE_BENCH_THREADING) && !defined(WOLFSSL_ASYNC_CRYPT)
    if (g_threadCount > 1) {
        ret = benchmark_test_threaded(NULL);
    }
    else
#endif
    {
    #if defined(CONFIG_IDF_TARGET_ESP32C2) || \
        defined(CONFIG_IDF_TARGET_ESP32C3) || \
        defined(CONFIG_IDF_TARGET_ESP32C5) || \
        defined(CONFIG_IDF_TARGET_ESP32C6)
        {
        #ifdef WOLFSSL_BENCHMARK_TIMER_DEBUG
            if (esp_gptimer == NULL) {
                ESP_ERROR_CHECK(gptimer_new_timer(&esp_timer_config,
                                                  &esp_gptimer)     );
            }
            ESP_ERROR_CHECK(gptimer_enable(esp_gptimer));
            ESP_ERROR_CHECK(gptimer_start(esp_gptimer));
            ESP_LOGI(TAG, "Enable %s timer", CONFIG_IDF_TARGET);
        #endif /* WOLFSSL_BENCHMARK_TIMER_DEBUG */
        }
    #endif

    #ifdef HAVE_STACK_SIZE
        ret = StackSizeCheck(NULL, benchmark_test);
    #else
        ret = benchmark_test(NULL);
    #endif
    }

    #if defined(CONFIG_IDF_TARGET_ESP32C2) || \
        defined(CONFIG_IDF_TARGET_ESP32C3) || \
        defined(CONFIG_IDF_TARGET_ESP32C5) || \
        defined(CONFIG_IDF_TARGET_ESP32C6)
        {
            #ifdef WOLFSSL_BENCHMARK_TIMER_DEBUG
                ESP_ERROR_CHECK(gptimer_stop(esp_gptimer));
                ESP_ERROR_CHECK(gptimer_disable(esp_gptimer));
            #endif /* WOLFSSL_BENCHMARK_TIMER_DEBUG */
        }
    #endif

    return ret;
}
#endif /* !NO_MAIN_DRIVER */

#else
    #if !defined(NO_MAIN_DRIVER) && !defined(NO_MAIN_FUNCTION)
        int main(void) { return 0; }
    #endif
#endif /* !NO_CRYPT_BENCHMARK */
