#!/usr/bin/env bash
# Cortex-M7 compile matrix for the NXP S32K3 HSE-B port (run by s32k3-hse-compile.yml).

set -e
HAL="$GITHUB_WORKSPACE/hal_nxp"
STUBS="$GITHUB_WORKSPACE/rtd_stubs"
CFG="$GITHUB_WORKSPACE/cfg"
mkdir -p "$STUBS" "$CFG"

cat > "$STUBS/Cache_Ip.h" <<'EOF'
#ifndef CACHE_IP_H
#define CACHE_IP_H
#include "Std_Types.h"
typedef enum { CACHE_IP_CORE = 0 } Cache_Ip_Type;
typedef enum { CACHE_IP_DATA = 0 } Cache_Ip_BusType;
Std_ReturnType Cache_Ip_CleanByAddr(Cache_Ip_Type c, Cache_Ip_BusType b,
                                    boolean enInv, uint32 addr, uint32 len);
Std_ReturnType Cache_Ip_InvalidateByAddr(Cache_Ip_Type c, Cache_Ip_BusType b,
                                         uint32 addr, uint32 len);
#endif
EOF

cat > "$STUBS/IntCtrl_Ip.h" <<'EOF'
#ifndef INTCTRL_IP_H
#define INTCTRL_IP_H
#include "Std_Types.h"
#include "S32K344_COMMON.h"
typedef void (*IntCtrl_Ip_IrqHandlerType)(void);
void IntCtrl_Ip_InstallHandler(IRQn_Type irq,
                               IntCtrl_Ip_IrqHandlerType handler,
                               IntCtrl_Ip_IrqHandlerType* oldHandler);
void IntCtrl_Ip_SetPriority(IRQn_Type irq, uint8 prio);
void IntCtrl_Ip_EnableIrq(IRQn_Type irq);
void IntCtrl_Ip_DisableIrq(IRQn_Type irq);
#endif
EOF

cat > "$STUBS/S32K388_MU.h" <<'EOF'
#ifndef S32K388_MU_STUB_H
#define S32K388_MU_STUB_H
#include "S32K344_MU.h"
#define WC_CI_S32K388_MU_INCLUDED 1
#endif
EOF

cat > "$STUBS/S32K388_FLASH.h" <<'EOF'
#ifndef S32K388_FLASH_STUB_H
#define S32K388_FLASH_STUB_H
#include "S32K344_FLASH.h"
#define WC_CI_S32K388_FLASH_INCLUDED 1
#endif
EOF

cat > "$STUBS/FreeRTOS.h" <<'EOF'
#ifndef FREERTOS_H
#define FREERTOS_H
#include <stddef.h>
#include <stdint.h>
typedef long BaseType_t;
typedef unsigned long UBaseType_t;
typedef uint32_t TickType_t;
typedef void* SemaphoreHandle_t;
typedef void* TaskHandle_t;
typedef SemaphoreHandle_t xSemaphoreHandle;
typedef TaskHandle_t xTaskHandle;
#define pdTRUE 1
#define pdFALSE 0
#define pdPASS 1
#define portMAX_DELAY ((TickType_t)0xFFFFFFFFUL)
#define configMINIMAL_STACK_SIZE 128
#define tskIDLE_PRIORITY 0
void* pvPortMalloc(size_t sz);
void  vPortFree(void* p);
#endif
EOF

cat > "$STUBS/semphr.h" <<'EOF'
#ifndef SEMPHR_H
#define SEMPHR_H
#include "FreeRTOS.h"
SemaphoreHandle_t xSemaphoreCreateMutex(void);
void vSemaphoreDelete(SemaphoreHandle_t s);
BaseType_t xSemaphoreTake(SemaphoreHandle_t s, TickType_t t);
BaseType_t xSemaphoreGive(SemaphoreHandle_t s);
#endif
EOF

cat > "$STUBS/task.h" <<'EOF'
#ifndef TASK_H
#define TASK_H
#include "FreeRTOS.h"
typedef void (*TaskFunction_t)(void*);
BaseType_t xTaskCreate(TaskFunction_t fn, const char* name,
                       uint16_t stack, void* arg,
                       UBaseType_t prio, TaskHandle_t* out);
void vTaskDelete(TaskHandle_t t);
void taskYIELD(void);
void vTaskDelay(TickType_t ticks);
#endif
EOF

BASE_INC="-I. -I$CFG -isystem $STUBS"
BASE_INC="$BASE_INC -isystem $HAL/s32/drivers/s32k3/BaseNXP/header"
BASE_INC="$BASE_INC -isystem $HAL/s32/drivers/s32k3/BaseNXP/include"
BASE_INC="$BASE_INC -isystem $HAL/s32/drivers/s32ze/HSE/interface"
BASE_INC="$BASE_INC -isystem $HAL/s32/drivers/s32ze/HSE/interface/inc_common"
BASE_INC="$BASE_INC -isystem $HAL/s32/drivers/s32ze/HSE/interface/inc_services"
BASE_INC="$BASE_INC -isystem $HAL/s32/drivers/s32ze/HSE/interface/config"
BASE_INC="$BASE_INC -isystem $HAL/s32/drivers/s32ze/HSE/interface/inc_custom"

BASE_CF="-mcpu=cortex-m7 -mthumb -mfpu=fpv5-sp-d16 -mfloat-abi=hard"
BASE_CF="$BASE_CF -Os -std=gnu99 -fno-common -c"
BASE_CF="$BASE_CF -DCPU_S32K344 -DGCC -DWOLFSSL_USER_SETTINGS -DBUILDING_WOLFSSL $BASE_INC"
PORT_W="-Wall -Wextra -Wpedantic -Wconversion -Wunused-function -Werror"
CORE_W="-Wall -Wextra -Werror"

write_settings() {
    extra_defs="$1"
    cat > "$CFG/user_settings.h" <<EOF
#ifndef CI_S32K3_USER_SETTINGS_H
#define CI_S32K3_USER_SETTINGS_H
#define WOLFSSL_GENERAL_ALIGNMENT 4
#define WOLFCRYPT_ONLY
#define WOLFSSL_NO_SOCK
#define NO_FILESYSTEM
#define NO_WRITEV
#define NO_MAIN_DRIVER
#define NO_DEV_RANDOM
#define HAVE_HASHDRBG
#define WOLFSSL_SHA256
#define WOLFSSL_SMALL_STACK
#define WOLFSSL_SP_MATH_ALL
#define WC_NO_HARDEN
#define NO_RSA
#define NO_DH
#define NO_DSA
#define NO_ASN
#define WOLFSSL_S32
#define WOLFSSL_S32K3
$extra_defs
#endif
EOF
}

build_leg() {
    leg_name="$1"
    extra_flags="$2"
    echo "== leg: $leg_name =="
    for f in wolfcrypt/src/port/nxp/s32k3_hse/*.c; do
        # shellcheck disable=SC2086
        arm-none-eabi-gcc $BASE_CF $PORT_W $extra_flags -o /dev/null "$f"
    done
    for f in wolfcrypt/src/wc_port.c wolfcrypt/src/cryptocb.c \
             wolfcrypt/src/random.c wolfcrypt/src/memory.c; do
        # shellcheck disable=SC2086
        arm-none-eabi-gcc $BASE_CF $CORE_W $extra_flags -o /dev/null "$f"
    done
}

check_neg() {
    name="$1"
    extra_defs="$2"
    src="$3"
    pattern="$4"
    log="$CFG/neg_${name}.log"
    write_settings "$extra_defs"
    # shellcheck disable=SC2086
    if arm-none-eabi-gcc $BASE_CF -Wall -Wextra -Werror -o /dev/null "$src" 2>"$log"; then
        echo "ERROR: negative guard '$name' unexpectedly compiled!" >&2
        exit 1
    fi
    if ! grep -q "$pattern" "$log"; then
        echo "ERROR: negative guard '$name' missing '$pattern':" >&2
        cat "$log" >&2
        exit 1
    fi
}

# 1. Default MT + IRQ + hidden visibility ABI check + auto-TRNG
write_settings '#define FREERTOS
#include "FreeRTOS.h"
#include "task.h"'
build_leg "default-mt-irq-abi" "-DHAVE_VISIBILITY -fvisibility=hidden"
mkdir -p "$CFG/obj_def"
for f in wolfcrypt/src/port/nxp/s32k3_hse/*.c; do
    # shellcheck disable=SC2086
    arm-none-eabi-gcc $BASE_CF $PORT_W -DHAVE_VISIBILITY -fvisibility=hidden \
        -o "$CFG/obj_def/$(basename "$f").o" "$f"
done
python3 - "$CFG/obj_def" <<'PY'
import glob, subprocess, sys
objs = sorted(glob.glob(sys.argv[1] + "/*.o"))
out = subprocess.check_output(["arm-none-eabi-readelf", "-Ws"] + objs, text=True)
exported = {
    p[7] for line in out.splitlines()
    for p in [line.split()]
    if len(p) >= 8 and p[4] == "GLOBAL" and p[5] == "DEFAULT" and p[6] != "UND"
}
expected = {
    "wc_S32_CryptoCb",
    "wc_S32K3_CryptoCb_RegisterDevice",
    "wc_S32K3_CryptoCb_UnRegisterDevice",
    "wc_HSE_ReclaimAbandoned",
    "wc_HSE_IsPtrQuarantined",
    "wc_HSE_MU_IRQHandler",
    "wc_HSE_MU0_IRQHandler",
    "wc_HSE_MU1_IRQHandler",
}
if exported != expected:
    sys.exit(f"Default ABI mismatch: expected {sorted(expected)}, got {sorted(exported)}")
print(f"Default ABI visibility OK ({len(exported)} symbols)")
PY

# 2. Single-threaded + polling + no D-flash wait
write_settings '#define SINGLE_THREADED
#define WOLFSSL_S32K3_TRNG
#define WC_HSE_DISABLE_IRQ
#define WC_HSE_NO_DFLASH_WAIT'
build_leg "single-threaded-polling" ""

# 3. Shared-memory descriptors (no admin channel)
write_settings '#define SINGLE_THREADED
#define WOLFSSL_S32K3_TRNG
#define WC_HSE_ENABLE_SHARED_MEM'
build_leg "shared-mem" ""

# 4. Shared-memory descriptors + admin channel
write_settings '#define SINGLE_THREADED
#define WOLFSSL_S32K3_TRNG
#define WC_HSE_ENABLE_SHARED_MEM
#define WC_HSE_ADMIN_CHANNEL'
build_leg "shared-mem-admin" ""

# 5. Zero-copy + WOLFSSL_S32K3_HSE_PUBLIC alias + public ABI check
write_settings '#define SINGLE_THREADED
#define WOLFSSL_S32K3_TRNG
#define WOLFSSL_S32K3_HSE_PUBLIC
#define WC_HSE_DMA_REACHABLE_BASE 0x20400000U
#define WC_HSE_DMA_REACHABLE_END 0x20444000U'
build_leg "zero-copy-public-abi" "-DHAVE_VISIBILITY -fvisibility=hidden"
mkdir -p "$CFG/obj_pub"
for f in wolfcrypt/src/port/nxp/s32k3_hse/*.c; do
    # shellcheck disable=SC2086
    arm-none-eabi-gcc $BASE_CF $PORT_W -DHAVE_VISIBILITY -fvisibility=hidden \
        -o "$CFG/obj_pub/$(basename "$f").o" "$f"
done
python3 - "$CFG/obj_pub" <<'PY'
import glob, subprocess, sys
objs = sorted(glob.glob(sys.argv[1] + "/*.o"))
out = subprocess.check_output(["arm-none-eabi-readelf", "-Ws"] + objs, text=True)
exported = {
    p[7] for line in out.splitlines()
    for p in [line.split()]
    if len(p) >= 8 and p[4] == "GLOBAL" and p[5] == "DEFAULT" and p[6] != "UND"
}
required = {
    "wc_S32_CryptoCb",
    "wc_HSE_TransportInit",
    "wc_HSE_TransportDeInit",
    "wc_MU_AcquireChannel",
    "wc_HSE_AbandonChannel",
    "wc_HSE_GetRandomNumbers",
    "wc_s32k3_trng",
}
missing = required - exported
if missing:
    sys.exit(f"Public HAL ABI missing: {sorted(missing)}")
print(f"Public HAL ABI visibility OK ({len(exported)} symbols)")
PY

# 6. Zero-copy + WC_HSE_NO_ALLOC
write_settings '#define SINGLE_THREADED
#define WOLFSSL_S32K3_TRNG
#define WC_HSE_DMA_REACHABLE_BASE 0x20400000U
#define WC_HSE_DMA_REACHABLE_END 0x20444000U
#define WC_HSE_NO_ALLOC'
build_leg "zero-copy-no-alloc" ""

# 7. Standalone WC_HSE_NO_ALLOC + WC_HSE_ENABLE_SHARED_MEM + static memory
write_settings '#define SINGLE_THREADED
#define WOLFSSL_S32K3_TRNG
#define WC_HSE_NO_ALLOC
#define WC_HSE_ENABLE_SHARED_MEM
#define WC_HSE_DISABLE_IRQ
#define WOLFSSL_STATIC_MEMORY
#define WOLFSSL_STATIC_ALIGN 32'
build_leg "no-alloc-shared-mem-static-memory" ""

# 8. Single MU instance
write_settings '#define SINGLE_THREADED
#define WOLFSSL_S32K3_TRNG
#define WC_HSE_NUM_MU_INSTANCES 1'
build_leg "single-mu" ""

# 9. MT + RNG_DIRECT (default bounce) + AUTO_REGISTER + DEBUG_TICKETS + XYIELD
write_settings '#define FREERTOS
#include "FreeRTOS.h"
#include "task.h"
#define XYIELD() vTaskDelay(1)
#define HSE_INIT_TIMEOUT 5000U
#define HSE_MU_TIMEOUT 5000U
#define WC_HSE_MU_IRQ_TIMEOUT 5000U
#define WOLFSSL_S32K3_TRNG
#define WOLFSSL_S32K3_RNG_DIRECT
#define WOLFSSL_S32K3_AUTO_REGISTER
#define WOLFSSL_S32K3_DEBUG_TICKETS
#define WOLFSSL_S32K3_NO_RNG_PRINT'
build_leg "mt-rng-direct-autoreg-tickets" ""

# 10. RNG_DIRECT explicit zero-copy + custom WC_HSE_STATIC_BOUNCE_SIZE
write_settings '#define SINGLE_THREADED
#define WOLFSSL_S32K3_TRNG
#define WOLFSSL_S32K3_RNG_DIRECT
#define WC_HSE_RNG_DIRECT_ZERO_COPY
#define WC_HSE_NO_ALLOC
#define WC_HSE_DMA_REACHABLE_BASE 0x20400000U
#define WC_HSE_DMA_REACHABLE_END 0x20444000U
#define WC_HSE_STATIC_BOUNCE_SIZE 128U'
build_leg "rng-direct-zero-copy-custom-bounce" ""

# 11. Debug WOLFSSL_MSG_EX traces + opt-in 7-slot WOLFSSL_S32K3_RNG_MULTI_DEVID
write_settings '#define SINGLE_THREADED
#define WOLFSSL_S32K3_TRNG
#define WOLFSSL_S32K3_RNG_MULTI_DEVID
#define MAX_CRYPTO_DEVID_CALLBACKS 16
#define DEBUG_WOLFSSL
#define S32K3_DEBUG_VERBOSE
#define WOLFSSL_HSE_SRVRSP_DEBUG
#define WOLFSSL_S32K3_WARN_SW_FALLBACK
#define DEBUG_CRYPTOCB'
build_leg "debug-logging-multi-devid" ""

# 12. WC_NO_RNG (auto-disables TRNG cleanly)
write_settings '#define SINGLE_THREADED
#define WC_NO_RNG
#undef HAVE_HASHDRBG'
build_leg "no-rng" ""

# 13. Explicit WOLFSSL_S32K3_TRNG + WC_NO_RNG
write_settings '#define SINGLE_THREADED
#define WOLFSSL_S32K3_TRNG
#define WC_NO_RNG
#undef HAVE_HASHDRBG'
build_leg "explicit-trng-with-no-rng" ""

# 14. MT + polling + shared-mem (S32K388 FreeRTOS style)
write_settings '#define FREERTOS
#include "FreeRTOS.h"
#include "task.h"
#define XYIELD() vTaskDelay(1)
#define HSE_INIT_TIMEOUT 5000U
#define HSE_MU_TIMEOUT 5000U
#define WC_HSE_MU_IRQ_TIMEOUT 5000U
#define WOLFSSL_S32K3_TRNG
#define WC_HSE_DISABLE_IRQ
#define WC_HSE_ENABLE_SHARED_MEM'
build_leg "mt-polling-shared-mem" ""

# 15. Cache management disabled + zero-copy window
write_settings '#define SINGLE_THREADED
#define WOLFSSL_S32K3_TRNG
#define WC_HSE_DISABLE_CACHE_MANAGEMENT
#define WC_HSE_DMA_REACHABLE_BASE 0x20400000U
#define WC_HSE_DMA_REACHABLE_END 0x20444000U'
build_leg "no-cache-mgmt-zero-copy" ""

# 16. CPU_S32K388 header selection + DRG4/MU1
write_settings '#define SINGLE_THREADED
#define WOLFSSL_S32K3_TRNG
#define WC_DEFAULT_RNG_CLASS WC_HSE_RNG_CLASS_DRG4_NUM
#define WC_DEFAULT_RNG_MU 1'
build_leg "cpu-s32k388-drg4-mu1" "-UCPU_S32K344 -DCPU_S32K388"
cat > "$CFG/s32k388_probe.c" <<'EOF'
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/hse_port.h>
#ifndef WC_CI_S32K388_MU_INCLUDED
#error "CPU_S32K388 did not include S32K388_MU.h"
#endif
#ifndef WC_CI_S32K388_FLASH_INCLUDED
#error "CPU_S32K388 did not include S32K388_FLASH.h"
#endif
int s32k388_probe(void) { return 0; }
EOF
# shellcheck disable=SC2086
arm-none-eabi-gcc $BASE_CF -UCPU_S32K344 -DCPU_S32K388 \
    -Wall -Wextra -Werror -o /dev/null "$CFG/s32k388_probe.c"

# 17. Multi-threaded wolfSSL + WC_HSE_SINGLE_THREADED
write_settings '#define FREERTOS
#include "FreeRTOS.h"
#include "task.h"
#define WC_HSE_SINGLE_THREADED
#define WOLFSSL_S32K3_TRNG'
build_leg "mt-hse-single-threaded" ""

# 18. Header overrides + custom cache shims (no Cache_Ip.h) + cast timeout
mkdir -p "$CFG/no_cache_ip"
printf '#error "Cache_Ip.h must not be included"\n' > "$CFG/no_cache_ip/Cache_Ip.h"
printf '#ifndef CUSTOM_HSE_MU_H\n#define CUSTOM_HSE_MU_H\n#endif\n' > "$CFG/custom_hse_mu.h"
write_settings '#define SINGLE_THREADED
#define WC_HSE_PORT_INCLUDE_HEADERS_HSE_INTERFACE "hse_interface.h"
#define WC_HSE_PORT_INCLUDE_HEADERS_HSE_MU "custom_hse_mu.h"
#define WC_HSE_PORT_INCLUDE_HEADERS_S32K_MU "S32K344_MU.h"
#define WC_HSE_PORT_INCLUDE_HEADERS_S32K_FLASH "S32K344_FLASH.h"
#define WC_HSE_CACHE_CLEAN(a, l) do { (void)(a); (void)(l); } while (0)
#define WC_HSE_CACHE_INVALIDATE(a, l) do { (void)(a); (void)(l); } while (0)
#define HSE_MU_TIMEOUT ((uint32_t)5000U)'
build_leg "header-overrides-custom-cache" "-I$CFG/no_cache_ip"

# 19. WOLFSSL_S32K3 alone (auto-derives WOLFSSL_S32) + MT + 1 MU
cat > "$CFG/user_settings.h" <<'EOF'
#ifndef CI_S32K3_ONLY_SETTINGS_H
#define CI_S32K3_ONLY_SETTINGS_H
#define WOLFSSL_GENERAL_ALIGNMENT 4
#define WOLFCRYPT_ONLY
#define WOLFSSL_NO_SOCK
#define NO_FILESYSTEM
#define NO_WRITEV
#define NO_MAIN_DRIVER
#define NO_DEV_RANDOM
#define HAVE_HASHDRBG
#define WOLFSSL_SHA256
#define WOLFSSL_SMALL_STACK
#define WC_NO_HARDEN
#define NO_RSA
#define NO_DH
#define NO_DSA
#define NO_ASN
#define FREERTOS
#include "FreeRTOS.h"
#include "task.h"
#define WOLFSSL_S32K3
#define WC_HSE_NUM_MU_INSTANCES 1
#endif
EOF
build_leg "s32k3-only-auto-s32-1mu" ""

# 20. Explicit WC_S32K3_HSE_EXT_HEADER (settings + port phases)
cat > "$CFG/ext_test.h" <<'EOF'
#if defined(_HSE_SETTINGS_H_) && !defined(WC_EXT_SETTINGS_RAN)
#define WC_EXT_SETTINGS_RAN 1
#endif
#if defined(_WC_HSE_PORT_H_) && !defined(WC_EXT_PORT_RAN)
#define WC_EXT_PORT_RAN 1
#endif
EOF
cat > "$CFG/ext_probe.c" <<'EOF'
#include <wolfssl/wolfcrypt/settings.h>
#ifndef WC_EXT_SETTINGS_RAN
#error "WC_S32K3_HSE_EXT_HEADER missing in settings phase"
#endif
#ifdef WC_EXT_PORT_RAN
#error "WC_EXT_PORT_RAN defined before port phase"
#endif
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/hse_port.h>
#ifndef WC_EXT_PORT_RAN
#error "WC_S32K3_HSE_EXT_HEADER missing in port phase"
#endif
int s32k3_ext_probe(void) { return WC_EXT_SETTINGS_RAN + WC_EXT_PORT_RAN; }
EOF
write_settings '#define SINGLE_THREADED
#define WC_S32K3_HSE_EXT_HEADER "ext_test.h"'
build_leg "ext-header-explicit" ""
# shellcheck disable=SC2086
arm-none-eabi-gcc $BASE_CF -Wall -Wextra -Werror -o /dev/null "$CFG/ext_probe.c"

# 21. Custom tunables + WC_NO_DEFAULT_DEVID + WC_HSE_MU_NUM_CHANNELS=2
write_settings '#define SINGLE_THREADED
#define WC_HSE_ADMIN_CHANNEL
#define WC_HSE_AUTO_SCAN_FIRST 0
#define WC_HSE_AUTO_SCAN_LAST 2
#define WC_HSE_MU_DEFAULT 1
#define WC_HSE_RNG_MAX_SIZE 256
#define WC_HSE_RNG_RETRY_MAX 1
#define WC_HSE_RNG_INIT_TIMEOUT 10000U
#define WC_HSE_DFLASH_TIMEOUT 10000U
#define WC_HSE_MU_IRQ_PRIO 6U
#define WC_HSE_STREAMS_PER_MU 1
#define WC_NO_DEFAULT_DEVID'
build_leg "custom-tunables-no-default-devid" ""
write_settings '#define SINGLE_THREADED
#define WC_HSE_MU_NUM_CHANNELS 2
#define WC_HSE_ENABLE_SHARED_MEM'
build_leg "custom-num-channels-2" ""

# 22. Assembly .S, C++ headers, stock test.c/benchmark.c, BSP-free wc_port.c
echo "== leg: asm-cpp-test-bspfree =="
cat > "$CFG/asm_check.S" <<'EOF'
#include <wolfssl/wolfcrypt/settings.h>
.text
.global s32k3_asm_probe
s32k3_asm_probe:
    bx lr
EOF
write_settings '#define SINGLE_THREADED'
arm-none-eabi-gcc -mcpu=cortex-m7 -mthumb -mfpu=fpv5-sp-d16 -mfloat-abi=hard \
    -DWOLFSSL_USER_SETTINGS -I"$CFG" -I. -c "$CFG/asm_check.S" -o /dev/null
cat > "$CFG/cpp_check.cpp" <<'EOF'
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
int s32k3_cpp_probe(void) { return 0; }
EOF
# shellcheck disable=SC2086
arm-none-eabi-g++ -mcpu=cortex-m7 -mthumb -mfpu=fpv5-sp-d16 -mfloat-abi=hard \
    -Os -fno-common -DCPU_S32K344 -DGCC -DWOLFSSL_USER_SETTINGS \
    $BASE_INC -Wall -Wextra -Werror -c "$CFG/cpp_check.cpp" -o /dev/null
write_settings '#define SINGLE_THREADED
#define WOLFSSL_USER_CURRTIME
#define BENCH_EMBEDDED
#define NO_CRYPT_TEST_BENCHMARK'
# shellcheck disable=SC2086
arm-none-eabi-gcc $BASE_CF -Wall -o /dev/null wolfcrypt/test/test.c
# shellcheck disable=SC2086
arm-none-eabi-gcc $BASE_CF -Wall -o /dev/null wolfcrypt/benchmark/benchmark.c
write_settings '#define SINGLE_THREADED
#define WOLFSSL_S32K3_AUTO_REGISTER'
arm-none-eabi-gcc -mcpu=cortex-m7 -mthumb -mfpu=fpv5-sp-d16 -mfloat-abi=hard \
    -Os -std=gnu99 -fno-common -c -DWOLFSSL_USER_SETTINGS \
    -I"$CFG" -I. -Wall -Werror -o /dev/null wolfcrypt/src/wc_port.c

# 23. All-algorithm SHA + AES (CBC/ECB/Direct/GCM) + CMAC + ECC/ECDH + RSA + SHE + KDF + KeyStore + zero-copy + public ABI
write_settings '#define SINGLE_THREADED
#undef NO_RSA
#undef NO_ASN
#define WOLFSSL_KEY_GEN
#define HAVE_ECC
#define ECC_SHAMIR
#define HAVE_ECC_SIGN
#define HAVE_ECC_VERIFY
#define HAVE_ECC_DHE
#define WOLFSSL_S32K3_TRNG
#define WOLFSSL_S32K3_SHA
#define WOLFSSL_S32K3_AES
#define WOLFSSL_S32K3_CMAC
#define WOLFSSL_S32K3_ECC
#define WOLFSSL_S32K3_ECDH
#define WOLFSSL_S32K3_RSA
#define WOLFSSL_S32K3_SHE
#define WOLFSSL_S32K3_KDF
#define WC_RETURN_ECDH_HSE_KEY_HANDLE
#define HAVE_AESGCM
#define HAVE_AES_ECB
#define WOLFSSL_AES_DIRECT
#define WC_AES_DIRECT_CRYPTO_CB
#define WOLFSSL_CMAC
#define WOLFSSL_SHE
#define HAVE_HKDF
#define WC_KDF_NIST_SP_800_56C
#define WOLF_CRYPTO_CB_KEYSTORE
#define WOLFSSL_S32K3_KEYSTORE
#define WOLFSSL_S32K3_HSE_PUBLIC
#define WC_HSE_DMA_REACHABLE_BASE 0x20400000U
#define WC_HSE_DMA_REACHABLE_END 0x20444000U'
build_leg "all-algos-ecc-rsa-she-keystore-zc-abi" "-DHAVE_VISIBILITY -fvisibility=hidden"
for f in wolfcrypt/src/sha256.c wolfcrypt/src/aes.c \
         wolfcrypt/src/cmac.c wolfcrypt/src/wc_keystore.c \
         wolfcrypt/src/ecc.c wolfcrypt/src/rsa.c \
         wolfcrypt/src/asn.c wolfcrypt/src/wc_she.c; do
    # shellcheck disable=SC2086
    arm-none-eabi-gcc $BASE_CF $CORE_W -DHAVE_VISIBILITY -fvisibility=hidden \
        -o /dev/null "$f"
done
mkdir -p "$CFG/obj_all_pub"
for f in wolfcrypt/src/port/nxp/s32k3_hse/*.c; do
    # shellcheck disable=SC2086
    arm-none-eabi-gcc $BASE_CF $PORT_W -DHAVE_VISIBILITY -fvisibility=hidden \
        -o "$CFG/obj_all_pub/$(basename "$f").o" "$f"
done
python3 - "$CFG/obj_all_pub" <<'PY'
import glob, subprocess, sys
objs = sorted(glob.glob(sys.argv[1] + "/*.o"))
out = subprocess.check_output(["arm-none-eabi-readelf", "-Ws"] + objs, text=True)
exported = {
    p[7] for line in out.splitlines()
    for p in [line.split()]
    if len(p) >= 8 and p[4] == "GLOBAL" and p[5] == "DEFAULT" and p[6] != "UND"
}
required = {
    "wc_HSE_Hash_Start",
    "wc_HSE_Hash_Finish_native",
    "wc_HSE_AES_CBC_Encrypt",
    "wc_HSE_AES_CBC_Encrypt_native",
    "wc_HSE_AES_ECB",
    "wc_HSE_AES_GCM_Encrypt",
    "wc_HSE_AES_GCM_Encrypt_native",
    "wc_HSE_Cmac_OnePass",
    "wc_HSE_Cmac_OnePass_native",
    "wc_HSE_ImportAesKey",
    "wc_HSE_EraseKey",
    "wc_HSE_LoadEccKeyPair",
    "wc_HSE_EccSign",
    "wc_HSE_EccVerify",
    "wc_HSE_EccSharedSecret",
    "wc_HSE_ImportRsaPrivateKey",
    "wc_HSE_RsaSign",
    "wc_HSE_RsaVerify",
    "wc_HSE_SheGetId",
    "wc_HSE_SheLoadKey",
    "wc_HSE_KdfExtract",
    "wc_HSE_KdfHkdfExpand",
    "wc_HSE_KdfSp800_56cOneStep",
    "wc_HSE_KeyDeriveCopyKey",
    "wc_HSE_ImportHmacKey",
    "s32k3_she_source_cryptocb",
    "s32k3_she_source_set_group_kdf",
    "s32k3_she_source_slot_to_keyid",
    "wc_S32K3_CryptoCb_Sha",
    "wc_S32K3_CryptoCb_Aes",
    "wc_S32K3_CryptoCb_Cmac",
    "wc_S32K3_CryptoCb_KeyStore",
    "wc_S32K3_AesSetKey_HSE",
}
missing = required - exported
if missing:
    sys.exit(f"All-algo public HAL ABI missing: {sorted(missing)}")
print(f"All-algo public HAL ABI visibility OK ({len(exported)} symbols)")
PY

# 24. Explicit CMAC-only with HAVE_CMAC_KDF (no WOLFSSL_CMAC) + no-cache-mgmt zero-copy
write_settings '#define SINGLE_THREADED
#define HAVE_CMAC_KDF
#define WOLFSSL_S32K3_CMAC
#define WC_HSE_DISABLE_CACHE_MANAGEMENT
#define WC_HSE_DMA_REACHABLE_BASE 0x20400000U
#define WC_HSE_DMA_REACHABLE_END 0x20444000U'
build_leg "cmac-kdf-only-nocache-zc" ""

# 25. AES-only + WC_HSE_NO_ALLOC + zero-copy + no cache management
write_settings '#define SINGLE_THREADED
#define WOLFSSL_S32K3_AES
#define HAVE_AESGCM
#define WC_HSE_NO_ALLOC
#define WC_HSE_DISABLE_CACHE_MANAGEMENT
#define WC_HSE_DMA_REACHABLE_BASE 0x20400000U
#define WC_HSE_DMA_REACHABLE_END 0x20444000U'
build_leg "aes-only-no-alloc-zc-nocache" ""

# 25b. RNG-only with SHA devId values (17/18) reused when SHA is disabled
write_settings '#define SINGLE_THREADED
#define WOLFSSL_S32K3_TRNG
#define WOLFSSL_S32K3_RNG_MULTI_DEVID
#define WOLFSSL_S32_DEVID 17
#define WOLFSSL_S32K3_DEVID_RNG_DRG3_MU0 18'
build_leg "rng-only-sha-devid-override" ""

# 25c. AES-only with all four offloaded cipher modes disabled
write_settings '#define SINGLE_THREADED
#define WOLFSSL_S32K3_AES
#define NO_AES_CBC'
build_leg "aes-only-no-modes" ""

# 25d. Multithreaded all-algos + strict align + test key catalogs
write_settings '#define FREERTOS
#include "FreeRTOS.h"
#include "task.h"
#undef NO_RSA
#undef NO_ASN
#define WOLFSSL_KEY_GEN
#define HAVE_ECC
#define HAVE_ECC_SIGN
#define HAVE_ECC_VERIFY
#define HAVE_ECC_DHE
#define WOLFSSL_S32K3_ECDH
#define WC_RETURN_ECDH_HSE_KEY_HANDLE
#define HAVE_AESGCM
#define HAVE_AES_ECB
#define WOLFSSL_AES_DIRECT
#define WC_AES_DIRECT_CRYPTO_CB
#define WOLFSSL_CMAC
#define WOLFSSL_SHE
#define WOLF_CRYPTO_CB_KEYSTORE
#define WOLFSSL_S32K3_KEYSTORE
#define WOLFSSL_S32K3_RNG_MULTI_DEVID
#define MAX_CRYPTO_DEVID_CALLBACKS 16
#define WC_TEST_FORMAT_KEY_CATALOGS
#define WC_HSE_DMA_REACHABLE_BASE 0x20400000U
#define WC_HSE_DMA_REACHABLE_END 0x20444000U'
build_leg "mt-all-algos-test-catalogs" ""

# 25e. Hardened ECC/RSA + KEEP_SW_PRIV positive build
write_settings '#define SINGLE_THREADED
#undef WC_NO_HARDEN
#undef NO_RSA
#undef NO_ASN
#define WOLFSSL_KEY_GEN
#define ECC_TIMING_RESISTANT
#define WC_RSA_BLINDING
#define HAVE_ECC
#define HAVE_ECC_SIGN
#define HAVE_ECC_VERIFY
#define HAVE_ECC_DHE
#define WC_HSE_ECC_KEEP_SW_PRIV
#define WC_HSE_RSA_KEEP_SW_PRIV'
build_leg "hardened-keep-sw-priv" ""

# 25f. NO_ASN ECDSA + sign/verify opt-outs + RSA verify-only
write_settings '#define SINGLE_THREADED
#undef NO_RSA
#define HAVE_ECC
#define HAVE_ECC_SIGN
#define HAVE_ECC_VERIFY
#define HAVE_ECC_DHE
#define WOLFSSL_S32K3_DO_NOT_USE_ECDSA_SIGN
#define WOLFSSL_S32K3_DO_NOT_USE_ECDSA_VERIFY
#define WOLFSSL_S32K3_DO_NOT_USE_RSA_VERIFY
#define WOLFSSL_RSA_VERIFY_ONLY'
build_leg "no-asn-optout-rsa-verify-only" ""

# 25g. Uncached SHE zero-copy with public HAL
write_settings '#define SINGLE_THREADED
#define WOLFSSL_AES_DIRECT
#define WOLFSSL_CMAC
#define WOLFSSL_SHE
#define WOLFSSL_S32K3_HSE_PUBLIC
#define WC_HSE_DISABLE_CACHE_MANAGEMENT
#define WC_HSE_DMA_REACHABLE_BASE 0x20400000U
#define WC_HSE_DMA_REACHABLE_END 0x20444000U'
build_leg "she-uncached-zc-public" ""

# 26. ECC + RSA native keygen (RSA-4096) + WOLFSSL_RSA_PUBLIC_ONLY + standalone SHE source CB
write_settings '#define SINGLE_THREADED
#undef NO_RSA
#undef NO_ASN
#define WOLFSSL_KEY_GEN
#define WOLFSSL_SP_4096
#define RSA_MAX_SIZE 4096
#define HAVE_ECC
#define HAVE_ECC_SIGN
#define HAVE_ECC_VERIFY
#define HAVE_ECC_DHE
#define WOLFSSL_S32K3_ECC_NATIVE_KEYGEN
#define WOLFSSL_S32K3_RSA_NATIVE_KEYGEN'
build_leg "ecc-rsa-native-keygen-4096" ""

write_settings '#define SINGLE_THREADED
#undef NO_RSA
#undef NO_ASN
#define WOLFSSL_RSA_PUBLIC_ONLY'
build_leg "rsa-public-only" ""

# 26b. Explicit KDF-only KeyStore build with NO_AES (testing auto-KeyStore)
write_settings '#define SINGLE_THREADED
#define NO_AES
#define HAVE_HKDF
#define WC_KDF_NIST_SP_800_56C
#define WOLF_CRYPTO_CB_KEYSTORE
#define WOLFSSL_S32K3_KDF'
build_leg "kdf-only-auto-keystore-no-aes" ""
cat > "$CFG/check_kdf_auto_ks.c" <<'EOF'
#include <wolfssl/wolfcrypt/settings.h>
#if !defined(WOLFSSL_S32K3_KEYSTORE) || !defined(WOLF_PRIVATE_KEY_ID)
    #error "Expected WOLFSSL_S32K3_KEYSTORE and WOLF_PRIVATE_KEY_ID auto-enabled"
#endif
int ci_kdf_auto_ks_dummy = 0;
EOF
# shellcheck disable=SC2086
arm-none-eabi-gcc $BASE_CF $PORT_W -o /dev/null "$CFG/check_kdf_auto_ks.c"
# Verify non-_ex public KDF wrappers are compiled out without WC_HSE_PUBLIC
# even when WOLFSSL_S32K3_KDF is explicitly enabled.
# shellcheck disable=SC2086
arm-none-eabi-gcc $BASE_CF $PORT_W -DHAVE_VISIBILITY -fvisibility=hidden \
    -o "$CFG/hse_kdf_api_nopub.o" wolfcrypt/src/port/nxp/s32k3_hse/hse_kdf_api.c
python3 - "$CFG/hse_kdf_api_nopub.o" <<'PY'
import subprocess, sys
out = subprocess.check_output(["arm-none-eabi-readelf", "-Ws", sys.argv[1]], text=True)
defined = {
    p[7] for line in out.splitlines()
    for p in [line.split()]
    if len(p) >= 8 and p[3] == "FUNC" and p[4] == "GLOBAL" and p[6] != "UND"
}
if defined:
    sys.exit(f"Public KDF wrappers leaked without WC_HSE_PUBLIC: {sorted(defined)}")
print("KDF public-wrapper compiled-out check OK")
PY

# 26c. Explicit AES + KeyStore with KDF disabled
write_settings '#define SINGLE_THREADED
#define WOLFSSL_S32K3_AES
#define WOLF_CRYPTO_CB_KEYSTORE'
build_leg "aes-keystore-no-kdf" ""
cat > "$CFG/check_aes_ks_no_kdf.c" <<'EOF'
#include <wolfssl/wolfcrypt/settings.h>
#if defined(WOLFSSL_S32K3_KDF) || !defined(WOLFSSL_S32K3_KEYSTORE)
    #error "Expected AES+KeyStore active with KDF disabled"
#endif
int ci_aes_ks_no_kdf_dummy = 0;
EOF
# shellcheck disable=SC2086
arm-none-eabi-gcc $BASE_CF $PORT_W -o /dev/null "$CFG/check_aes_ks_no_kdf.c"

# 26d. Public KDF HAL without KeyStore
write_settings '#define SINGLE_THREADED
#define WOLFSSL_S32K3_KDF
#define WOLFSSL_S32K3_HSE_PUBLIC'
build_leg "kdf-public-no-keystore" "-DHAVE_VISIBILITY -fvisibility=hidden"

cat > "$CFG/she_src_user_settings.h" <<'EOF'
#ifndef CI_SHE_SRC_ONLY_H
#define CI_SHE_SRC_ONLY_H
#define SINGLE_THREADED
#define WOLFSSL_GENERAL_ALIGNMENT 4
#define WOLFCRYPT_ONLY
#define WOLFSSL_NO_SOCK
#define NO_FILESYSTEM
#define NO_WRITEV
#define NO_MAIN_DRIVER
#define NO_DEV_RANDOM
#define HAVE_HASHDRBG
#define WOLFSSL_SHA256
#define WOLFSSL_AES_DIRECT
#define WOLFSSL_CMAC
#define WOLFSSL_SHE
#define WOLFSSL_SHE_EXTENDED
#define WOLFSSL_S32K3_SHE
#define WOLF_CRYPTO_CB
#define NO_RSA
#define NO_DH
#define NO_DSA
#define NO_ASN
#endif
EOF
echo "== leg: she-source-cb-bspfree =="
mkdir -p "$CFG/she_src_cfg"
cp "$CFG/she_src_user_settings.h" "$CFG/she_src_cfg/user_settings.h"
arm-none-eabi-gcc -mcpu=cortex-m7 -mthumb -mfpu=fpv5-sp-d16 -mfloat-abi=hard \
    -Os -std=gnu99 -fno-common -c -DWOLFSSL_USER_SETTINGS -DBUILDING_WOLFSSL \
    -I. -I"$CFG/she_src_cfg" $PORT_W -o /dev/null \
    wolfcrypt/src/port/nxp/s32k3_hse/s32k3_she_source_cb.c

echo "== leg: she-source-cb-bspfree-extkdf =="
mkdir -p "$CFG/she_src_ext_cfg"
sed 's/#endif/#define WC_S32K3_HSE_EXT_HEADER "ext_kdf.h"\n#endif/' \
    "$CFG/she_src_user_settings.h" > "$CFG/she_src_ext_cfg/user_settings.h"
cat > "$CFG/she_src_ext_cfg/ext_kdf.h" <<'EOF'
#define WC_S32K3_SHE_EXT_KDF_ENC_C \
    { { 0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01 }, \
      { 0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02 }, \
      { 0x03,0x03,0x03,0x03,0x03,0x03,0x03,0x03,0x03,0x03,0x03,0x03,0x03,0x03,0x03,0x03 }, \
      { 0x04,0x04,0x04,0x04,0x04,0x04,0x04,0x04,0x04,0x04,0x04,0x04,0x04,0x04,0x04,0x04 } }
#define WC_S32K3_SHE_EXT_KDF_MAC_C \
    { { 0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11 }, \
      { 0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12,0x12 }, \
      { 0x13,0x13,0x13,0x13,0x13,0x13,0x13,0x13,0x13,0x13,0x13,0x13,0x13,0x13,0x13,0x13 }, \
      { 0x14,0x14,0x14,0x14,0x14,0x14,0x14,0x14,0x14,0x14,0x14,0x14,0x14,0x14,0x14,0x14 } }
EOF
arm-none-eabi-gcc -mcpu=cortex-m7 -mthumb -mfpu=fpv5-sp-d16 -mfloat-abi=hard \
    -Os -std=gnu99 -fno-common -c -DWOLFSSL_USER_SETTINGS -DBUILDING_WOLFSSL \
    -I. -I"$CFG/she_src_ext_cfg" $PORT_W -o /dev/null \
    wolfcrypt/src/port/nxp/s32k3_hse/s32k3_she_source_cb.c

# 27. Direct HAL compiled out when WC_HSE_PUBLIC is NOT defined
write_settings '#define SINGLE_THREADED
#undef NO_RSA
#undef NO_ASN
#define WOLFSSL_KEY_GEN
#define HAVE_ECC
#define HAVE_ECC_SIGN
#define HAVE_ECC_VERIFY
#define HAVE_ECC_DHE
#define WOLFSSL_S32K3_ECDH
#define WC_RETURN_ECDH_HSE_KEY_HANDLE
#define HAVE_AESGCM
#define HAVE_AES_ECB
#define WOLFSSL_AES_DIRECT
#define WC_AES_DIRECT_CRYPTO_CB
#define WOLFSSL_CMAC
#define WOLFSSL_SHE
#define HAVE_HKDF
#define WC_KDF_NIST_SP_800_56C
#define WOLF_CRYPTO_CB_KEYSTORE
#define WOLFSSL_S32K3_KEYSTORE
#define WC_HSE_DMA_REACHABLE_BASE 0x20400000U
#define WC_HSE_DMA_REACHABLE_END 0x20444000U'
build_leg "direct-hal-compiled-out-default" "-DHAVE_VISIBILITY -fvisibility=hidden"
# Verify all default offloads remained active (WOLFSSL_S32K3_KEYSTORE is
# additive; WOLFSSL_S32K3_KDF is explicit opt-in only).
cat > "$CFG/check_all_enabled.c" <<'EOF'
#include <wolfssl/wolfcrypt/settings.h>
#if !defined(WOLFSSL_S32K3_TRNG) || !defined(WOLFSSL_S32K3_SHA) || \
    !defined(WOLFSSL_S32K3_AES) || !defined(WOLFSSL_S32K3_CMAC) || \
    !defined(WOLFSSL_S32K3_ECC) || !defined(WOLFSSL_S32K3_RSA) || \
    !defined(WOLFSSL_S32K3_SHE) || defined(WOLFSSL_S32K3_KDF) || \
    !defined(WOLFSSL_S32K3_KEYSTORE)
    #error "Expected all default S32K3 offloads active (and KDF opt-in off)"
#endif
int ci_all_enabled_dummy = 0;
EOF
# shellcheck disable=SC2086
arm-none-eabi-gcc $BASE_CF $PORT_W -o /dev/null "$CFG/check_all_enabled.c"
mkdir -p "$CFG/obj_nopub"
for f in hse_hash_api.c hse_aes_api.c hse_cmac_api.c hse_keystore_api.c \
         hse_ecc_api.c hse_ecdh.c hse_rsa_api.c hse_she_api.c hse_kdf_api.c; do
    # shellcheck disable=SC2086
    arm-none-eabi-gcc $BASE_CF $PORT_W -DHAVE_VISIBILITY -fvisibility=hidden \
        -o "$CFG/obj_nopub/$f.o" "wolfcrypt/src/port/nxp/s32k3_hse/$f"
done
for f in hse_mu.c hse_hash.c; do
    # shellcheck disable=SC2086
    arm-none-eabi-gcc $BASE_CF $PORT_W -DHAVE_VISIBILITY -fvisibility=hidden \
        -o "$CFG/obj_nopub/$f.o" "wolfcrypt/src/port/nxp/s32k3_hse/$f"
done
python3 - "$CFG/obj_nopub" <<'PY'
import glob, subprocess, sys
api_objs = sorted(glob.glob(sys.argv[1] + "/*_api.c.o") + [sys.argv[1] + "/hse_ecdh.c.o"])
out = subprocess.check_output(["arm-none-eabi-readelf", "-Ws"] + api_objs, text=True)
defined = {
    p[7] for line in out.splitlines()
    for p in [line.split()]
    if len(p) >= 8 and p[3] == "FUNC" and p[4] == "GLOBAL" and p[6] != "UND"
}
non_hidden = {
    p[7] for line in out.splitlines()
    for p in [line.split()]
    if len(p) >= 8 and p[3] == "FUNC" and p[4] == "GLOBAL" and p[5] != "HIDDEN" and p[6] != "UND"
}
allowed = {
    "wc_HSE_Cmac_Update_Ex_ex",
    "wc_HSE_EccSharedSecret_ex",
    "wc_s32k3_ecc_shared_secret_ex",
    "wc_s32k3_ecc_shared_secret",
    "wc_s32k3_ecc_free_ctx",
    "wc_s32k3_rsa_free_ctx",
}
if non_hidden:
    sys.exit(f"Internal HSE helpers leaked non-HIDDEN visibility: {sorted(non_hidden)}")
missing = allowed - defined
if missing:
    sys.exit(f"Missing required internal HSE helpers: {sorted(missing)}")
extra = defined - allowed
if extra:
    sys.exit(f"Direct HAL funcs compiled without WC_HSE_PUBLIC: {sorted(extra)}")
extra_objs = [sys.argv[1] + "/hse_mu.c.o", sys.argv[1] + "/hse_hash.c.o"]
out2 = subprocess.check_output(["arm-none-eabi-readelf", "-Ws"] + extra_objs, text=True)
defined2 = {
    p[7] for line in out2.splitlines()
    for p in [line.split()]
    if len(p) >= 8 and p[3] == "FUNC" and p[4] == "GLOBAL" and p[6] != "UND"
}
forbidden = {
    "wc_HSE_ExportStreamContext", "wc_HSE_ExportStreamContext_ex",
    "wc_HSE_ExportStreamContext_native_ex",
    "wc_HSE_ImportStreamContext", "wc_HSE_ImportStreamContext_ex",
    "wc_HSE_ImportStreamContext_native_ex",
    "wc_HSE_Hash_AutoChannel", "wc_s32k3_sha256_update",
    "wc_s32k3_sha256_final", "wc_s32k3_sha256_update_ex",
    "wc_s32k3_sha256_final_ex",
}
leaked = defined2 & forbidden
if leaked:
    sys.exit(f"Direct HAL wrappers leaked in hse_mu/hse_hash without WC_HSE_PUBLIC: {sorted(leaked)}")
print(f"Direct HAL compiled-out check OK (only internal helpers present: {sorted(defined)})")
PY

# 27b. Extension header algorithm selection (RNG-only via WC_S32K3_HSE_EXT_HEADER)
cat > "$CFG/ext_rng_only.h" <<'EOF'
#define WOLFSSL_S32K3_TRNG
EOF
write_settings '#define SINGLE_THREADED
#define WC_S32K3_HSE_EXT_HEADER "ext_rng_only.h"'
arm-none-eabi-gcc $BASE_CF $PORT_W -x c -o /dev/null - <<'EOF'
#include <wolfssl/wolfcrypt/settings.h>
#ifndef WOLFSSL_S32K3_TRNG
#error "Expected WOLFSSL_S32K3_TRNG from extension header"
#endif
#if defined(WOLFSSL_S32K3_SHA) || defined(WOLFSSL_S32K3_AES) || defined(WOLFSSL_S32K3_CMAC) || defined(WOLFSSL_S32K3_ECC) || defined(WOLFSSL_S32K3_RSA) || defined(WOLFSSL_S32K3_SHE) || defined(WOLFSSL_S32K3_KDF)
#error "Extension header RNG-only selection must not auto-enable other algos"
#endif
int ext_rng_only_ok(void) { return 0; }
EOF

# 26c. Timeout quarantine disabled (MT IRQ + ST polling, full Hash/AES/CMAC)
write_settings '#define FREERTOS
#include "FreeRTOS.h"
#include "task.h"
#define WOLFSSL_S32K3_TRNG
#define WOLFSSL_S32K3_SHA
#define WOLFSSL_S32K3_AES
#define WOLFSSL_S32K3_CMAC
#define WOLFSSL_CMAC
#define WC_HSE_PUBLIC
#define WC_HSE_DISABLE_TIMEOUT_QUARANTINE'
build_leg "no-timeout-quarantine-mt" ""

write_settings '#define SINGLE_THREADED
#define WOLFSSL_S32K3_TRNG
#define WOLFSSL_S32K3_SHA
#define WOLFSSL_S32K3_AES
#define WOLFSSL_S32K3_CMAC
#define WOLFSSL_CMAC
#define WC_HSE_DISABLE_IRQ
#define WC_HSE_DISABLE_TIMEOUT_QUARANTINE'
build_leg "no-timeout-quarantine-st-polling" ""

# 26d. Minimal vendor HSE guards (AEAD/IMPORT_KEY/EXPORT_KEY/SGT_OPTION/
# FAST_CMAC/EXTEND_KEY_CATALOG disabled), plus CMAC without SGT or FAST_CMAC
mkdir -p "$CFG/no_opt_hse"
cat > "$CFG/no_opt_hse/hse_platform.h" <<'EOF'
#include_next "hse_platform.h"
#undef HSE_SPT_AEAD
#undef HSE_SPT_IMPORT_KEY
#undef HSE_SPT_EXPORT_KEY
#undef HSE_SPT_SGT_OPTION
#undef HSE_SPT_FAST_CMAC
#undef HSE_SPT_EXTEND_KEY_CATALOG
EOF
write_settings '#define SINGLE_THREADED
#define WOLFSSL_S32K3_TRNG'
build_leg "rng-only-minimal-vendor-hse" "-I$CFG/no_opt_hse"

mkdir -p "$CFG/no_sgt_hse"
cat > "$CFG/no_sgt_hse/hse_platform.h" <<'EOF'
#include_next "hse_platform.h"
#undef HSE_SPT_SGT_OPTION
#undef HSE_SPT_FAST_CMAC
#undef HSE_SPT_EXTEND_KEY_CATALOG
EOF
write_settings '#define SINGLE_THREADED
#define WOLFSSL_CMAC
#define WOLFSSL_S32K3_CMAC
#define WC_HSE_PUBLIC
#define WC_HSE_DMA_REACHABLE_BASE 0x20400000U
#define WC_HSE_DMA_REACHABLE_END 0x20444000U'
build_leg "cmac-zero-copy-no-sgt-no-fast-cmac" "-I$CFG/no_sgt_hse"

# 27c. SHE CryptoCB zero-copy opt-in + timeout quarantine disabled
write_settings '#define SINGLE_THREADED
#define WOLFSSL_S32K3_TRNG
#define WOLFSSL_S32K3_SHE
#define WOLFSSL_SHE
#define WOLFSSL_SHE_EXTENDED
#define WOLFSSL_AES_DIRECT
#define WOLFSSL_CMAC
#define WOLF_PRIVATE_KEY_ID
#define WC_HSE_ZERO_COPY_ENABLED
#define WC_HSE_DMA_REACHABLE_BASE 0x20400000U
#define WC_HSE_DMA_REACHABLE_END 0x20444000U
#define WC_HSE_SHE_CRYPTOCB_ZERO_COPY
#define WC_HSE_DISABLE_TIMEOUT_QUARANTINE'
build_leg "she-zc-no-quarantine" ""
arm-none-eabi-gcc -mcpu=cortex-m7 -mthumb -mfpu=fpv5-sp-d16 -mfloat-abi=hard \
  -Os -std=gnu99 -E -dM -DWOLFSSL_USER_SETTINGS -I. -I"$CFG" \
  -x c -include wolfssl/wolfcrypt/settings.h /dev/null | grep -q 'WOLFSSL_S32K3_SHE'

# 28. Negative #error config guards
echo "== leg: negative-config-guards =="
check_neg "ecdh-without-ecc" \
  $'#define SINGLE_THREADED\n#define WOLFSSL_S32K3_ECDH\n#define WC_RETURN_ECDH_HSE_KEY_HANDLE' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_ecdh.c "WOLFSSL_S32K3_ECDH requires WOLFSSL_S32K3_ECC"
check_neg "ecc-with-no-alloc" \
  $'#define SINGLE_THREADED\n#define HAVE_ECC\n#define HAVE_ECC_DHE\n#define WOLFSSL_S32K3_ECC\n#define WC_HSE_NO_ALLOC' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_ecc.c "WOLFSSL_S32K3_ECC is incompatible with WC_HSE_NO_ALLOC"
check_neg "ecc-keep-sw-native-keygen" \
  $'#define SINGLE_THREADED\n#define HAVE_ECC\n#define HAVE_ECC_DHE\n#define WOLFSSL_S32K3_ECC_NATIVE_KEYGEN\n#define WC_HSE_ECC_KEEP_SW_PRIV' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_ecc.c "WC_HSE_ECC_KEEP_SW_PRIV needs"
check_neg "rsa-with-no-alloc" \
  $'#define SINGLE_THREADED\n#undef NO_RSA\n#undef NO_ASN\n#define WOLFSSL_S32K3_RSA\n#define WC_HSE_NO_ALLOC' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_rsa.c "WOLFSSL_S32K3_RSA is incompatible with WC_HSE_NO_ALLOC"
check_neg "she-with-no-alloc" \
  $'#define SINGLE_THREADED\n#define WOLFSSL_AES_DIRECT\n#define WOLFSSL_CMAC\n#define WOLFSSL_SHE\n#define WOLFSSL_S32K3_SHE\n#define WC_HSE_NO_ALLOC' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_she.c "WOLFSSL_S32K3_SHE is incompatible with WC_HSE_NO_ALLOC"
check_neg "she-ext-kdf-half-defined" \
  $'#define SINGLE_THREADED\n#define WOLFSSL_AES_DIRECT\n#define WOLFSSL_CMAC\n#define WOLFSSL_SHE\n#define WC_S32K3_SHE_EXT_KDF_ENC_C { {0},{0},{0},{0} }' \
  wolfcrypt/src/port/nxp/s32k3_hse/s32k3_she_source_cb.c "Define both WC_S32K3_SHE_EXT_KDF_ENC_C and _MAC_C"
check_neg "kdf-with-no-alloc" \
  $'#define SINGLE_THREADED\n#define WOLFSSL_S32K3_KDF\n#define WC_HSE_NO_ALLOC' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_kdf.c "WOLFSSL_S32K3_KDF is incompatible with WC_HSE_NO_ALLOC"
check_neg "kdf-hmac-max-overflow" \
  $'#define SINGLE_THREADED\n#define WOLFSSL_S32K3_KDF\n#define WC_HSE_KDF_HMAC_MAX_LEN 8192U' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_kdf.c "WC_HSE_KDF_HMAC_MIN_LEN/MAX_LEN must satisfy"
check_neg "kdf-hmac-min-zero" \
  $'#define SINGLE_THREADED\n#define WOLFSSL_S32K3_KDF\n#define WC_HSE_KDF_HMAC_MIN_LEN 0' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_kdf.c "WC_HSE_KDF_HMAC_MIN_LEN/MAX_LEN must satisfy"
check_neg "kdf-hmac-min-neg" \
  $'#define SINGLE_THREADED\n#define WOLFSSL_S32K3_KDF\n#define WC_HSE_KDF_HMAC_MIN_LEN -1\n#define WC_HSE_KDF_HMAC_MAX_LEN 128' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_kdf.c "WC_HSE_KDF_HMAC_MIN_LEN/MAX_LEN must satisfy"
check_neg "kdf-hmac-min-gt-max" \
  $'#define SINGLE_THREADED\n#define WOLFSSL_S32K3_KDF\n#define WC_HSE_KDF_HMAC_MIN_LEN 200U\n#define WC_HSE_KDF_HMAC_MAX_LEN 128U' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_kdf.c "WC_HSE_KDF_HMAC_MIN_LEN/MAX_LEN must satisfy"
check_neg "rsa-keep-sw-native-keygen" \
  $'#define SINGLE_THREADED\n#undef NO_RSA\n#undef NO_ASN\n#define WOLFSSL_S32K3_RSA_NATIVE_KEYGEN\n#define WC_HSE_RSA_KEEP_SW_PRIV' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_rsa.c "WC_HSE_RSA_KEEP_SW_PRIV needs"
check_neg "rng-class-typo" \
  $'#define SINGLE_THREADED\n#define WC_DEFAULT_RNG_CLASS PTG3_NUM' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_rng.c "Unsupported WC_DEFAULT_RNG_CLASS"
check_neg "rng-mu-oob" \
  $'#define SINGLE_THREADED\n#define WC_HSE_NUM_MU_INSTANCES 1\n#define WC_DEFAULT_RNG_MU 1' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_rng.c "WC_DEFAULT_RNG_MU must be < WC_HSE_NUM_MU_INSTANCES"
check_neg "devid-collision" \
  $'#define SINGLE_THREADED\n#define WOLFSSL_S32_DEVID 11' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_cryptocb.c "WOLFSSL_S32_DEVID must not collide"
check_neg "sha-devid-collision" \
  $'#define SINGLE_THREADED\n#define WOLFSSL_S32K3_SHA\n#define WOLFSSL_S32_DEVID 17' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_cryptocb.c "WOLFSSL_S32_DEVID must not collide with WOLFSSL_S32K3_DEVID_SHA_"
check_neg "sha-with-no-alloc" \
  $'#define SINGLE_THREADED\n#define WOLFSSL_S32K3_SHA\n#define WC_HSE_NO_ALLOC' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_hash.c "WOLFSSL_S32K3_SHA is incompatible with WC_HSE_NO_ALLOC"
check_neg "cmac-with-no-alloc" \
  $'#define SINGLE_THREADED\n#define WOLFSSL_CMAC\n#define WOLFSSL_S32K3_CMAC\n#define WC_HSE_NO_ALLOC' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_cmac.c "WOLFSSL_S32K3_CMAC is incompatible with WC_HSE_NO_ALLOC"
check_neg "aes-no-alloc-missing-zc" \
  $'#define SINGLE_THREADED\n#define WOLFSSL_S32K3_AES\n#define WC_HSE_NO_ALLOC' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_aes.c "WOLFSSL_S32K3_AES + WC_HSE_NO_ALLOC needs"
check_neg "retry-max-zero" \
  $'#define SINGLE_THREADED\n#define WC_HSE_RNG_RETRY_MAX 0' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_mu.c "WC_HSE_RNG_RETRY_MAX must be at least 1"
check_neg "hw-mutex-disabled-mt" \
  $'#define FREERTOS\n#include "FreeRTOS.h"\n#include "task.h"\n#define WOLFSSL_CRYPT_HW_MUTEX 0' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_mu.c "requires WOLFSSL_CRYPT_HW_MUTEX"
check_neg "num-mu-oob" \
  $'#define SINGLE_THREADED\n#define WC_HSE_NUM_MU_INSTANCES 3' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_mu.c "WC_HSE_NUM_MU_INSTANCES must be 1 or 2"
check_neg "auto-scan-oob" \
  $'#define SINGLE_THREADED\n#define WC_HSE_AUTO_SCAN_FIRST 3\n#define WC_HSE_AUTO_SCAN_LAST 1' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_mu.c "WC_HSE_AUTO_SCAN_FIRST"
check_neg "num-ch-too-small" \
  $'#define SINGLE_THREADED\n#define WC_HSE_ENABLE_SHARED_MEM\n#define WC_HSE_MU_NUM_CHANNELS 1' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_mu.c "WC_HSE_MU_NUM_CHANNELS must be between 2 and 7"
check_neg "num-ch-too-large" \
  $'#define SINGLE_THREADED\n#define WC_HSE_MU_NUM_CHANNELS 8' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_mu.c "WC_HSE_MU_NUM_CHANNELS must be between 2 and 7"
check_neg "num-ch-exceeds-mu-tr" \
  $'#define SINGLE_THREADED\n#define WC_HSE_MU_NUM_CHANNELS 5' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_mu.c "WC_HSE_MU_NUM_CHANNELS exceeds MU_TR_COUNT"
check_neg "mu-default-oob" \
  $'#define SINGLE_THREADED\n#define WC_HSE_NUM_MU_INSTANCES 1\n#define WC_HSE_MU_DEFAULT 1\n#define WC_DEFAULT_RNG_MU 0' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_mu.c "WC_HSE_MU_DEFAULT must be < WC_HSE_NUM_MU_INSTANCES"
check_neg "mu0-base-missing" \
  $'#define SINGLE_THREADED\n#define WC_HSE_PORT_INCLUDE_HEADERS_S32K_MU "custom_hse_mu.h"' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_mu.c "IP_MU_0__MUB_BASE not defined"
check_neg "shared-mem-admin-scan" \
  $'#define SINGLE_THREADED\n#define WC_HSE_ENABLE_SHARED_MEM\n#define WC_HSE_AUTO_SCAN_FIRST 0' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_mu.c "WC_HSE_AUTO_SCAN_FIRST must be at least 1"
check_neg "zc-without-bounds" \
  $'#define SINGLE_THREADED\n#define WC_HSE_ZERO_COPY_ENABLED' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_rng.c "WC_HSE_ZERO_COPY_ENABLED requires both"
check_neg "rng-direct-zc-no-bounds" \
  $'#define SINGLE_THREADED\n#define WC_HSE_RNG_DIRECT_ZERO_COPY' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_rng.c "WC_HSE_RNG_DIRECT_ZERO_COPY requires"
check_neg "static-bounce-unaligned" \
  $'#define SINGLE_THREADED\n#define WC_HSE_NO_ALLOC\n#define WC_HSE_STATIC_BOUNCE_SIZE 48U' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_dma.c "WC_HSE_STATIC_BOUNCE_SIZE must be a non-zero multiple"
check_neg "keystore-with-no-alloc" \
  $'#define SINGLE_THREADED\n#define WOLFSSL_S32K3_KEYSTORE\n#define WC_HSE_NO_ALLOC' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_mu.c "WOLFSSL_S32K3_KEYSTORE is incompatible with WC_HSE_NO_ALLOC"
check_neg "aes-no-key-set-check" \
  $'#define SINGLE_THREADED\n#define WOLFSSL_S32K3_AES\n#define WOLFSSL_NO_AES_KEY_SET_CHECK' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_aes.c "WOLFSSL_S32K3_AES requires AES key-set check"
check_neg "cmac-no-key-set-check" \
  $'#define SINGLE_THREADED\n#define WOLFSSL_CMAC\n#define WOLFSSL_S32K3_CMAC\n#define WOLFSSL_NO_AES_KEY_SET_CHECK' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_cmac.c "WOLFSSL_S32K3_CMAC requires AES key-set check"
check_neg "max-devid-cb-sha-too-small" \
  $'#define SINGLE_THREADED\n#define WOLFSSL_S32K3_SHA\n#define MAX_CRYPTO_DEVID_CALLBACKS 2' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_cryptocb.c "MAX_CRYPTO_DEVID_CALLBACKS too small for HSE SHA devIds"
check_neg "max-devid-cb-rng-too-small" \
  $'#define SINGLE_THREADED\n#define WOLFSSL_S32K3_TRNG\n#define WOLFSSL_S32K3_RNG_MULTI_DEVID\n#define MAX_CRYPTO_DEVID_CALLBACKS 6' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_cryptocb.c "MAX_CRYPTO_DEVID_CALLBACKS too small for HSE RNG devIds"
check_neg "max-devid-cb-rng-sha-too-small" \
  $'#define SINGLE_THREADED\n#define WOLFSSL_S32K3_TRNG\n#define WOLFSSL_S32K3_RNG_MULTI_DEVID\n#define WOLFSSL_S32K3_SHA\n#define MAX_CRYPTO_DEVID_CALLBACKS 8' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_cryptocb.c "MAX_CRYPTO_DEVID_CALLBACKS too small for HSE RNG+SHA devIds"
check_neg "sha-mu-oob" \
  $'#define SINGLE_THREADED\n#define WOLFSSL_S32K3_SHA\n#define WC_HSE_NUM_MU_INSTANCES 1\n#define WC_DEFAULT_SHA_MU 1' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_hash.c "WC_DEFAULT_SHA_MU must be < WC_HSE_NUM_MU_INSTANCES"
check_neg "sha-chunk-too-small" \
  $'#define SINGLE_THREADED\n#define WOLFSSL_S32K3_SHA\n#define WC_HSE_SHA_CHUNK_SIZE 32U' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_hash.c "WC_HSE_SHA_CHUNK_SIZE must be at least WC_SHA256_BLOCK_SIZE"
check_neg "cmac-input-max-unaligned" \
  $'#define SINGLE_THREADED\n#define WOLFSSL_CMAC\n#define WOLFSSL_S32K3_CMAC\n#define WC_HSE_CMAC_INPUT_MAX_SIZE 24U' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_cmac.c "WC_HSE_CMAC_INPUT_MAX_SIZE must be a non-zero multiple of 16"
check_neg "fast-cmac-max-oob" \
  $'#define SINGLE_THREADED\n#define WOLFSSL_CMAC\n#define WOLFSSL_S32K3_CMAC\n#define WC_HSE_FAST_CMAC_MAX_SIZE 256U' \
  wolfcrypt/src/port/nxp/s32k3_hse/hse_cmac.c "WC_HSE_FAST_CMAC_MAX_SIZE must be between 1 and 255"

echo "All S32K3 HSE Cortex-M7 compile configurations and guards passed!"
