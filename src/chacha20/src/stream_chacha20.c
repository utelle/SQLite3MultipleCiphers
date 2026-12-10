#include "crypto_stream_chacha20.h"
#include "private/chacha20_ietf_ext.h"
#include "private/common.h"
#include "stream_chacha20.h"

#if defined(__GNUC__)
#  pragma GCC push_options
#endif

/* libsodium reference implementation */
#include "ref/chacha20_ref.c"

#if defined(SQLITE3MC_TARGET_X86) || (defined(SQLITE3MC_TARGET_WASM) && defined(__wasm_simd128__) && defined(__SSSE3__))
/* Original order: avx512, avx2, ssse3 */
# include "dolbeau/chacha20_dolbeau-ssse3.c"
#if defined(SQLITE3MC_TARGET_X86)
# include "dolbeau/chacha20_dolbeau-avx2.c"
# include "dolbeau/chacha20_dolbeau-avx512.c"
#endif
#elif defined(SQLITE3MC_TARGET_ARM64) && defined(__ARM_NEON)
# include "dolbeau/chacha20_dolbeau-neon.c"
#endif

#if defined(__GNUC__)
#  pragma GCC pop_options
#endif

/*
** Never NULL: the reference implementation is the default until
** crypto_stream_chacha20_pick_best_implementation() has run. The selection is
** lazy and not synchronised with the readers (sqlite3mcChaCha20HwAccelerated()
** and chacha20_xor() take no lock); on CPUs with weak memory ordering
** (AArch64, POWER) another thread can observe gChaCha20HwAccelSelected > 0
** before the store to this pointer. All implementations compute the same
** result, so a stale value is harmless, whereas a stale NULL would crash.
*/
static const crypto_stream_chacha20_implementation* sodium_chacha20_implementation =
  &crypto_stream_chacha20_ref_implementation;

SODIUM_API int
crypto_stream_chacha20_xor_ic(unsigned char *c, const unsigned char *m,
                              unsigned long long mlen,
                              const unsigned char *n, uint64_t ic,
                              const unsigned char *k)
{
    if (mlen > crypto_stream_chacha20_MESSAGEBYTES_MAX) {
        sodium_misuse(); /* LCOV_EXCL_LINE */
    }
    return sodium_chacha20_implementation->stream_xor_ic(c, m, mlen, n, ic, k);
}

SODIUM_API int
crypto_stream_chacha20_ietf_ext_xor_ic(unsigned char *c, const unsigned char *m,
                                       unsigned long long mlen,
                                       const unsigned char *n, uint32_t ic,
                                       const unsigned char *k)
{
    if (mlen > crypto_stream_chacha20_MESSAGEBYTES_MAX) {
        sodium_misuse(); /* LCOV_EXCL_LINE */
    }
    return sodium_chacha20_implementation->stream_ietf_ext_xor_ic(c, m, mlen, n, ic, k);
}

SODIUM_API int
crypto_stream_chacha20_ietf_xor_ic(unsigned char *c, const unsigned char *m,
                                   unsigned long long mlen,
                                   const unsigned char *n, uint32_t ic,
                                   const unsigned char *k)
{
    if ((unsigned long long) ic >
        (64ULL * (1ULL << 32)) / 64ULL - (mlen + 63ULL) / 64ULL) {
        sodium_misuse(); /* LCOV_EXCL_LINE */
    }
    return crypto_stream_chacha20_ietf_ext_xor_ic(c, m, mlen, n, ic, k);
}

#define SQLITE3MC_CHACHA20_HWACCL_UNKNOWN -1
#define SQLITE3MC_CHACHA20_HWACCL_OFF      0

/* X86 options */
#define SQLITE3MC_CHACHA20_HWACCL_SSSE3    1
#define SQLITE3MC_CHACHA20_HWACCL_AVX2     2
#define SQLITE3MC_CHACHA20_HWACCL_AVX512   3

/* ARM options */
#define SQLITE3MC_CHACHA20_HWACCL_NEON     4

#define SQLITE3MC_CHACHA20_HWACCL_AUTO     5
#define SQLITE3MC_CHACHA20_HWACCL_MAX      6

/*                                         0      1        2       3          4       5       6 */
static char* gChaCha20HwAccelOptions[] = { "off", "ssse3", "avx2", "avx512f", "neon", "auto", "max" };
static int gChaCha20HwAccelRequest = SQLITE3MC_CHACHA20_HWACCL_AUTO;
static int gChaCha20HwAccelSelected = SQLITE3MC_CHACHA20_HWACCL_UNKNOWN;

/*
** The following constants define the range of valid options per hardware family
**
** gChaCha20HwAccelMin specifies the minimal allowed option in the range.
** gChaCha20HwAccelMax specifies the maximal allowed option in the range.
**
** gChaCha20HwAccelAuto specifies the default value in the range.
** This constant allows to exclude experimental options.
** For example, the AVX512F implementation is currently experimental
** and not yet included in official releases of libsodium.
** If the status in libsodium changes in the future, the value of this constant
** may be changed accordingly. However, the option AVX512F can be chosen explicitly
** at the user's discretion. The same is true for the NEON option on ARM.
*/

#if defined(SQLITE3MC_TARGET_X86)
static int gChaCha20HwAccelMin = SQLITE3MC_CHACHA20_HWACCL_SSSE3;
static int gChaCha20HwAccelMax = SQLITE3MC_CHACHA20_HWACCL_AVX512;
static int gChaCha20HwAccelAuto = SQLITE3MC_CHACHA20_HWACCL_AVX2;
#elif defined(SQLITE3MC_TARGET_ARM)
static int gChaCha20HwAccelMin = SQLITE3MC_CHACHA20_HWACCL_NEON;
static int gChaCha20HwAccelMax = SQLITE3MC_CHACHA20_HWACCL_NEON;
static int gChaCha20HwAccelAuto = SQLITE3MC_CHACHA20_HWACCL_NEON;
#elif defined(SQLITE3MC_TARGET_WASM)
static int gChaCha20HwAccelMin = SQLITE3MC_CHACHA20_HWACCL_SSSE3;
static int gChaCha20HwAccelMax = SQLITE3MC_CHACHA20_HWACCL_SSSE3;
static int gChaCha20HwAccelAuto = SQLITE3MC_CHACHA20_HWACCL_SSSE3;
#else
static int gChaCha20HwAccelMin = SQLITE3MC_CHACHA20_HWACCL_OFF;
static int gChaCha20HwAccelMax = SQLITE3MC_CHACHA20_HWACCL_OFF;
static int gChaCha20HwAccelAuto = SQLITE3MC_CHACHA20_HWACCL_OFF;
#endif

SODIUM_API int
sqlite3mcChaCha20HwAccelerated()
{
  int rc = 0;
  if (gChaCha20HwAccelSelected == SQLITE3MC_CHACHA20_HWACCL_UNKNOWN)
  {
    gChaCha20HwAccelRequest = gChaCha20HwAccelAuto;
    rc = crypto_stream_chacha20_pick_best_implementation();
  }
  return gChaCha20HwAccelSelected > 0;
}

SODIUM_API const char*
sqlite3mcChaCha20HwConfig(const char* option)
{
  int rc;
  const char* optionSelected = NULL;
  sqlite3_mutex* mutex = sqlite3_mutex_alloc(SQLITE_MUTEX_STATIC_MAIN);
  sqlite3_mutex_enter(mutex);

  if (strlen(option) > 0)
  {
    /* Identify option */
    int optRequested = SQLITE3MC_CHACHA20_HWACCL_UNKNOWN;
    int k;
    for (k = SQLITE3MC_CHACHA20_HWACCL_OFF; k <= SQLITE3MC_CHACHA20_HWACCL_MAX; ++k)
    {
      if (sqlite3StrICmp(option, gChaCha20HwAccelOptions[k]) == 0)
      {
        optRequested = k;
        break;
      }
    }

    int valid = (optRequested == SQLITE3MC_CHACHA20_HWACCL_OFF)  ||
                (optRequested == SQLITE3MC_CHACHA20_HWACCL_AUTO) ||
                (optRequested == SQLITE3MC_CHACHA20_HWACCL_MAX)  ||
                (optRequested >= gChaCha20HwAccelMin && optRequested <= gChaCha20HwAccelMax);
    if (!valid)
    {
      sqlite3_mutex_leave(mutex);
      return NULL;
    }

    /* Reset current selected option, if necessary */
    if (optRequested != gChaCha20HwAccelSelected)
    {
      /* Reset selected option */
      if (optRequested == SQLITE3MC_CHACHA20_HWACCL_AUTO)
        gChaCha20HwAccelRequest = gChaCha20HwAccelAuto;
      else
        gChaCha20HwAccelRequest = optRequested;
      rc = crypto_stream_chacha20_pick_best_implementation();
    }
  }
  else if (gChaCha20HwAccelSelected == SQLITE3MC_CHACHA20_HWACCL_UNKNOWN)
  {
    gChaCha20HwAccelRequest = gChaCha20HwAccelAuto;
    rc = crypto_stream_chacha20_pick_best_implementation();
  }

  /* Return current selected option */
  if (gChaCha20HwAccelSelected >= SQLITE3MC_CHACHA20_HWACCL_OFF &&
      gChaCha20HwAccelSelected <= SQLITE3MC_CHACHA20_HWACCL_AUTO)
  {
    optionSelected = gChaCha20HwAccelOptions[gChaCha20HwAccelSelected];
  }

  sqlite3_mutex_leave(mutex);
  return optionSelected;
}

SODIUM_API int
crypto_stream_chacha20_pick_best_implementation(void)
{
#if defined(SQLITE3MC_TARGET_X86)
  if (gChaCha20HwAccelRequest >= SQLITE3MC_CHACHA20_HWACCL_AVX512 &&
      sqlite3mcCpuFeatures() & SQLITE3MC_CPU_AVX512F)
  {
    sodium_chacha20_implementation = &crypto_stream_chacha20_dolbeau_avx512_implementation;
    gChaCha20HwAccelSelected = SQLITE3MC_CHACHA20_HWACCL_AVX512;
    return 0;
  }
  if (gChaCha20HwAccelRequest >= SQLITE3MC_CHACHA20_HWACCL_AVX2 &&
      sqlite3mcCpuFeatures() & SQLITE3MC_CPU_AVX2)
  {
    sodium_chacha20_implementation = &crypto_stream_chacha20_dolbeau_avx2_implementation;
    gChaCha20HwAccelSelected = SQLITE3MC_CHACHA20_HWACCL_AVX2;
    return 0;
  }
#endif
#if defined(SQLITE3MC_TARGET_X86) || (defined(SQLITE3MC_TARGET_WASM) && defined(__wasm_simd128__) && defined(__SSSE3__))
  if (gChaCha20HwAccelRequest >= SQLITE3MC_CHACHA20_HWACCL_SSSE3 &&
      sqlite3mcCpuFeatures() & SQLITE3MC_CPU_SSSE3)
  {
    sodium_chacha20_implementation = &crypto_stream_chacha20_dolbeau_ssse3_implementation;
    gChaCha20HwAccelSelected = SQLITE3MC_CHACHA20_HWACCL_SSSE3;
    return 0;
  }
#endif
#if defined(SQLITE3MC_TARGET_ARM64) && defined(__ARM_NEON)
  if (gChaCha20HwAccelRequest >= SQLITE3MC_CHACHA20_HWACCL_NEON &&
      sqlite3mcCpuFeatures() & SQLITE3MC_CPU_NEON)
  {
    sodium_chacha20_implementation = &crypto_stream_chacha20_dolbeau_neon_implementation;
    gChaCha20HwAccelSelected = SQLITE3MC_CHACHA20_HWACCL_NEON;
    return 0;
  }
#endif
  sodium_chacha20_implementation = &crypto_stream_chacha20_ref_implementation;
  gChaCha20HwAccelSelected = SQLITE3MC_CHACHA20_HWACCL_OFF;

  /* Signal that no implementation with hardware support available */
#if 1
  /* In that case we use our own ChaCha20 implementation. */
  return -1;
#else
  /* In that case use the libsodium ChaCha20 reference implementation. */
  return 0;
#endif
}
