/*
** Name:        mem_secure.c
** Purpose:     Memory manager for SQLite3 Multiple Ciphers
** Author:      Ulrich Telle
** Created:     2023-09-17
** Copyright:   (c) 2023 Ulrich Telle
** License:     MIT
*/

/* For memset, memset_s */
#include <string.h>

/*
** Emscripten: since version 3.1.23 the version macros are only defined if
** <emscripten/version.h> is included; they are not predefined by the compiler.
** Without the header the test of the version below was always false, and the
** generic fallback was used. The macros exist in a lower case (older) and an
** upper case spelling.
*/
#if defined(__EMSCRIPTEN__)
  #if defined(__has_include)
    #if __has_include(<emscripten/version.h>)
      #include <emscripten/version.h>
    #endif
  #endif
  #if defined(__EMSCRIPTEN_major__)
    #define SQLITE3MC_EMSCRIPTEN_MAJOR __EMSCRIPTEN_major__
  #elif defined(__EMSCRIPTEN_MAJOR__)
    #define SQLITE3MC_EMSCRIPTEN_MAJOR __EMSCRIPTEN_MAJOR__
  #endif
#endif

#ifdef _WIN32
/* For SecureZeroMemory */
#include <windows.h>
#include <winbase.h>
#endif

#if defined(__APPLE__)
  /* memset_s is available on macOS >= 10.9, iOS >= 7.0, tvOS >= 9.0, watchOS >= 2.0.
     Older targets (e.g. PowerPC Mac OS X 10.4/10.5) lack it. If no version
     macro is defined, assume it is NOT available and use the fallback. */
  #if defined(__ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__) && \
      __ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__ >= 1090
    #define SQLITE3MC_HAVE_MEMSET_S 1
  #elif defined(__ENVIRONMENT_IPHONE_OS_VERSION_MIN_REQUIRED__) && \
        __ENVIRONMENT_IPHONE_OS_VERSION_MIN_REQUIRED__ >= 70000
    #define SQLITE3MC_HAVE_MEMSET_S 1
  #elif defined(__ENVIRONMENT_TV_OS_VERSION_MIN_REQUIRED__) && \
        __ENVIRONMENT_TV_OS_VERSION_MIN_REQUIRED__ >= 90000
    #define SQLITE3MC_HAVE_MEMSET_S 1
  #elif defined(__ENVIRONMENT_WATCH_OS_VERSION_MIN_REQUIRED__) && \
        __ENVIRONMENT_WATCH_OS_VERSION_MIN_REQUIRED__ >= 20000
    #define SQLITE3MC_HAVE_MEMSET_S 1
  #endif
#elif defined(__STDC_LIB_EXT1__)
  #define SQLITE3MC_HAVE_MEMSET_S 1
#endif

SQLITE_PRIVATE void sqlite3mcSecureZeroMemory(void* v, size_t n)
{
  /* The functions below are declared to take a non-null pointer, even for length 0 */
  if (v == NULL || n == 0) return;
#ifdef _WIN32
  SecureZeroMemory(v, n);
#elif defined(SQLITE3MC_HAVE_MEMSET_S)
  /* memset_s() is only declared by <string.h> when __STDC_WANT_LIB_EXT1__ is
     set before the first inclusion, which we can't control in an amalgamation.
     Declare it ourselves; errno_t is int and rsize_t is size_t, so this is a
     compatible redeclaration if the header also provided it. */
  extern int memset_s(void*, size_t, int, size_t);
  memset_s(v, n, 0, n);
#elif defined(__ANDROID__) && __ANDROID_API__ >= 34
  memset_explicit(v, 0, n);
#elif defined(__NetBSD__) && defined(__NetBSD_Version__) && __NetBSD_Version__ >= 700000000
  /* NetBSD (>= 7.0) provides explicit_memset() in <string.h> */
  explicit_memset(v, 0, n);
#elif defined(__OpenBSD__) || defined(__DragonFly__) || \
      (defined(__FreeBSD__) && __FreeBSD__ >= 11) || \
      (defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25))) || \
      (defined(__EMSCRIPTEN__) && defined(SQLITE3MC_EMSCRIPTEN_MAJOR) && SQLITE3MC_EMSCRIPTEN_MAJOR >= 3) || defined(__wasi__)
  explicit_bzero(v, n);
#elif defined(__linux__) && !defined(__GLIBC__) && !defined(__ANDROID__)
  /* Other C libraries for Linux: musl (1.1.20 and later) have
     explicit_bzero(), but not (yet) the C23 memset_explicit(). musl has no
     macro to test for, so this branch must come before the C23 one below,
     which the compiler selects by default from GCC 15 on (-std=gnu23). */
  explicit_bzero(v, n);
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L && !defined(__ANDROID__)
  memset_explicit(v, 0, n);
#else
  /* Generic implementation based on volatile pointers */
  static void* (* const volatile memset_sec)(void*, int, size_t) = &memset;
  memset_sec(v, 0, n);
#endif
}

#if SQLITE3MC_SECURE_MEMORY

/* Flag indicating whether securing memory allocations is initialized */
static volatile int mcSecureMemoryInitialized = 0;
/*
** Flag indicating whether memory allocations will be secured
**
** The flag is written by PRAGMA memory_security and read by the allocator
** functions of all threads. It has the atomic type that belongs to the
** macros MC_ATOMIC_LOAD and MC_ATOMIC_STORE (see hwcheck.c): with C11
** atomics these macros accept only objects of an atomic type.
*/
static mcAtomicUInt mcSecureMemoryFlag = 0;

/* Map of default memory allocation methods */
static volatile sqlite3_mem_methods mcDefaultMemoryMethods;

/*
** Return the size of an allocation
*/
static int mcMemorySize(void* pBuf)
{
  return mcDefaultMemoryMethods.xSize(pBuf);
}

/*
** Memory allocation function
*/
static void* mcMemoryAlloc(int nByte)
{
  return mcDefaultMemoryMethods.xMalloc(nByte);
}

/*
** Free a prior allocation
*/
static void mcMemoryFree(void* pPrior)
{
  if (MC_ATOMIC_LOAD(&mcSecureMemoryFlag))
  {
    int nSize = mcMemorySize(pPrior);
    sqlite3mcSecureZeroMemory(pPrior, nSize);
  }
  mcDefaultMemoryMethods.xFree(pPrior);
}

/*
** Resize an allocation
*/
static void* mcMemoryRealloc(void* pPrior, int nByte)
{
  void* pNew = NULL;
  if (MC_ATOMIC_LOAD(&mcSecureMemoryFlag))
  {
    int nPriorSize = mcMemorySize(pPrior);
    if (nByte == 0)
    {
      /* New size = 0, just free prior memory */
      mcMemoryFree(pPrior);
      return NULL;
    }
    else if (!pPrior)
    {
      /* Prior size = 0, just allocate new memory */
      return mcMemoryAlloc(nByte);
    }
    else if(nByte <= nPriorSize)
    {
      /* New size less or equal prior size, do nothing - we do not shrink allocations */
      return pPrior;
    }
    else
    {
      /* New size greater than prior size, reallocate memory */
      pNew = mcMemoryAlloc(nByte);
      if (pNew)
      {
        memcpy(pNew, pPrior, nPriorSize);
        mcMemoryFree(pPrior);
      }
      return pNew;
    }
  }
  else
  {
    return mcDefaultMemoryMethods.xRealloc(pPrior, nByte);
  }
}

/*
** Round up request size to allocation size
*/
static int mcMemoryRoundup(int nByte)
{
  return mcDefaultMemoryMethods.xRoundup(nByte);
}

/*
** Initialize the memory allocator
*/
static int mcMemoryInit(void* pAppData)
{
  return mcDefaultMemoryMethods.xInit(pAppData);
}

/*
** Deinitialize the memory allocator
*/
static void mcMemoryShutdown(void* pAppData)
{
  if (mcDefaultMemoryMethods.xShutdown != NULL)
    mcDefaultMemoryMethods.xShutdown(pAppData);
  MC_ATOMIC_STORE(&mcSecureMemoryFlag, 0);
  mcSecureMemoryInitialized = 0;
}

static sqlite3_mem_methods mcSecureMemoryMethods =
{
  mcMemoryAlloc,
  mcMemoryFree,
  mcMemoryRealloc,
  mcMemorySize,
  mcMemoryRoundup,
  mcMemoryInit,
  mcMemoryShutdown,
  0
};

SQLITE_PRIVATE void sqlite3mcSetMemorySecurity(int value)
{
  int secureMemoryFlag = (int)MC_ATOMIC_LOAD(&mcSecureMemoryFlag);

  /* memory security can be changed only, if locking is not enabled */
  if (secureMemoryFlag < 2)
  {
    secureMemoryFlag = (value >= 0 && value <= 2) ? value : 0;
    MC_ATOMIC_STORE(&mcSecureMemoryFlag, secureMemoryFlag);
  }
}

SQLITE_PRIVATE int sqlite3mcGetMemorySecurity()
{
  int secureMemoryFlag = (int)MC_ATOMIC_LOAD(&mcSecureMemoryFlag);
  return secureMemoryFlag;
}

#endif /* SQLITE3MC_SECURE_MEMORY */

SQLITE_PRIVATE void sqlite3mcInitMemoryMethods()
{
#if SQLITE3MC_SECURE_MEMORY
  if (!mcSecureMemoryInitialized)
  {
    sqlite3_mem_methods currentMemoryMethods;
    if (sqlite3_config(SQLITE_CONFIG_GETMALLOC, &currentMemoryMethods) == SQLITE_OK)
    {
      if (currentMemoryMethods.xMalloc == mcSecureMemoryMethods.xMalloc)
      {
        /* Still installed after sqlite3_shutdown(), do not wrap it a second time */
        mcSecureMemoryInitialized = 1;
      }
      else
      {
        mcDefaultMemoryMethods = currentMemoryMethods;
        mcSecureMemoryMethods.pAppData = mcDefaultMemoryMethods.pAppData;
        if (sqlite3_config(SQLITE_CONFIG_MALLOC, &mcSecureMemoryMethods) == SQLITE_OK)
        {
          mcSecureMemoryInitialized = 1;
        }
        else
        {
          MC_ATOMIC_STORE(&mcSecureMemoryFlag, 0);
          mcSecureMemoryInitialized = 0;
        }
      }
    }
    else
    {
      MC_ATOMIC_STORE(&mcSecureMemoryFlag, 0);
      mcSecureMemoryInitialized = 0;
    }
  }
#endif /* SQLITE3MC_SECURE_MEMORY */
}

